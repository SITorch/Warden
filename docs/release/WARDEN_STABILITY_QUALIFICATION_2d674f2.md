# WARDEN — Stability Qualification for `2d674f2`

**Verdict in the tested lab scope: `PASS_WITH_LIMITATIONS`.**
**Production qualification: `NOT QUALIFIED` (unchanged).**
**Publication: `RELEASE_BLOCKED` (unchanged).**

Prepared 2026-12-02. This report qualifies one exact commit, not the dirty
working tree. It is a lab-stability record, not a production authorization and
not a publication notice.

## 1. Qualified artifact

| Item | Value |
|---|---|
| Commit | `2d674f2` — *Warden: fix fork tracepoint ringbuf verifier failure* |
| Branch / remote | `main` / `origin/main` (all at `2d674f2` at qualification time) |
| Worktree | clean detached worktree `/home/anonymous/warden-qual-2d674f2`, outside `/tmp` |
| Binary | `target/release/warden`, 6,251,640 bytes, stripped ELF PIE |
| Binary SHA-256 | `613cac9b21d1c2fb7c1f583263967ae99f878e4c31cd346a034d6128e68b164f` |
| Embedded eBPF object | 1,268,256 bytes, fnv-1a `5b5950755ce82532` |
| Build host glibc | 2.43 (`ldd`) |
| Maximum required GLIBC symbol | `GLIBC_2.39` |
| Test host | Debian 13, kernel `6.12.107+deb13-amd64`, glibc 2.41 |
| Active LSMs | `lockdown,capability,landlock,yama,apparmor,bpf,ima,evm` |

The running binary was verified on the test host with the same SHA-256 and the
same embedded-object size/fnv. The server's glibc (2.41) is newer than the
highest symbol version the binary requires (2.39), so the artifact is compatible
with the tested host.

### Why the dirty tree was not qualified

The `main` checkout has 25 modified Rust files plus a modified
`docs/release/EVIDENCE_MANIFEST.md` that are user work and were deliberately
left untouched. Their content was not built, tested, formatted or qualified
under this report. Only the clean `2d674f2` worktree and its binary are in scope.

## 2. Method and isolation

- All builds/tests ran in the clean detached worktree, never under `/tmp`,
  because Warden's own staging rule treats some `/tmp` paths as suspicious and
  caused six path-sensitive test failures in an earlier `/tmp` attempt.
- Test configurations lived in root-owned `/etc/warden/qual`; Warden refuses a
  config whose parent directory is owned by uid 1000.
- Enforcement tests used throwaway network namespaces, cgroup-v2 leaves,
  compiled throwaway processes, and temporary root-owned directories, all
  removed by cleanup traps.
- The production service was stopped only for the duration of each privileged
  test and restored by an `EXIT` trap. The live `/etc/warden/warden.toml` was
  never edited.
- The soak intentionally pointed the bridge at a dead loopback port
  (`127.0.0.1:9`) so disk spooling and recovery were exercised without sending
  anything to the real Sentinel endpoint.

## 3. Gate-by-gate results

Status vocabulary: `PASS`, `PARTIAL`, `UNKNOWN`, `NOT_RUN`, `FAIL`.
`SKIP`/`NOT_RUN` is never counted as a pass.

| # | Gate | Status | Evidence |
|---|---|---|---|
| 1 | Clean build of exact commit | `PASS` | Reproducible release binary, SHA-256 `613cac9b…` |
| 2 | Unit/integration tests | `PASS` | `cargo test --locked`: **979 passed, 0 failed, 2 ignored**, exit 0 |
| 3 | Clippy | `PASS` | `cargo clippy --all-targets --locked -- -D warnings`, exit 0 |
| 4 | Formatting | `FAIL` | `cargo fmt --check` exit 1: 9 hunks in 7 files at clean `2d674f2` |
| 5 | Four shipped profiles generate and validate | `PASS_WITH_WARNINGS` | `essential`, `balanced`, `advanced`, `hardened`: `--check --strict`, `--config-plan`, `--config-validate --strict` all exit 0 |
| 6 | Live four-profile matrix (observe) | `PASS` | attach, health, self-test, safe `SIGCONT` self-tamper, SIGHUP, SIGTERM, restart: 4/4 profiles |
| 7 | BPF attach and inventory | `PASS` (map drift `PARTIAL`) | 31/31 programs and 31/31 links matched; 0 verifier errors; six LSM hooks attached on every profile |
| 8 | Credential `set*id` probes | `PARTIAL` | 0/6 probes present in the embedded object; Warden reports this as `DEGRADED`, not as coverage. `commit_creds` remains available |
| 9 | Egress shadow and armed denial | `PASS` | Patched harness 13/13; TCP4/UDP4/TCP6 `EPERM`, non-match allowed, shadow and armed counters proven |
| 10 | BPF-LSM guarded file | `PASS` | Shadow allows; armed denies pre-opened and fresh read/write, `ftruncate`, `fchmod`; control file allowed |
| 11 | Kill responder | `PASS` (single representative case) | Protected victim survived; sender SIGKILLed via `pidfd_send_signal`; unprotected control not killed |
| 12 | Bounded soak + restart | `PASS` (reload-memory `PARTIAL`) | 300 s loaded + 60 s post-restart; 0 ring drops, 0 lost findings, graceful stop in 3.462 s |
| 13 | Official `scripts/test-privileged.sh` | `NOT_RUN` | Test VM has no `cargo`/`rustc`; live LSM/kill tests substitute for this campaign but do not execute the official ignored Rust test |
| 14 | Full enforcement matrix | `PARTIAL` | One armed LSM shape, representative egress rules, one kill case; PID-reuse, disarm, other kill flags and every hook combination are not covered |
| 15 | Multi-kernel / multi-distro | `UNKNOWN` | One Debian 13 kernel `6.12.107` only |
| 16 | Real Sentinel delivery | `NOT_RUN` / `BLOCKED` | No authorized endpoint in this campaign; dead-bridge spooling only |
| 17 | Production qualification | `NOT_QUALIFIED` | Existing project decision stands; this campaign does not upgrade it |

## 4. Live profile matrix

All four generated profiles ran as manual agents in `observe` mode. The systemd
service was stopped for the matrix and restored afterward.

| Profile | Config SHA-256 | Attach | Health | Self-test | SIGCONT observed | SIGHUP | SIGTERM | Restart |
|---|---|---|---|---|---|---|---|---|
| `essential` | `34987cba…` | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| `balanced` | `1fc44e6c…` | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| `advanced` | `00c41b69…` | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| `hardened` | `0fe1cca7…` | PASS | PASS | PASS | PASS | PASS | PASS | PASS |

Per profile:

- Startup line: `warden starting: mode=Observe, protect_self=true, bridge=false`.
- All six BPF-LSM enforcing hooks attached: `file_open`, `file_permission`,
  `mmap_file`, `inode_unlink`, `inode_rename`, `inode_setattr`.
- Inventory: **31 expected / 31 observed** programs and **31 expected / 31
  observed** links, 0 missing, 0 unexpected, 0 verifier errors.
- `--health` exited 0 and reported build/process/identity/config lines.
- `--self-test` exited 0 with `PASS` for binary, artifact integrity,
  configuration, permissions, kernel release, BTF, volume prototypes and unit;
  live pipeline items correctly reported `NOT_RUN`, not `PASS`.
- A harmless `SIGCONT` at the agent produced an `endpoint:self_tamper` finding,
  proving the self-protection tripwire is live without sending a killing signal.
- SIGHUP applied the policy and the process survived; SIGTERM exited cleanly;
  a second start attached again.
- All four matrix logs end with `0 undecodable, 0 dropped in-kernel`.

Known cosmetic issue: the map inventory reports one missing/drifted
`net_volume_stats` map while the map exists and works. It is reported here as
map-inventory `PARTIAL`, not as an attach failure.

## 5. Enforcement evidence

### 5.1 Egress: shadow then armed

The unmodified Phase 6 harness produced 13 classifications: **12 `EXECUTED AND
PASSED` and 1 `BLOCKED BY ENVIRONMENT`** (`traffic.armed_attach`). That block is
a harness bug, not an agent failure: the harness greps for the stale string
`SIGHUP: egress arm=true`, while the agent correctly logs
`egress enforcement: ARMED`. The raw log from that original run already shows:

```
SIGHUP: egress reload B enabled→enabled: ... egress enforcement: ARMED,
hooks 4/4 attached (cgroup/connect4, cgroup/connect6, cgroup/sendmsg4,
cgroup/sendmsg6), policy generation 2 (3 rule(s), ready=true)
...
egress: ... armed_denied=1 map_full=0 (VERIFIED DENIAL(S) — an armed rule
returned -EPERM)
```

A copy of the harness with only that grep corrected (`egress enforcement:
ARMED`) reran the full suite: **13/13 `EXECUTED AND PASSED`**, including
`traffic.armed_denies_tcp4`, `traffic.armed_denies_udp4_sendmsg`,
`traffic.armed_denies_tcp6` (all `EPERM`), `traffic.armed_allows_other_port`
(`CONNECT_OK`), `counter.shadow_hit`, and `counter.armed_denial`.

The original harness result and the corrected rerun are both preserved. The
corrected run is additional evidence; it does not erase the original
classification.

### 5.2 BPF-LSM guarded file

With `mode=Observe` and one guarded inode:

| Phase | Operation | Result |
|---|---|---|
| Shadow (`arm=false`) | read, control read | `ALLOWED` |
| Armed (`arm=true`) | pre-opened read | `DENIED:1` |
| Armed | pre-opened write | `DENIED:1` |
| Armed | `ftruncate` | `DENIED:1` |
| Armed | `fchmod` | `DENIED:1` |
| Armed | fresh read | `DENIED:1` |
| Armed | fresh write | `DENIED:1` |
| Armed | unrelated control read | `ALLOWED` |
| Armed | `cat` on guarded file | `Operation not permitted` |

This proves both the shadow/armed transition and enforcement through
pre-opened and freshly opened descriptors on the guarded inode.

### 5.3 Kill responder

Isolated throwaway cgroup and victim, `mode = "enforce"`, `arm = false`,
`kill_takedown_attacker = true`, `require_anchored_identity = true`,
`protect_self = true`. The victim ran as uid 65534 and ignored SIGTERM, so its
survival is meaningful.

- An external attacker sent `SIGTERM` at the protected victim.
- Warden logged:
  `ENFORCED: SIGKILL via pidfd_send_signal ... critical endpoint:self_tamper action=killed pid=16520`.
- Attacker wait status: **137** (`SIGKILL`).
- Protected victim: **survived**.
- Unprotected control victim and its sender: **no Warden kill**; the control
  victim ended only because its sender's ordinary `SIGTERM` reached it.

This is one representative positive case plus one negative control. PID reuse,
protected-comm spoofing, other kill flags and disarm were not exercised.

## 6. Bounded soak

Configuration: shipped `hardened` profile in `observe` mode, with the app
selector pointed at a throwaway cgroup and a bridge pointed at a dead loopback
port. Synthetic load: shell execs, file create/rename/delete cycles, and
loopback TCP connections, all inside the throwaway cgroup.

Run: **300 s under load + 60 s after a graceful stop/restart**, 38 samples.

| Metric | Value |
|---|---|
| Samples | 38 |
| Activity | ~1,337 shell execs, ~6,098 file cycles, ~3,176 connections, 0 activity errors |
| CPU (whole soak) | 4.06% average; 9.8% maximum 10 s interval |
| RSS | 33,960 KB → 39,920 KB; restart 36,792 KB, flat for 60 s |
| File descriptors | 80–82 |
| Threads | 2 throughout |
| Ring drops | **0** in every sample and after restart |
| Spool | 36,305 B / 19 lines → 2,258,872 B / 1,177 lines |
| Spool after restart | 2,696,495 B / 1,405 lines |
| Findings lost | **0** (`total_lost=0`) |
| Restart recovery | **1,181** spooled findings recovered |
| Graceful SIGTERM exit | **3.462 s** |
| SIGHUPs survived | 2 |

Findings produced: 1,292 `endpoint:process_creation` (1,274 of them
`shell_in_app_cgroup`), 76 `endpoint:self_tamper`, 34 `endpoint:self_degraded`
and 4 `endpoint:network_intel`. There were 0 malformed spool lines.

### Honest interpretation of the soak

- **Ring drops and loss:** no drops and no lost findings in this run. This is a
  5-minute observation, not a throughput guarantee.
- **Memory:** RSS is flat during steady-state activity but steps at each
  SIGHUP: about +4.5 MB after the first reload and +0.9 MB after the second,
  with no growth between reloads. A fresh process starts at 36.8 MB. Two
  reloads are too few to distinguish bounded warm-up from slow per-reload
  retention, so **reload-memory stability is `PARTIAL`** and a longer
  reload-cycling soak is required before claiming it.
- **`self_tamper`:** the 76 findings were caused by the harness itself reading
  `/proc/<warden>` (`awk`, `stat`, `ls`) while `protect_self = true`. One
  reached `critical` because the reader resolved to `/usr/bin/mawk` outside the
  app cgroup. In `observe` mode nothing was killed. This is the self-protection
  feature working on instrumentation, not a Warden crash or instability.
- **`self_degraded`:** the 34 findings are the deliberately dead bridge
  (`Connection refused`) reporting `pending_on_disk`, `replay_failed_since_last_report`
  and `total_lost = 0`. This is expected back-pressure reporting, not a failed
  delivery claim.
- **Restart:** the process recovered the spool, continued sampling with 2
  threads and ~80 FDs, and exited gracefully again. No orphaned process,
  cgroup or namespace remained.

## 7. What this does and does not prove

**Supported by this campaign**

- The exact `2d674f2` binary builds reproducibly, loads 31/31 BPF programs and
  links without verifier errors, and survives startup, reload, shutdown and
  restart across all four shipped profiles.
- Observe mode is stable under sustained synthetic process/file/network load:
  no ring drops, no lost findings, no crash, no FD or thread growth, and a
  graceful stop.
- Representative enforcement paths work live: armed cgroup egress denial
  (TCP4/UDP4/TCP6), armed BPF-LSM guarded-file denial through pre-opened and
  fresh descriptors, and a takedown kill that hits only the anchored sender.
- Warden reports its own gaps honestly: missing `set*id` probes are `DEGRADED`,
  map drift is `DRIFT`, self-test items are `NOT_RUN`, and bridge failure is
  `self_degraded` with `total_lost = 0`.

**Not supported**

- A production or "fully qualified" claim. The full enforcement matrix,
  multi-kernel behavior, 24-hour soak, PID-reuse races, disarm paths and real
  Sentinel delivery are not covered.
- A claim that the official privileged Rust test ran. It did not: the VM has no
  Rust toolchain. The live tests are a substitute for this campaign only.
- A claim that the source passes the project's format gate. It does not at
  `2d674f2`.
- A claim that the dead-bridge soak proves Sentinel delivery. It proves local
  spool/recovery only.
- Any statement about the 25 modified files in the dirty worktree.

## 8. Release recommendation

**Safe release designation: `v0.1.0-alpha.1`, pinned to commit `2d674f2`, for
observe-first lab evaluation only.** This is the existing prepared candidate
designation; this campaign does not mint a new version and does not change
`Cargo.toml`.

Conditions attached to that designation:

1. **Do not tag or publish from `2d674f2` while `cargo fmt --check` fails.** The
   behavior is stable in the tested scope, but the repository's own CI runs
   `cargo fmt --all -- --check` first and would fail. Resolve formatting in a
   separate, reviewable change and rerun the source gates; do not mix it into
   this report or into the user's uncommitted work.
2. Keep the shipped safe defaults: `mode = "observe"`, `enforce.arm = false`,
   all kill responders off, egress disabled/unarmed, and no bridge in the
   public example.
3. Treat enforcement as lab-validated, not production-authorized. Do not enable
   kill or armed file/egress enforcement on a host whose false-positive profile
   has not been observed first.
4. Publication remains `RELEASE_BLOCKED` under the existing
   `WARDEN_FINAL_RELEASE_DECISION.md` until the external private-reporting,
   hosted-CI and publication actions are completed by a maintainer.

In short: **the tested binary is stable in its lab scope and is a reasonable
Alpha lab candidate at `2d674f2`; it is not production-qualified, and the
source tree needs a formatting-only pass before any hosted-CI release gate can
go green.**

## 9. Evidence

Compact, committed evidence lives in
`evidence/stability_qualification_2d674f2/`. The full raw bundle, including
multi-megabyte logs and the 2.7 MB spool, is kept outside the repository at
`/home/anonymous/warden-qual-evidence/`. See
`docs/release/WARDEN_STABILITY_EVIDENCE_MANIFEST_2d674f2.md` for file-by-file
provenance, commands and SHA-256 sums.

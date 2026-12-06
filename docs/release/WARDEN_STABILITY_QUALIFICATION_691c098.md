# WARDEN — Stability Qualification and Beta Candidate for `691c098`

**Lab-stability verdict in the tested scope: `PASS_WITH_LIMITATIONS`.**
**Beta candidate: `v0.1.0-beta.1` — private, observe-first lab evaluation only.**
**Production qualification: `NOT_QUALIFIED` (unchanged).**
**Public publication: `RELEASE_BLOCKED` (unchanged).**

Prepared 2026-12-02. This report qualifies one exact commit and one exact
artifact, not the dirty working tree. It is a lab record, not a production
authorization and not a public release notice.

## 1. Qualified artifact

| Item | Value |
|---|---|
| Code commit | `691c0987e8412d50e52d32eed03913e1fea38bd3` — *Warden: observe anonymous RWX mmap via security_mmap_file* |
| Branch / remote | `main` / `origin/main` at `691c098` during testing |
| Test host | Debian 13, kernel `6.12.107+deb13-amd64` |
| Active LSMs | `lockdown,capability,landlock,yama,apparmor,bpf,ima,evm` |
| Release binary | `target/release/warden`, 6,261,816 bytes, ELF PIE |
| Binary SHA-256 | `3d28a64795e8c5393f996ea4d3b7105835eceaadd71a41d2223a7b7fd93dedb3` |
| Embedded eBPF object | 1,272,024 bytes, fnv-1a `6610d0bf5a612d93` |
| eBPF object SHA-256 | `43940bc967b6f621d8746faf526ce02c385e07cfefc6c605ad161bbc68f300ba` |
| Installed binary | `/usr/local/sbin/warden`, same SHA-256 on the VM |
| Live config | `/etc/warden/warden.toml`, SHA-256 `a1a4ed5558beaf7a3d8f5392b4400e7aebd86f677cc95a3c20a670ffbfe8eec8`, mode `0640` |

The local release binary and the binary installed on the VM have the same
SHA-256, and the VM's `/proc/<pid>/exe` resolved to that file while the service
was running. The binary's build line names the same embedded object size and
fnv-1a digest as the shipped `bpf/warden.bpf.o`.

### What changed in this commit

Kernel BTF marks the LSM `mmap_file` argument `file` as trusted, so the previous
`if (file == NULL)` anonymous-mapping branch was pruned by the verifier and
anonymous `mmap(PROT_WRITE|PROT_EXEC)` was never observed. `691c098`:

- keeps the LSM `mmap_file` hook for file-backed mappings only;
- adds `kprobe/security_mmap_file` to observe anonymous RWX `mmap`;
- reuses the existing `WARDEN_MPROTECT` event kind with `aux2=2` and the
  `filename="mmap_anon_rwx"` decoder mapping;
- adds a structural regression test that the anonymous path uses the kprobe and
  the LSM hook does not emit `WARDEN_MPROTECT`;
- changes no event ABI: no new kind, ring slot, `WARDEN_KIND_SLOTS` or
  `CFG_SLOT_COUNT` change.

## 2. Method and isolation

- Local gates ran on the clean exact commit: `make bpf`, `cargo fmt --all --
  --check`, `cargo clippy --all-targets --all-features --locked -- -D
  warnings`, `cargo test --locked`, and `cargo build --release --locked`.
- Live tests ran as root on the disposable Debian VM against the installed
  `691c098` binary. The production `warden` service was stopped only for the
  duration of each privileged test and restored by cleanup traps.
- Enforcement tests used throwaway cgroup-v2 leaves, a throwaway network
  namespace, compiled throwaway processes, and root-owned temporary
  directories. Test configs were never placed under a uid-1000-owned parent,
  because Warden correctly refuses that.
- The live `/etc/warden/warden.toml` was never edited; its hash is unchanged
  before and after the campaign.
- The soak pointed the bridge at a dead loopback port (`127.0.0.1:9`) so local
  spooling and recovery were exercised without sending data to a real Sentinel
  endpoint.
- After every test the production service was restored and re-checked. Final
  state: `active`, `MainPID=39476`, `NRestarts=0`, `ExecMainStatus=0`.

## 3. Gate-by-gate results

Status vocabulary: `PASS`, `PARTIAL`, `UNKNOWN`, `NOT_RUN`, `FAIL`.
`SKIP`/`NOT_RUN` is never counted as a pass.

| # | Gate | Status | Evidence |
|---|---|---|---|
| 1 | Clean build of exact commit | `PASS` | Binary `3d28a647…`, object `43940bc9…` |
| 2 | Formatting | `PASS` | `cargo fmt --all -- --check` exit 0 |
| 3 | Clippy | `PASS` | `cargo clippy --all-targets --all-features --locked -- -D warnings` exit 0 |
| 4 | Unit/integration tests | `PASS` | `cargo test --locked`: **980 passed, 0 failed, 2 ignored** |
| 5 | eBPF object build | `PASS` | `make bpf` exit 0; 36 programs / 20 observational sensors in the contract |
| 6 | Four profiles generate and validate | `PASS` | `essential`, `balanced`, `advanced`, `hardened`: `--check --strict`, `--config-plan`, `--health`, `--self-test` all exit 0 |
| 7 | Live four-profile matrix (observe) | `PASS` | Attach, health, self-test, safe `SIGCONT` self-tamper, SIGHUP, SIGTERM, restart: 4/4 profiles |
| 8 | BPF attach and inventory | `PASS` (map drift `PARTIAL`) | **32/32** programs and **32/32** links matched; 0 verifier errors; six BPF-LSM hooks loaded; `warden_on_mmap` kprobe present |
| 9 | Anonymous RWX `mmap` detection | `PASS` | Two controlled anonymous RWX triggers produced `memory_op=mmap_anon_rwx` and `reason=mprotect_rwx_violation`; non-RWX control produced none |
| 10 | `mprotect(RWX)` regression | `PASS` | Controlled trigger produced `memory_op=mprotect`; same Mprotect counter slot |
| 11 | BPF-LSM guarded file | `PASS` | Shadow allowed; armed denied pre-opened read/write/`ftruncate`/`fchmod`, fresh open/read/write, `cat`, and file-backed `mmap`; control read and control `mmap` allowed |
| 12 | Egress shadow and armed denial | `PASS` | 13/13 classifications `EXECUTED AND PASSED`; armed TCP4/UDP4/TCP6 `EPERM`; non-matching port allowed; shadow and armed counters proven |
| 13 | Kill responder | `PASS` (one representative case) | Protected victim survived; sender SIGKILLed via `pidfd_send_signal`, wait status 137; unprotected control not killed by Warden |
| 14 | Fork/exec/exit storm | `PASS` | Exec/fork/exit counters advanced by 808/751/752; 0 drops in every lifecycle slot; ring 2,344 received / 0 dropped; agent survived |
| 15 | Bounded soak + restart | `PASS` (reload-memory `PARTIAL`) | 300 s loaded + 60 s post-restart; 38 samples; 0 ring drops; graceful stop 2.790 s; spool recovered after restart |
| 16 | Official `scripts/test-privileged.sh` | `NOT_RUN` | Test VM has no Rust toolchain (`cargo`/`rustc`); live tests substitute for this campaign only |
| 17 | Full enforcement matrix | `PARTIAL` | Representative LSM, egress and kill cases only; PID reuse, disarm, other kill flags, reboot-after-arm and every hook combination are not covered |
| 18 | Credential `set*id` attempt coverage | `PARTIAL` | 0/6 probes present in the embedded object; Warden reports `DEGRADED`; verified `commit_creds` state remains available |
| 19 | Map inventory | `PARTIAL` | Known `maps DRIFT (1 missing)` / map-identity drift warning; maps work, but the inventory is not clean |
| 20 | Multi-kernel / multi-distro | `UNKNOWN` | One Debian 13 kernel `6.12.107` only |
| 21 | Long-duration soak | `UNKNOWN` | No 24-hour or 48–72-hour run; this was 300 s + 60 s |
| 22 | Real Sentinel delivery | `NOT_RUN` / `BLOCKED` | No authorized endpoint, tenant or credential in this campaign; dead-bridge spool/recovery only |
| 23 | Production qualification | `NOT_QUALIFIED` | Existing project decision stands; this campaign does not upgrade it |

## 4. Live four-profile matrix

All four profiles were generated by the installed `691c098` binary, run as
manual agents in `observe` mode, then the service was restored.

| Profile | Config SHA-256 | Check | Plan | Health | Self-test | SIGCONT | SIGHUP | SIGTERM | Restart |
|---|---|---|---|---|---|---|---|---|---|
| `essential` | `5b39d817…` | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| `balanced` | `82fed2e7…` | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| `advanced` | `5efd384f…` | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| `hardened` | `d7475a15…` | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |

Per profile:

- Startup line: `warden starting: mode=Observe`.
- Six BPF-LSM enforcing hooks attached: `file_open`, `file_permission`,
  `mmap_file`, `inode_unlink`, `inode_rename`, `inode_setattr`.
- Inventory: **32 expected / 32 observed** programs and **32 expected / 32
  observed** links, 0 missing, 0 unexpected, 0 verifier errors.
- `--health` and `--self-test` exited 0. Self-test reported live pipeline items
  as `NOT_RUN`, not `PASS`.
- A harmless `SIGCONT` at the agent produced an `endpoint:self_tamper` finding.
- SIGHUP applied the policy and the process survived; SIGTERM exited cleanly;
  a second start attached again.
- Each profile logged the known `set*id` `DEGRADED` warning, not a verifier or
  load failure.

## 5. Anonymous RWX `mmap` proof

The probe ran in a dedicated root-owned directory with its own config and
spool. Existing unrelated `mprotect_anon_exec` findings were excluded from the
target count.

| Step | Result | Mprotect event counter | Drops |
|---|---|---|---|
| Non-RWX control: anonymous RW `mmap`, then `mprotect(R)` | No target event | `1` (pre-existing only) | 0 |
| `mprotect(RWX)` | `memory_op=mprotect`, `reason=mprotect_rwx_violation`, critical | `2` | 0 |
| Anonymous `mmap(RWX)` trigger 1 | `memory_op=mmap_anon_rwx`, `reason=mprotect_rwx_violation`, critical | `3` | 0 |
| Anonymous `mmap(RWX)` trigger 2 | `memory_op=mmap_anon_rwx`, `reason=mprotect_rwx_violation`, critical | `4` | 0 |

Three target findings were extracted to
`evidence/691c098-beta/probe3/memory-findings.jsonl`: one `mprotect` (pid
31438) and two anonymous `mmap` (pids 31462 and 31487). The per-kind counter
for the Mprotect slot rose exactly `1→2→3→4` with `0` drops. This is the live
proof that the new kprobe observes the anonymous case that the LSM hook could
not.

## 6. BPF-LSM guarded file

With `mode=Observe` and one guarded inode:

| Phase | Operation | Result |
|---|---|---|
| Shadow (`arm=false`) | pre-opened read, control read | `ALLOWED` |
| Shadow | file-backed `mmap` on secret / control | `ALLOWED` / `ALLOWED` |
| Armed (`arm=true`) | pre-opened read | `DENIED:1` |
| Armed | pre-opened write | `DENIED:1` |
| Armed | `ftruncate` | `DENIED:1` |
| Armed | `fchmod` | `DENIED:1` |
| Armed | fresh open/read | `DENIED:1` |
| Armed | fresh open/write | `DENIED:1` |
| Armed | file-backed `mmap` on pre-opened secret fd | `DENIED:1` |
| Armed | control read | `ALLOWED` |
| Armed | control file-backed `mmap` | `ALLOWED` |
| Armed | `cat` on guarded file | `Operation not permitted` |

The armed spool contained 13 guarded-access findings, including a denied
`hook=mmap`, `denied=true` record for the guarded inode. This proves both the
shadow/armed transition and enforcement through pre-opened and freshly opened
descriptors.

## 7. Egress enforcement

The isolated harness ran with a root-owned work directory. (An earlier attempt
whose work directory was under a uid-1000-owned parent was refused by Warden's
config-integrity check; that was a harness defect and is not counted.)

All 13 classifications were `EXECUTED AND PASSED`:

- `config.arm_without_enable`: refused `arm=true` with `enabled=false`.
- `config.root_cgroup_rejected`: refused `/sys/fs/cgroup` as `egress.cgroup_path`.
- `config.default_inert`: empty config accepted, egress disabled by default.
- `traffic.baseline_no_agent`: `CONNECT_OK`.
- `environment.client_in_test_cgroup`: client ran in the throwaway cgroup.
- `traffic.shadow_allows`: `CONNECT_OK`; startup log said `SHADOW`.
- `counter.shadow_hit`: kernel `egress_stats` recorded a shadow DENY match.
- `traffic.armed_denies_tcp4`: `CONNECT_ERR:1` (`EPERM`).
- `counter.armed_denial`: kernel `egress_stats` recorded an armed denial.
- `traffic.armed_allows_other_port`: `CONNECT_OK`.
- `traffic.armed_denies_udp4_sendmsg`: `SEND_ERR:1` (`EPERM`).
- `traffic.armed_denies_tcp6`: `CONNECT_ERR:1` (`EPERM`).

This is representative cgroup-scoped enforcement, not a host firewall and not
an exhaustive egress matrix.

## 8. Kill responder

Isolated throwaway cgroup and victim, `mode = "enforce"`, `arm = false`,
`kill_takedown_attacker = true`, `require_anchored_identity = true`,
`protect_self = true`. The victim ran as uid 65534 and ignored SIGTERM, so its
survival is meaningful.

- External attacker sent `SIGTERM` at the protected victim (pid 35467).
- Warden logged:
  `ENFORCED: SIGKILL via pidfd_send_signal ... critical endpoint:self_tamper action=killed pid=35484`.
- Attacker wait status: **137** (`SIGKILL`).
- Protected victim: **survived**.
- Unprotected control sender: **alive**; the unprotected control victim ended
  only because the sender's ordinary `SIGTERM` reached it.

This is one representative positive case plus one negative control. PID reuse,
protected-comm spoofing, other kill flags, repeated events and disarm were not
exercised.

## 9. Fork/exec/exit storm

A process storm ran in observe mode with `protect_self=false`:

| Counter (kind) | Before | After | Delta |
|---|---:|---:|---:|
| Exec (1) | 14 | 822 | +808 |
| Fork (17) | 15 | 766 | +751 |
| Exit (18) | 13 | 765 | +752 |
| Mprotect (19) | 1 | 1 | 0 (no RWX in this test) |

All four drop counters stayed `0`. The agent logged 4
`endpoint:process_creation` findings, remained alive, and logged
`ringbuf: clean — 2344 received, 0 dropped`. Three lifecycle programs
(`warden_on_fork`, `warden_on_exit`, `warden_on_exec`) were live. There were no
optional-hook, verifier or BPF-load error lines.

## 10. Bounded soak and restart

Configuration: freshly generated `hardened` profile in `observe` mode, app
selector pointed at a throwaway cgroup, bridge pointed at a dead loopback port.
Synthetic load: shell execs, file create/rename/delete cycles and loopback TCP
connections, all inside the throwaway cgroup.

Run: **300 s under load + 60 s after a graceful stop/restart**, 38 samples.

| Metric | Value |
|---|---|
| Samples | 38 |
| Activity | ~1,394 shell execs, ~6,561 file cycles, ~3,391 connections, 0 activity errors |
| RSS | 34,288 KB → 40,060 KB; restart 36,844 KB, flat for 60 s |
| File descriptors | 82–83 |
| Threads | 2 throughout |
| Ring drops | **0** in every sample and after restart |
| Spool | 34,475 B / 18 lines → 2,405,502 B / 1,250 lines at end of load |
| Spool after restart | 2,903,884 B / 1,509 lines |
| Restart recovery | **1,253** spooled findings recovered |
| Graceful SIGTERM exit | **2.790 s** |
| SIGHUPs survived | 2 |

Findings produced: 1,395 `endpoint:process_creation` (1,380 of them
`shell_in_app_cgroup`), 76 `endpoint:self_tamper`, 34 `endpoint:self_degraded`
and 4 `endpoint:network_intel`. There were 0 malformed spool lines.

### Honest interpretation of the soak

- **Ring drops and loss:** no drops and no malformed findings in this run. This
  is a 5-minute observation, not a throughput guarantee.
- **Memory:** RSS is flat between reloads but steps at each SIGHUP: about
  +5.0 MB after the first reload and +0.8 MB after the second. A fresh process
  starts at 36.8 MB. Two reloads are too few to distinguish bounded warm-up
  from slow per-reload retention, so **reload-memory stability is `PARTIAL`**.
- **`self_tamper`:** the 76 findings were caused by the harness itself reading
  `/proc/<warden>` while `protect_self = true`. In `observe` mode nothing was
  killed. This is self-protection working on instrumentation, not a crash.
- **`self_degraded`:** the 34 findings are the deliberately dead bridge
  reporting back-pressure (`Connection refused`), not a delivery claim.
- **Restart:** the process recovered the spool, continued sampling with 2
  threads and ~82 FDs, and exited gracefully again. No orphaned process,
  cgroup or namespace remained.

## 11. Final host state

After cleanup and service restore:

- `/usr/local/sbin/warden` SHA-256 `3d28a647…`, 6,261,816 bytes, mode `0755`.
- `/etc/warden/warden.toml` SHA-256 `a1a4ed55…`, mode `0640`, `mode=observe`,
  `protect_self=true`, `arm=false`, `kill_takedown_attacker=false`.
- `warden.service`: `active`, `MainPID=39476`, `NRestarts=0`,
  `ExecMainStatus=0`.
- 32 `warden_*` BPF programs loaded, including `warden_on_mmap`,
  `warden_on_fork`, `warden_on_exit`, `warden_on_exec` and the six BPF-LSM
  hooks.
- No leftover test cgroups or network namespaces.
- VM clone `/home/debian/Project` at `691c098` with a clean worktree.

## 12. What this does and does not prove

**Supported by this campaign**

- The exact `691c098` binary builds, loads 32/32 attached BPF programs and
  links without verifier errors, and survives startup, reload, shutdown and
  restart across all four shipped profiles.
- Anonymous `mmap(RWX)` is now observed live through the new
  `security_mmap_file` kprobe, with the existing Mprotect event ABI unchanged.
- Observe mode is stable under sustained synthetic process/file/network load:
  no ring drops, no malformed findings, no crash, no FD or thread growth, and a
  graceful stop.
- Representative enforcement paths work live: armed cgroup egress denial
  (TCP4/UDP4/TCP6), armed BPF-LSM guarded-file denial through pre-opened and
  fresh descriptors including `mmap`, and a takedown kill that hits only the
  anchored sender.
- Warden reports its own gaps honestly: missing `set*id` probes are `DEGRADED`,
  map drift is `DRIFT`, self-test items are `NOT_RUN`, and bridge failure is
  `self_degraded` with no lost-finding claim.

**Not supported**

- A production or "fully qualified" claim.
- A claim that the official privileged Rust test ran. It did not: the VM has no
  Rust toolchain. The live tests are a substitute for this campaign only.
- A claim that the full enforcement matrix, multi-kernel behavior, a 24-hour
  soak, PID-reuse races, disarm paths or real Sentinel delivery were exercised.
- A claim that the dead-bridge soak proves Sentinel delivery. It proves local
  spool/recovery only.
- A claim that public release is unblocked. The external private-reporting,
  public-repository and hosted-CI gates remain open.

## 13. Beta decision

**Decision: ship `v0.1.0-beta.1` as a private, observe-first lab beta pinned to
the exact `691c098` artifact above.** The beta is shipped to the private
`origin` remote and tagged there; the public `github` remote and any public
release channel are left untouched.

Conditions attached to the beta:

1. Keep the safe defaults: `mode = "observe"`, `enforce.arm = false`, all kill
   responders off, egress disabled/unarmed, and no bridge in the public
   example.
2. Treat enforcement as lab-validated, not production-authorized. Do not arm
   kill or file/egress denial on a host whose false-positive profile has not
   been observed first.
3. Do not describe this beta as production-qualified, fully matrix-tested,
   multi-kernel, 24-hour-soak-tested or real-Sentinel-delivery-tested.
4. Public publication remains `RELEASE_BLOCKED` under
   `WARDEN_FINAL_RELEASE_DECISION.md` until a maintainer enables and tests a
   real private vulnerability-reporting channel, creates the public repository
   from a sanitized export, and runs hosted CI.
5. Any later code change invalidates this artifact-bound report and requires a
   fresh build, fresh live evidence and a new manifest.

In short: **the tested binary is stable in its lab scope and is a reasonable
private Beta lab candidate at `691c098`; it is not production-qualified, and
public release remains blocked.**

## 14. Evidence

Compact evidence is committed under `Warden/evidence/691c098-beta/`:

| Path | Contents |
|---|---|
| `probe3/` | Anonymous RWX `mmap` and `mprotect` console, agent log, config, spool, `memory-findings.jsonl` |
| `lsm/` | Guarded-file console, agent log, config, spool, restore evidence |
| `matrix/` | Four-profile console, all per-profile logs/checks/plans/health/self-test, generated configs |
| `targeted/` | Fork/exec/exit storm console, agent log, config, restore |
| `egress/` | Egress console, harness artifacts, restore |
| `kill/` | Kill responder console, agent log, config, victim source, summary, restore |
| `soak/` | Soak console, 38-sample TSV, both agent logs, spool, config, activity log, restore |
| `scripts/` | Exact harness scripts used, including the commit-specific wrappers |
| `SHA256SUMS` | File-by-file hashes for the evidence bundle |

See `WARDEN_STABILITY_EVIDENCE_MANIFEST_691c098.md` for provenance, commands
and artifact hashes.

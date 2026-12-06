# WARDEN — Stability Evidence Manifest for `2d674f2`

This manifest records the provenance, commands, classifications and hashes of
the evidence behind
`docs/release/WARDEN_STABILITY_QUALIFICATION_2d674f2.md`.

It qualifies **one exact commit**: `2d674f2`. It does **not** qualify the dirty
`main` worktree (25 modified Rust files plus a modified
`docs/release/EVIDENCE_MANIFEST.md`, left untouched), and it does not upgrade
production qualification or publication status.

## 1. Artifact identity

| Item | Value |
|---|---|
| Commit | `2d674f2` |
| Clean worktree | `/home/anonymous/warden-qual-2d674f2` (detached, outside `/tmp`) |
| Binary SHA-256 | `613cac9b21d1c2fb7c1f583263967ae99f878e4c31cd346a034d6128e68b164f` |
| Embedded eBPF object | 1,268,256 bytes; fnv-1a `5b5950755ce82532` |
| Test host | Debian 13, kernel `6.12.107+deb13-amd64`, glibc 2.41 |
| Test host LSMs | `lockdown,capability,landlock,yama,apparmor,bpf,ima,evm` |
| Maximum required GLIBC symbol | `GLIBC_2.39` |
| Production service | `warden`, config `/etc/warden/warden.toml`, restored active after every test |

## 2. Full raw bundle (not committed)

The complete raw evidence, including multi-megabyte logs and the 2.7 MB spool,
is outside the repository:

```
/home/anonymous/warden-qual-evidence/
  build/                                  cargo test/clippy/fmt logs
  configs/                                four generated profile configs
  live-matrix/logs/                       per-profile agent, health, self-test, restart logs
  phase6/original/                        original Phase 6 workdir + shadow.log
  phase6/original-captured/               re-captured original Phase 6 workdir
  phase6/patched/                         corrected Phase 6 workdir + console
  phase6/patched-captured/                re-captured corrected Phase 6 workdir
  lsm/console.txt                         corrected LSM guarded-file console
  enforcement/kill-warden-kill-cHiXs5/    kill test: config, victim, full Warden log, summary
  enforcement/soak-warden-soak-ScfK70/    soak: config, samples, full logs, spool, activity
  kill_responder_test.sh
  soak_test.sh
  lsm_guard_test.sh
  phase6_patched.sh
  phase6_patch.diff
  capture_consoles.sh
  live_profile_matrix.sh
```

The compact copy committed here contains the consoles, configs, scripts,
summaries, samples and decisive log extracts. It intentionally omits the full
agent logs and the spool; those remain in the raw bundle above for audit.

## 3. Committed evidence index

All paths are relative to
`evidence/stability_qualification_2d674f2/`. `SHA256SUMS` covers every file in
this directory except itself; verify with:

```sh
cd evidence/stability_qualification_2d674f2 && sha256sum -c SHA256SUMS
```

### Consoles

| File | What it proves | Status |
|---|---|---|
| `consoles/live-matrix-console.txt` | Four-profile live matrix: check, plan, health, self-test, safe `SIGCONT` self-tamper, SIGHUP, SIGTERM, restart | 4/4 `PASS`, 0 `FAIL`/`BLOCKED` |
| `consoles/phase6-original-console.txt` | Unmodified Phase 6 egress harness | 12 `EXECUTED AND PASSED`, 1 `BLOCKED BY ENVIRONMENT` (stale harness grep) |
| `consoles/phase6-patched-console.txt` | Phase 6 copy with only the stale ARMED grep corrected | 13/13 `EXECUTED AND PASSED` |
| `consoles/lsm-console.txt` | BPF-LSM guarded file, shadow and armed | `PASS` |

### Configs

| File | SHA-256 | Use |
|---|---|---|
| `configs/essential.toml` | `34987cba…` | shipped profile, `--check`/`--config-plan`/`--config-validate` |
| `configs/balanced.toml` | `1fc44e6c…` | shipped profile |
| `configs/advanced.toml` | `00c41b69…` | shipped profile |
| `configs/hardened.toml` | `0fe1cca7…` | shipped profile; base for the soak after app/bridge edits |

These are byte-identical to the configs installed at `/etc/warden/qual/` on the
test host at run time (verified by SHA-256 before and after the matrix).

### Summaries and samples

| File | What it contains |
|---|---|
| `summaries/kill/summary.txt` | kill test: attacker wait status 137, victim survived, restored service |
| `summaries/kill/kill.toml` | `mode = "enforce"`, `kill_takedown_attacker = true`, `require_anchored_identity = true` |
| `summaries/kill/victim.c` | throwaway victim that ignores SIGTERM and drops to uid 65534 |
| `summaries/soak/summary.txt` | 300 s + 60 s, 38 samples, 3.462 s stop, spool size/lines |
| `summaries/soak/samples.tsv` | every RSS/CPU/FD/thread/spool/ring-drop sample |
| `summaries/soak/activity.txt` | ~1,337 execs, ~6,098 file cycles, ~3,176 connections, 0 errors |
| `summaries/soak/soak.toml` | hardened profile with throwaway app selector and dead bridge |
| `summaries/soak/check.out` | `--check --strict` output for the soak config |
| `summaries/soak/restore.txt` | service restored active after the soak |

### Extracts

| File | What it contains |
|---|---|
| `extracts/kill-enforcement-lines.txt` | `ENFORCED: SIGKILL via pidfd_send_signal … action=killed pid=16520` and arming lines |
| `extracts/soak-lifecycle-lines.txt` | startup, SIGHUP reload, ring-clean lines, shutdown |
| `extracts/soak-restart-lifecycle-lines.txt` | 1,181-finding recovery, ring-clean lines, shutdown |
| `extracts/bpf-attach-lines-essential.txt` | 31/31 programs and links, six LSM hooks, zero verifier errors |
| `extracts/live-profile-lifecycle-lines.txt` | per-profile startup, 31/31 attach inventory, and `0 dropped in-kernel` shutdown for all four profiles |
| `extracts/phase6-original-shadow-log.txt` | raw original Phase 6 log proving `ARMED`, hooks 4/4, generation 2, `armed_denied=1` |
| `extracts/phase6-patched-shadow-log.txt` | raw corrected Phase 6 log |
| `extracts/cargo-test-output.txt`, `.exit` | 979 passed, 0 failed, 2 ignored; exit 0 |
| `extracts/cargo-clippy-output.txt`, `.exit` | clippy exit 0 |
| `extracts/cargo-fmt-check.txt` | `cargo fmt --check` diff; exit 1 |

### Scripts

| File | Role |
|---|---|
| `scripts/live_profile_matrix.sh` | runs the four shipped profiles live and restores the service |
| `scripts/phase6_patched.sh` | copy of `scripts/phase6_privileged_validation.sh` with one corrected grep |
| `scripts/phase6_patch.diff` | the one-line diff between original and corrected harness |
| `scripts/lsm_guard_test.sh` | guarded-file LSM shadow/armed test |
| `scripts/kill_responder_test.sh` | isolated kill test with throwaway victim, attacker and control |
| `scripts/soak_test.sh` | bounded soak, activity driver, SIGHUP/restart, sampling |
| `scripts/capture_consoles.sh` | re-captures Phase 6 consoles and the matrix with guaranteed restore |

## 4. Commands

Run from the clean worktree unless noted.

```sh
# Build and source gates
cargo build --release --locked
cargo test --locked
cargo clippy --all-targets --locked -- -D warnings
cargo fmt --check

# Four-profile config validation (on the VM, configs in /etc/warden/qual)
warden --check --strict --config /etc/warden/qual/<profile>.toml
warden --config-plan --config /etc/warden/qual/<profile>.toml
warden --config-validate --strict --config /etc/warden/qual/<profile>.toml

# Live profile matrix (on the VM, as root; stops/restores the service)
sudo bash /home/debian/warden-qual/live_profile_matrix.sh

# Egress enforcement (on the VM, as root)
sudo bash /tmp/phase6_privileged_validation.sh WORKDIR /usr/local/sbin/warden
sudo bash /tmp/phase6_patched.sh WORKDIR /usr/local/sbin/warden

# Guarded-file LSM (on the VM, as root)
sudo bash /tmp/lsm_guard_test.sh

# Kill responder (on the VM, as root; throwaway cgroup + restore trap)
sudo bash /tmp/kill_responder_test.sh

# Bounded soak (on the VM, as root; throwaway cgroup + restore trap)
sudo bash /tmp/soak_test.sh 300 60
```

## 5. Classification summary

| Case | Classification |
|---|---|
| Build exact commit | `PASS` |
| `cargo test --locked` | `PASS` (979/0/2) |
| Clippy | `PASS` |
| `cargo fmt --check` | `FAIL` (9 hunks, 7 files) |
| Four-profile config generation/validation | `PASS_WITH_WARNINGS` |
| Four-profile live matrix | `PASS` |
| BPF attach/inventory | `PASS` (map drift `PARTIAL`) |
| Credential `set*id` probes | `PARTIAL` (0/6 probes, reported `DEGRADED`) |
| Egress shadow/armed | `PASS` (original harness 12/13 + raw proof; corrected 13/13) |
| BPF-LSM guarded file | `PASS` |
| Kill responder | `PASS` (one positive case + negative control) |
| Bounded soak + restart | `PASS` (reload-memory `PARTIAL`) |
| Official `scripts/test-privileged.sh` | `NOT_RUN` (no Rust toolchain on the VM) |
| Full enforcement matrix | `PARTIAL` |
| Multi-kernel / multi-distro | `UNKNOWN` |
| Real Sentinel delivery | `NOT_RUN` / `BLOCKED` |
| Production qualification | `NOT_QUALIFIED` |

## 6. Honest limitations

1. The soak ran for 5 minutes plus 60 seconds, not 24 hours. It supports a
   bounded-stability claim, not a long-duration guarantee.
2. RSS steps at each SIGHUP by about +4.5 MB then +0.9 MB, with no growth
   between reloads. Two reloads cannot distinguish bounded warm-up from slow
   per-reload retention; longer reload cycling is required.
3. Only one kernel (`6.12.107+deb13-amd64`) and one distribution were tested.
4. The enforcement matrix is representative, not exhaustive: one armed LSM
   shape, representative egress rules, and one kill case. PID reuse, disarm,
   spoofed protected comms and the other kill flags are not covered.
5. The official privileged Rust test did not run because the VM has no `cargo`
   or `rustc`. The live tests are a campaign substitute, not that test.
6. The dead bridge intentionally produced `self_degraded` findings; it proves
   local spool and recovery, not Sentinel delivery.
7. The 76 `self_tamper` findings were caused by the harness reading
   `/proc/<warden>` while `protect_self = true`. One reached `critical`; in
   observe mode nothing was killed. This is instrumentation-induced
   self-protection, not a crash.
8. `cargo fmt --check` fails at `2d674f2`. The behavior is stable in the tested
   scope, but the repository's CI format gate would be red. Fix formatting in a
   separate change before a hosted-CI release; do not mix it with this report or
   with the user's uncommitted work.
9. The 25 modified Rust files and `docs/release/EVIDENCE_MANIFEST.md` in the
   dirty worktree were not built, tested or qualified.

## 7. Reproduction notes

- Test configs must live in a root-owned directory (Warden refuses a parent
  owned by uid 1000). `/etc/warden/qual` was used and removed after the
  campaign.
- Run tests outside `/tmp`: an earlier `/tmp` attempt produced six
  path-sensitive failures caused by Warden's own staging rule, not by a test
  defect.
- The system service must be stopped before a manual privileged agent starts,
  and restored afterward. Every harness in `scripts/` restores it even on
  failure.
- The corrected Phase 6 harness differs from the repository copy by exactly one
  grep (`SIGHUP: egress arm=true` → `egress enforcement: ARMED`); see
  `scripts/phase6_patch.diff`. The repository harness was not modified.

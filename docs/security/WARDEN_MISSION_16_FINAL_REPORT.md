# WARDEN MISSION 16 — Final Engineering Closure Report

- Mission: Mission 16 final closure across configuration UX, installation,
  validation, kernel/eBPF, network, SENTINEL, performance, security, docs and
  consolidated final gate.
- Report timestamp: after final gate completion at `2026-11-23T15:44:43Z`.
- Authority: branch `main`, HEAD `8c813d5910c4c705ea4131baa8aeb922bd1d3e85`.
- Evidence index: `Warden/evidence/m16/M16_14_evidence_index.md`.
- Operator guide: `Warden/docs/security/WARDEN_MISSION_16_OPERATOR_GUIDE.md`.

## 1. Executive summary and verdict

Mission 16 is closed with **one canonical configuration engine**, a
preview-first guided installer, schema anchoring, explicit capability-aware
profiles, and an honest CLI surface that is dispatched before daemon config
load. The existing architecture, working subsystems, M15 evidence and all
unrelated uncommitted work were preserved. No greenfield rewrite, no competing
health/telemetry system and no new SENTINEL protocol were introduced.

All 15 labelled checks in the authoritative consolidated final gate returned
`exit=0` (`M16_13_final_gate.txt`): whitespace, format, compile, 716 tests,
clippy, release build, both shell regressions, config validation, legacy
`--check`, artifact integrity, read-only self-test on a safe `0640` copy, local
SENTINEL collector selftest, backend clock-lineage stored-event tests, and VM
post-cleanup state. Privileged attach and six-hook volume accounting were
measured only in the disposable Debian 13 VM; the installed service stayed
active with `MainPID=19319` and `NRestarts=0` throughout.

**Final verdict: `COMPLETED_WITH_LIMITATIONS`.**
**Readiness classification: `LAB_VALIDATED`.**

This is not a qualification claim. Live SENTINEL platform delivery remains
`BLOCKED`, additional kernel environments remain `BLOCKED`, long-duration soak
remains `UNKNOWN`, and armed kill/LSM/egress enforcement is `NOT_RUN` in M16 by
design.

## 2. Mission scope and preservation

The work stayed inside the existing `Warden/` architecture:

- `src/config_engine.rs` is the single new engine used by the new CLI surface;
  it serializes and re-parses the same `Config` the daemon loads.
- `src/main.rs` gained one-question-per-run operations before daemon config
  load, so a broken deployed file cannot block validation or recovery.
- `--doctor`, `--check`, `--health`, the installer, CI and documentation were
  extended rather than replaced.
- The M15 BPF object was not regenerated. Its size, SHA-256 and FNV-1a are
  unchanged: 1,243,776 bytes,
  `5e0508c09746ff3e96234fca65a5cc658efc3c8c266e1006ef0c720bbf0e7e4a`,
  `0x12b9ea8166db40df`.
- M15's report and evidence were left untouched; M15 remains
  `COMPLETED_WITH_LIMITATIONS` / `LAB_VALIDATED` historical evidence.

Prohibited operations were not used: no `git reset --hard`, `git clean -fd`,
destructive checkout, history rewrite, commit, push, tag or publish. The
baseline had 193 modified/untracked paths; the final gate recorded 201 before
the final report was added, with unrelated Backend/Frontend/deploy/wallet work
still present.

## 3. Baseline and authority

Baseline evidence (`M16_00_*`, `M16_01_*`, `M16_02_*`):

- HEAD `8c813d5910c4c705ea4131baa8aeb922bd1d3e85`, branch `main`.
- Initial `git status --short`: 193 paths; `git diff --check`: clean.
- Baseline tests were green (644 unit tests plus integration binaries, 0 failed,
  1 ignored) but baseline clippy had 5 retained findings. Those 5 were fixed in
  `src/c2.rs` and `src/doctor.rs`; no unrelated lint churn was introduced.
- Host capability summary stayed honest: `btf=VERIFIED`, `cgroup_v2=VERIFIED`,
  `bpffs=VERIFIED`, `bpf_lsm=VERIFIED`, `perf_gate=UNAVAILABLE`,
  `process_capabilities=VERIFIED`, all six hook prototypes `VERIFIED`, and
  `bpf_syscall=UNKNOWN` because the planner does not call `bpf()`.

Intermediate format drift was found and fixed (`M16_06_interim_fmt.txt` →
`M16_06_fmt_fixed.txt`). Both the first gate tooling error and the one real
mirror-drift failure were retained rather than hidden; see section 13.

## 4. Canonical configuration engine and UX

`Warden/src/config_engine.rs` implements five profiles:

| Profile | Detective surface | Enforcement | Intended use |
|---|---|---|---|
| `essential` | core sensors only; C2, socket snapshot and volume off | observe-only | first deployment / unfamiliar host |
| `balanced` | C2, bounded `/proc` snapshot, volume only when every measured prerequisite is `VERIFIED` | observe-only | ordinary servers |
| `advanced` | all rule knobs explicit; shorter snapshot cadence | observe-only | hand tuning |
| `hardened` | full detective surface + BPF-LSM readiness reporting | observe-only; no invented path/uid, no arm | high-value hosts |
| `custom` | validates an existing document in place | whatever the file says | review and migration |

All generated profiles write `schema_version = 1`, `mode = "observe"`, responders
off, `enforce.arm = false`, `egress.enabled = false` and `egress.arm = false`.
No silent kill responder, LSM arm, cgroup egress denial, bridge credential or
invented guarded-file path is produced. Capability states remain `VERIFIED`,
`UNAVAILABLE`, `UNSUPPORTED` or `UNKNOWN`; an unmeasured fact is never promoted
to `PASS`.

`src/config.rs` gained `CURRENT_SCHEMA_VERSION = 1` and
`LEGACY_SCHEMA_VERSION = 0`. A file with no `schema_version` still loads as
legacy v0, so existing deployments are not broken. Nine engine unit tests plus
the CLI regression `scripts/tests/test_config_engine_cli.sh` cover this surface.

## 5. Installation, validation, migration, rollback and drift

The guided installer (`Warden/scripts/install_wizard.sh`) extends `make install`:

- preview by default; applying requires typing `INSTALL`, `--yes` or
  `--unattended`;
- root required to apply; unprivileged preview and `--test-mode` restricted to
  `/tmp` are supported;
- config is preserved on reinstall and uninstall;
- `systemctl` is called only with explicit `--enable-service`;
- regression evidence covers initial root refusal, unattended `/tmp` apply,
  idempotent reinstall and uninstall-preserving-policy.

Validation (`M16_04_config_validate.txt`) reports `PASS_WITH_WARNINGS` for the
repository sample. The warnings are truthful: mode `0664` is group/world
writable, and app cgroup matchers are empty while app-only judgement is on.
`config/warden.toml` mode was restored to its original `0664`; `--self-test`
correctly reports `configuration_permissions=FAIL` for that tracked file, while
the safe `0640` copy passes (`M16_04_self_test_safe_copy.txt`). The file mode was
not silently changed to manufacture a pass.

Migration (`M16_04_migrate.txt`) validated before write, created a timestamped
backup, preserved mode and reported `validation_status=PASS`. Rollback
(`M16_04_rollback_refusal.txt`) refused an unsafe backup with the exact message:
`refusing rollback: the backup arms kill or denial behavior; restore it manually only after reviewing shadow findings`.
Baseline/drift (`M16_04_baseline.txt`, `M16_04_drift_*.json`) stored no secret or
config body; unchanged rows are `PASS`, a modified content fingerprint is
`DRIFT`, and in-memory policy, ring counters, spool and bridge delivery are
explicitly `NOT MEASURED`.

## 6. CLI, doctor, health and regression integration

The new flags are one question per run and run before daemon config load:
`--profile-list`, `--profile`, `--config-validate`, `--config-plan`,
`--config-baseline`, `--config-drift`, `--config-migrate`, `--config-rollback`
and `--self-test`. Parser mutual-exclusion checks were added, and `--strict` is
accepted with `--config-validate`.

`--doctor` and `--health` were not replaced. Doctor still reports measured
kernel/procfs facts and explicitly refuses to claim hook attachment; health
still prints `cannot see/…` where a map read or journal access would be needed.
The final gate ran both shell regressions against the debug binary, and the VM
re-ran them against the freshly built release binary (`M16_08_vm_cli_checks.txt`):
all passed with `MainPID=19319`, `NRestarts=0` unchanged.

CI was extended with the Warden config-engine/installer regression step, and
Makefile targets `config-check`, `install-wizard`, `self-test` and `test-cli`
were added.

## 7. Kernel and eBPF privileged validation

Privileged work happened only in the disposable libvirt VM `debian13`,
kernel `6.12.107+deb13-amd64`, with recovery snapshot `m15_baseline` (not used).
The host stayed unprivileged (`EUID=1000`, `CapEff=0x0`).

- VM baseline (`M16_06_vm_baseline.txt`): installed service active,
  `MainPID=19319`, `NRestarts=0`, 65 total programs, 4 `warden_vol_*` programs,
  2 `net_volume` maps, binary MD5 `5bd23d60eb92556219e1b26e8cbc1b58`, config
  MD5 `41e43da2b7ef4eee05f48307e652f5e4`, object SHA-256 unchanged.
- Ten changed userspace files were copied with host/VM MD5 parity
  (`M16_07_source_transfer.txt`); only the release userspace binary was rebuilt.
- A throwaway root-owned observer loaded six `warden_vol_*` programs with IDs
  `239`–`244` and created volume maps `78`/`86` while the installed service's
  four programs remained attached.
- Cleanup (`M16_10_vm_cleanup_and_privileged_validation.txt`) killed only the
  exact throwaway PID, removed the isolated cgroup, and returned to 4 volume
  programs and 2 maps with unchanged service and hashes.
- Root strict validation of the throwaway config was `PASS_WITH_WARNINGS`.
  Unprivileged validation of the same file was `FAIL` because
  `perf_gate=UNAVAILABLE`; this split is retained as a real capability boundary,
  not converted into a pass.

No host firewall, service, boot, SSH or Secure Boot setting was changed. Armed
kill, LSM denial and cgroup egress denial were `NOT_RUN` in M16.

## 8. Network and volume evidence

Controlled loopback traffic was run only inside `/sys/fs/cgroup/m16traffic`.
Raw and derived evidence is in `M16_09_vm_privileged_live_validation.txt`:

- per-hook invocation deltas: `tcp_sendmsg +3671`, `tcp_cleanup_rbuf +6669`,
  `udp_sendmsg +632`, `udp_recvmsg +862`, `udpv6_sendmsg +7`,
  `udpv6_recvmsg +7`;
- cgroup `24163` volume row after traffic: `bytes_out=21399`, `ops_out=60`,
  `bytes_in=19263`, `ops_in=58`;
- `refused_new_cgroups` stayed `0`, `successful_bumps` rose by `11848`.

These are kernel hook/accounting counters, not wire bytes, packets, per-flow
volume or a universal threshold. They confirm attach plus landed map updates on
one Debian 13 kernel only. No packet-level, DNS payload, SNI, ALPN or QUIC
capability was added, and the SENTINEL wire schema was unchanged.

## 9. SENTINEL boundary

No new SENTINEL protocol, endpoint, event kind or credential path was introduced.
The existing clock lineage (`observed_at_unix_ms`, `kernel_event_ts_ns`,
`kernel_event_unix_ms`, `kernel_event_clock`, `event_time_clock`) and whole-batch
rejection behavior were rechecked, not redesigned:

- `python3 scripts/live_bridge_check.py selftest` exercised the local collector
  contract with synthetic requests: MAC checks, replay/refusal, duplicate
  handling and heartbeat sequence (`SELFTEST PASS`).
- Backend `sentinel/tests/test_host_ingest.py` ran in the final gate: **68
  passed**, covering clock conversion, kernel-stamped envelopes, clock labels
  and contradictory/wrong-typed clock lineage refusal through stored records.
- These are local/stored-event facts. Live platform delivery is `BLOCKED`
  because no real tenant, key or endpoint was authorised. `--self-test` reports
  SENTINEL connectivity as `NOT_RUN`/`NOT_APPLICABLE`, never `PASS`.

## 10. Performance and soak

Performance was measured safely in the VM with the generated `essential`
observe-only profile and a 60 s loopback UDP/TCP/exec workload in an isolated
cgroup (`M16_11_vm_performance_measurement.txt`,
`M16_12_vm_performance_ring_metrics.txt`):

- 3,888 workload iterations;
- 32,797 ring submissions, 0 drops for this workload, drop ratio `0.000000`;
- 3.400 s agent CPU over a 71.861 s measurement window (4.73% of one CPU);
- +732 KiB RSS;
- VM-wide vmstat was recorded but is explicitly not agent attribution;
- a co-resident installed agent was present and is stated as measurement
  interference.

These numbers are one-VM observations, not throughput limits, service-level guarantees,
universal drop thresholds or a soak result. Long-duration soak remains
`UNKNOWN`; no fabricated benchmark was added.

## 11. Security review

The M16 security delta was reviewed in
`docs/security/warden_threat_model.md` §6 and
`docs/security/warden_phase7_egress_enforcement.md` §8. Key controls:

- generated profiles cannot arm killing, LSM denial or egress denial;
- validation flags group/world-writable config, unread keys under `--strict`,
  capability mismatches and unsafe arming combinations;
- migration validates before write, backs up, preserves mode and is idempotent;
- rollback refuses safety-sensitive backups and writes a new safety backup;
- drift baselines omit credentials and name unmeasured runtime state;
- installer defaults to preview and preserves policy on reinstall/uninstall;
- the planner's `UNKNOWN` is never collapsed into a pass.

Residual risks are documented: the tracked sample remains `0664`; a safe-by-
validation backup can still be outdated; co-resident agents perturb measurements;
and an unprivileged planner can legitimately see a weaker perf gate than the
root daemon. No unsafe enforcement change was authorised or performed.

## 12. Documentation and operator handover

Updated: `README.md`, `DESIGN.md`,
`Warden/docs/security/warden_coverage_matrix.md`,
`Warden/docs/security/warden_threat_model.md`,
`Warden/docs/security/warden_phase7_egress_enforcement.md`,
`Warden/scripts/LIVE_VALIDATION.md` §24, and the two repository-level mirrors
that the parity test checks. The M16 delta was added to the canonical docs and
then synced to the mirrors after the one real gate failure.

`Warden/docs/security/WARDEN_MISSION_16_OPERATOR_GUIDE.md` answers all 15
operator questions with real commands: scope, profile choice, safe generation,
validation, dry-run, migration, drift, rollback, self-test, install/reinstall/
uninstall, doctor/health checks, VM revalidation, SENTINEL boundary, performance
interpretation and residual limitations.

## 13. Consolidated final gate and evidence ledger

Authoritative evidence: `Warden/evidence/m16/M16_13_final_gate.txt` (started
`2026-11-23T15:34:30Z`, finished `2026-11-23T15:44:43Z`).

| Check | Result |
|---|---|
| A `git diff --check` | `exit=0` |
| B `cargo fmt --check` | `exit=0` |
| C `cargo check --all-targets --offline` | `exit=0` |
| D `cargo test --offline` | `exit=0`; 716 passed, 0 failed, 1 ignored |
| E `cargo clippy --all-targets --offline -- -D warnings` | `exit=0` |
| F `cargo build --release --offline` | `exit=0` |
| G config-engine CLI regression | `exit=0` |
| H installer CLI regression | `exit=0` |
| I `--config-validate --strict` on sample | `exit=0` (`PASS_WITH_WARNINGS`) |
| J legacy `--check --strict` on sample | `exit=0` |
| K artifact SHA-256 | `exit=0`; M15 digest unchanged |
| L self-test on safe `0640` copy | `exit=0` |
| M local SENTINEL collector selftest | `exit=0` (`SELFTEST PASS`) |
| N backend stored-event clock tests | `exit=0`; 68 passed |
| O VM post-cleanup state | `exit=0`; active, `MainPID=19319`, `NRestarts=0`, 4 volume programs, 2 maps, hashes unchanged |

Retained negative gate evidence:

- `M16_13_final_gate_path_error.md`: first attempt used a relative evidence path
  after `cd Warden` and executed no checks.
- `M16_13_final_gate_initial_mirror_drift.txt`: second attempt found one real
  failure — the repository coverage-doc mirror had not received the M16 delta.
  The canonical and mirror docs were synced and the full gate rerun clean.

The full evidence map is `M16_14_evidence_index.md`; the final worktree/M16 file
inventory is `M16_15_final_inventory.md`.

## 14. Limitations, blocks, unknowns and not-run items

| Area | Status | Boundary |
|---|---|---|
| Live SENTINEL platform delivery | `BLOCKED` | no authorised real tenant/key/endpoint; local collector and stored-event evidence only |
| Additional kernels/distributions | `BLOCKED` | only Debian 13 `6.12.107+deb13-amd64` was available for privileged validation |
| Long-duration soak | `UNKNOWN` | 60 s measured workload only; no universal threshold or production SLO |
| Armed kill / BPF-LSM denial / cgroup egress denial in M16 | `NOT_RUN` | no unsafe enforcement on an active host; historical M15 evidence retained |
| `bpf_syscall` capability | `UNKNOWN` | planner deliberately does not call `bpf()` |
| Unprivileged `net_volume` validation on host | `FAIL` | `perf_gate=UNAVAILABLE`; root VM validation is a separate, measured fact |
| Tracked sample permissions | `FAIL` in self-test | `config/warden.toml` remains historical `0664`; safe `0640` copies were used for evidence |
| Co-resident agents during VM performance | `PARTIAL` | known measurement perturbation; disclosed with the numbers |

No status above was upgraded to `PASS` to improve the final appearance.

## 15. Final verdict and release readiness

Mission 16 is **closed**. The configuration engine, installer, CLI, structural
gates, documentation and one privileged VM kernel/network validation pass are
complete; the consolidated final gate is green. The remaining gaps are external
or deliberately out of scope, not hidden failures.

- **Final verdict:** `COMPLETED_WITH_LIMITATIONS`
- **Readiness classification:** `LAB_VALIDATED`
- **Not a qualification declaration:** live SENTINEL delivery, multi-kernel
  coverage, long-duration soak and armed enforcement remain bounded as in
  section 14.

No commit, push, tag, publication, reset, clean or destructive checkout was
performed. The final tree and inventory are recorded in
`Warden/evidence/m16/M16_15_final_inventory.md`.

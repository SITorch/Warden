# WARDEN MISSION 16 — Evidence Index

Compiled after the consolidated final gate finished at
`2026-11-23T15:44:43Z`. All paths are relative to
`Warden/evidence/m16/` unless stated otherwise. Statuses are evidence labels,
not a rewrite of history: retained failures and `UNKNOWN`/`BLOCKED` facts stay
visible.

## Authority and baseline

| Artifact | Purpose | Result / status |
|---|---|---|
| `M16_00_head.txt` | Baseline commit | `8c813d5910c4c705ea4131baa8aeb922bd1d3e85` |
| `M16_00_branch.txt` | Baseline branch | `main` |
| `M16_00_initial_git_status.txt` | Pre-existing worktree inventory | 193 paths (all preserved; no clean/reset/checkout) |
| `M16_00_diff_check.txt` | Baseline whitespace check | empty output = clean |
| `M16_01_baseline_cargo_test.txt` | Baseline test suite | 644 passed + integration binaries, 0 failed, 1 ignored |
| `M16_01_baseline_fmt.txt` | Baseline format check | warning about unused `net.timeout` user config key; no source diff |
| `M16_01_baseline_clippy.txt` | Baseline lint | `FAIL`: 5 retained findings; all later fixed in `src/c2.rs` / `src/doctor.rs` |
| `M16_01_final_mission_work_matrix.md` | Mission work mapping | M16 scope recorded; M15 left historical |
| `M16_02_architecture_security_baseline.md` | Architecture/security baseline | existing boundaries recorded, not replaced |

## Configuration engine and CLI surface

| Artifact | Purpose | Result / status |
|---|---|---|
| `M16_03_config_engine_tests.txt` | New engine/unit regression runs | all selected unit groups `ok`; 9 config-engine unit tests included |
| `M16_03_clippy_after_engine.txt` | Lint after engine work | clean |
| `M16_04_profile_list.json` | Five profile contracts | `essential`, `balanced`, `advanced`, `hardened`, `custom` |
| `M16_04_profile_balanced.toml` | Generated balanced document | complete TOML, `schema_version = 1`, observe-only |
| `M16_04_config_validate.txt` | Strict validation of repository sample | `PASS_WITH_WARNINGS`; warnings about `0664` mode and empty app cgroup matchers |
| `M16_04_check_strict.txt` | Legacy `warden --check --strict` | `config OK (mode=Observe)`; same warnings, no kernel load |
| `M16_04_config_plan.json` | Dry-run plan | `SIMULATION ONLY`; no `bpf()`/service action |
| `M16_04_baseline.txt` | Drift baseline | secret-free fingerprint, mode, schema, capabilities, service state |
| `M16_04_drift_unchanged.json` | Drift comparison, unchanged file | rows `PASS` |
| `M16_04_drift_changed.json` | Drift comparison, modified file | content fingerprint row `DRIFT`; other rows still measured honestly |
| `M16_04_migrate.txt` | Legacy-to-v1 migration | `changed=true`, timestamped backup, `validation_status=PASS` |
| `M16_04_rollback_refusal.txt` | Safety refusal | exact error: `refusing rollback: the backup arms kill or denial behavior; restore it manually only after reviewing shadow findings` |
| `M16_04_self_test.txt` | Self-test on tracked sample | `configuration_permissions=FAIL` because sample mode is `0664`; retained deliberately |
| `M16_04_self_test_safe_copy.txt` | Self-test on `0640` copy | `configuration_permissions=PASS`; sensor load/startup/pipeline `NOT_RUN`; bridge `NOT_APPLICABLE` |

## Installer and shell regressions

| Artifact | Purpose | Result / status |
|---|---|---|
| `M16_05_cli_regression.txt` | Config-engine CLI regression | `ok: config engine CLI regression passed` |
| `M16_05_installer_regression.txt` | Installer wizard regression | `ok: installer wizard regression passed` |
| `M16_05_install_wizard_initial_root_refusal.txt` | Unprivileged apply attempt | correct `ERROR: installation requires root (euid=1000)` |
| `M16_05_install_wizard_unattended.txt` | `/tmp`-only apply | config written `0640`; no service enable/start |
| `M16_05_install_wizard_idempotent.txt` | Reinstall | existing config preserved; preview still safe |
| `M16_05_install_wizard_uninstall.txt` | Uninstall | binary/unit/docs removed; policy preserved |

## Formatting recovery and isolated VM baseline

| Artifact | Purpose | Result / status |
|---|---|---|
| `M16_06_interim_fmt.txt` | First interim format check | real source diffs found; fixed by `cargo fmt` |
| `M16_06_interim_check.txt` | Interim compile check | exit 0 |
| `M16_06_interim_clippy.txt` | Interim lint | clean |
| `M16_06_fmt_fixed.txt` | Format check after fix | clean |
| `M16_06_vm_baseline.txt` | VM baseline before privileged work | Debian 13, `6.12.107+deb13-amd64`, service active `MainPID=19319`, `NRestarts=0`, 65 programs, 4 `warden_vol_*`, 2 `net_volume` maps, object SHA-256 unchanged |
| `M16_07_source_transfer.txt` | Changed userspace source copied to VM | host/VM MD5 parity for all 10 files; BPF object untouched |
| `M16_07_vm_release_build.txt` | Release rebuild in VM | exit 0; object unchanged |
| `M16_08_vm_cli_checks.txt` | Release-binary CLI checks in VM | `--version`, `--doctor`, profile generation, strict validation, plan, self-test and both shell regressions all exit 0; service unchanged |

## Privileged live validation and performance (disposable VM only)

| Artifact | Purpose | Result / status |
|---|---|---|
| `M16_09_vm_privileged_live_validation.txt` | Throwaway observer attach + traffic | programs `239`–`244` attached; maps `78`/`86` created; six hook deltas `+3671`, `+6669`, `+632`, `+862`, `+7`, `+7`; cgroup `24163` row `bytes_out=21399`, `ops_out=60`, `bytes_in=19263`, `ops_in=58`; installed service stayed active. Unprivileged strict validation in this run was `FAIL` because `perf_gate=UNAVAILABLE` — retained, not relabelled |
| `M16_10_vm_cleanup_and_privileged_validation.txt` | Exact-PID cleanup and privilege split | root validation `PASS_WITH_WARNINGS`; unprivileged `FAIL` (same perf gate reason); throwaway PID killed; cgroup removed; back to 4 volume programs/2 maps; service `MainPID=19319`, `NRestarts=0`; hashes unchanged |
| `M16_11_vm_performance_measurement.txt` | 60 s observe-only load | 3888 iterations; 3.400 s agent CPU over 71.861 s; +732 KiB RSS; ring maps identified; cleanup back to baseline; no threshold claimed |
| `M16_12_vm_performance_ring_metrics.txt` | Derived ring counters | 32,797 submitted, 0 dropped, drop ratio `0.000000` for this workload only |

## Final gate and retained gate failures

| Artifact | Purpose | Result / status |
|---|---|---|
| `M16_13_final_gate_path_error.md` | First gate attempt | relative evidence path after `cd Warden`; **no checks executed**; retained as a tooling error |
| `M16_13_final_gate_initial_mirror_drift.txt` | Second gate attempt | one real failure: repository-level coverage-doc mirror lacked the M16 delta; fixed by syncing canonical doc before rerun |
| `M16_13_final_gate.txt` | Authoritative consolidated final gate | 15 labelled checks, all `exit=0`; 716 tests passed, 0 failed, 1 ignored; artifact SHA-256 unchanged; VM post-cleanup state confirmed |
| `M16_14_evidence_index.md` | This index | evidence map |
| `M16_15_final_inventory.md` | Final worktree/M16 file inventory | final status, no destructive git operations, no commit/push/tag/publish |

## Integrity and preservation notes

- HEAD remained `8c813d5910c4c705ea4131baa8aeb922bd1d3e85` on `main`; the pre-existing 193-path worktree grew only through explicit M16 work and evidence (201 paths at final gate before the final report).
- No `git reset --hard`, `git clean -fd`, destructive checkout, history rewrite, commit, push, tag or publish was performed.
- M15 report and evidence were not modified. The M15 BPF object stayed at 1,243,776 bytes, SHA-256 `5e0508c09746ff3e96234fca65a5cc658efc3c8c266e1006ef0c720bbf0e7e4a`, FNV-1a `0x12b9ea8166db40df`.
- The host stayed unprivileged (`EUID=1000`, `CapEff=0x0`); all privileged attach, traffic and map work happened only in the disposable `debian13` VM.

# Campaign changed-file inventory

Base commit: `dbad50704cf6d60b571edddec9b616ae60ac8e16`
Authoritative source: `/home/anonymous/Desktop/Project/Warden`
Branch: `feature/warden-deep-network-intelligence-01`
Working-tree state: all campaign edits remain **uncommitted and unstaged**.

This inventory names the files touched by this campaign. Several of these files
already contained substantial owner work at baseline; the inventory therefore
records **campaign edits inside a file**, not ownership of the whole file. No
worktree, clone, branch, reset, stash, clean, commit, push, merge, tag, release,
or deployment action was performed.

| Path | Status | Campaign phases | Campaign change |
|---|---|---|---|
| `Warden/src/secure_fs.rs` | New | 1, 7 | Trusted descriptor-aware read/append/atomic-write module; `openat2`/`openat` fallback, `O_NOFOLLOW`, opened-inode owner/mode/type checks, held-dirfd `renameat`, `TrustPolicy::config/spool/audit` and test-only `evidence`. |
| `Warden/src/config.rs` | Modified | 1, 7 | `Config::load` moved to trusted read; fixtures use safe modes; one clippy-equivalent arithmetic update. |
| `Warden/src/config_engine.rs` | Modified | 1, 7 | Validator reads the same opened inode through `audit()`; migration/rollback clamp inherited loose modes to `0600`; trusted `atomic_write`; imports adjusted. |
| `Warden/src/deliver.rs` | Modified | 1, 3 | Spool open/rewrite moved to trusted descriptor IO; `spool_failed` counter added; telemetry test call sites updated. |
| `Warden/src/loader.rs` | Modified | 2 | Per-hook LSM/network state, `NetworkHookCoverage`, optional four-half connect/accept attach table with degradation, rollback of confirmed LSM links on incomplete attachment, `attach_one_kprobe`, public `LSM_PROGRAMS`. |
| `Warden/src/telemetry.rs` | Modified | 3 | `PipelineCounters::measured/unknown`, honest degraded claim, `TelemetryReport::live(..., extra_claims)`, partial-measurement and real-sensor-claim tests. |
| `Warden/src/detect.rs` | Modified | 4, 5, 6 | `VisibilityLedger`, `judge_and_drain` single seam, persistence observations carrying `actor_starttime`, and tests for silent-but-observed tamper, drain equivalence, and PID recycling. |
| `Warden/src/persistence.rs` | Modified | 6 | Actor identity bound to `(pid, starttime)` where measured; `Observation` carries start time; recycled PID does not inherit a prior actor. |
| `Warden/src/main.rs` | Modified | 2, 3, 4, 5, 7 | Per-hook state logging, measured pipeline counters, real sensor claims, `live_hook_reattach_check` UNKNOWN claim, visibility log, consolidated drain seam, decode delta state, safe-mode fixtures. |
| `Warden/src/health.rs` | Modified | 7 | Fixture config now uses owner-only mode so the trusted loader is not the subject of the parse test. |
| `Warden/tests/accept_flow_abi.rs` | Modified | 2, 8 | Literal attach assertion replaced with format-stable assertions over the optional accept pair table and degrading attach seam. |
| `Warden/tests/connect_outcome_abi.rs` | Modified | 2, 8 | Literal attach assertion replaced with format-stable assertions over the optional connect verdict pair table and degrading attach seam. |
| `Warden/tests/uplink_identity_gate.rs` | Modified | 7, 8 | Process-level `--check` fixtures now create a private `0700` directory and `0600` config instead of relying on world-writable `/tmp`. |

Evidence, reports, and supporting documents created under:

- `Warden/evidence/foundation_trust_advanced_security/`
- `Warden/docs/security/WARDEN_FOUNDATION_TRUST_AND_ADVANCED_SECURITY_MATURITY_FINAL_REPORT.md`
- `Warden/docs/security/WARDEN_TRUST_AND_VISIBILITY_ARCHITECTURE.md`
- `Warden/docs/security/WARDEN_SENSOR_CAPABILITY_MATRIX.md`
- `Warden/docs/security/WARDEN_TELEMETRY_PIPELINE_ACCOUNTING.md`
- `Warden/docs/security/WARDEN_RUNTIME_HARDENING_ASSESSMENT.md`
- `Warden/docs/security/WARDEN_DETECTION_COVERAGE_RECONCILIATION.md`

No license, enforcement default, kernel object, deployment descriptor, or
release artifact was changed for this campaign. The `bpf/` object files shown as
modified in the repository baseline are owner WIP inherited at the base commit
and were not rebuilt or replaced by this campaign.

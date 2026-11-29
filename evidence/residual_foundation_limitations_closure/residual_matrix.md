# Residual Finding Matrix — RIC-001 … RIC-010

Campaign `WARDEN-RESIDUAL-FOUNDATION-LIMITATIONS-CLOSURE-02`.
Original campaign baseline: monorepo HEAD `dbad50704cf6d60b571edddec9b616ae60ac8e16`,
branch `feature/warden-deep-network-intelligence-01`. GitHub landing: base
`82e3169`, port commit `391dc46`, PR #22 merged as `ed302a0`. All ten hypotheses
were confirmed present in Phase 0 (`phases/phase0.md`); none was
`ALREADY_RESOLVED`.

Verdict vocabulary: `COMPLETE` / `COMPLETE_WITH_LIMITATIONS` / `BLOCKED_BY_SOURCE`
/ `BLOCKED_BY_ENVIRONMENT` / `ALREADY_RESOLVED` / `NOT_APPLICABLE_WITH_EVIDENCE`.
No finding is blocked: every one was changed in existing source and verified by
a focused suite plus the integrated suite.

| ID | Residual defect confirmed at baseline | Closure authority (source) | Disposition | Evidence |
|----|----------------------------------------|----------------------------|-------------|----------|
| RIC-001 | Actor correlation merged two records whenever a pid matched, even when one side carried no measured start time; `None` anchors could be promoted from another row. | `src/persistence.rs::same_measured_actor()` at line 214 — only `(Some(a), Some(b))` with `a == b` merges. | `COMPLETE` | `tests/phase_persistence_focused.txt` (PID reuse, unknown→measured→unknown, distinct anchors) |
| RIC-002 | Evidence provenance had no per-record kernel anchor, so a finding could be stronger than the evidence it came from; old serialized rows would have deserialized an anchor as `0`. | `src/persistence.rs::EvidenceRecord.actor_starttime` (line 206, `#[serde(default)]`) and `attribution_confidence` (line 255). | `COMPLETE` | `tests/phase_persistence_focused.txt` (legacy JSON → `null`, confidence word, round-trip) |
| RIC-003 | `stat_in_dir()` collapsed `ENOENT` and unreadable stat errors into "absent", turning an `EACCES`/`EIO` into a false clean result. | `src/secure_fs.rs::stat_in_dir()` at line 404 returns `io::Result<Option<stat>>`; only `ENOENT` is `Ok(None)`, everything else propagates. | `COMPLETE` | `tests/phase_secure_fs_focused.txt` (stat error propagation, confirmed absence) |
| RIC-004 | Metadata (`fchmod`) could be issued after the sync that was claimed to make the file durable; a post-rename parent `fsync` failure caused blind replay of already-published bytes. | `src/secure_fs.rs::atomic_write()` at line 502 with typed `WriteOutcome` at line 48. | `COMPLETE` | `tests/phase_secure_fs_focused.txt` (ordered metadata/sync, `PublishedUnconfirmed`, no replay) |
| RIC-005 | Temp-name collisions could unlink a file owned by another writer; bounded collision handling was absent. | `src/secure_fs.rs::atomic_write()` — `MAX_TEMP_ATTEMPTS = 4`, never unlinks an `EEXIST` temp. | `COMPLETE` | `tests/phase_secure_fs_focused.txt` (collision handling, concurrent writers, symlink/FIFO rejection) |
| RIC-006 | A single aggregate `TelemetryState` masked operational degradation behind a declared coverage gap and had no maintenance TTL; an empty/unknown state could read as healthy. | `src/telemetry.rs` lines 149–228 (`OperationalHealth`, `CoverageCompleteness`, `MeasurementConfidence`, `MaintenanceWindow`, `VisibilityDimensions`), `visibility_dimensions()` line 388; wire block in `src/bridge.rs`. | `COMPLETE` | `tests/phase_telemetry_focused.txt`; re-validated under hostile config/DNS in `tests/phase7_bridge.txt` |
| RIC-007 | Pipeline telemetry reported lifetime totals and hard-coded zero for stages with no counter; delivery pressure and durable replay failure were invisible or mislabelled as loss. | `src/detect.rs::enrichment_counts()` line 754, `src/deliver.rs` `queue_full`/`replay_failed` lines 137–140 and `self_finding()` line 184, `src/main.rs` delta reporting line 1548. | `COMPLETE` | `tests/phase4_telemetry.txt`, `phase4_detect.txt`, `phase4_deliver.txt`, `phase4_bridge.txt` |
| RIC-008 | No read-only BPF reconciliation: a blanket unknown claim stood in for attachment verification, and a failed kernel walk could look like an empty clean inventory. | `src/loader.rs` `BpfSnapshot` line 836, `BpfInspection` line 863, `reconcile_bpf()` line 1064; `src/main.rs` claims at line 1584. | `COMPLETE_WITH_LIMITATIONS` | `tests/phase5_loader.txt`; limitations in `limitations.md` |
| RIC-009 | A lifecycle finding could carry `starttime = None` even when every evidence record agreed on a measured anchor; no single authority decided the anchor. | `src/persistence.rs::measured_actor_anchor()` line 275; `src/detect.rs::persistence_finding()` line 1386. | `COMPLETE` | `tests/phase6_persistence.txt`, `tests/phase6_detect.txt` |
| RIC-010 | No wire-visible cross-subsystem identity check; a weak finding could not be distinguished from its own strong evidence, and a bare-pid kill fallback could run without proof. | `src/bridge.rs::identity_consistency()` line 588 (wire field line 686); `src/respond.rs::fallback_proof_sufficient()` line 478 and `Action::NotApplied` line 66. | `COMPLETE_WITH_LIMITATIONS` | `tests/phase6_bridge.txt`, `tests/phase7_respond.txt`, `tests/phase7_bridge.txt` |

## Aggregates

- Findings closed in source: **10 / 10**.
- `COMPLETE`: 8. `COMPLETE_WITH_LIMITATIONS`: 2 (RIC-008, RIC-010).
- `BLOCKED_BY_SOURCE`: 0. `BLOCKED_BY_ENVIRONMENT`: 0. `ALREADY_RESOLVED`: 0.
  `NOT_APPLICABLE_WITH_EVIDENCE`: 0.

## Why RIC-008 and RIC-010 carry limitations

- RIC-008: kernel link enumeration uses aya 0.13.1's `loaded_links()`, which is
  public but `#[doc(hidden)]`; perf-event kprobes/tracepoints may not expose a
  link id. Program-id reconciliation is complete and read-only, but continuous
  link verification and automatic reattachment are explicitly **not** claimed.
- RIC-010: the `not-applied` fallback gate is proven by a pure table and by the
  shipped default (`mode = "observe"`, `require_anchored_identity = true`). A
  live EPERM/ENOSYS pidfd downgrade cannot be forced under the shipped systemd
  unit, so no live enforcement test was added and no authority was expanded.

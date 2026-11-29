# Changed-File Inventory

Historical baseline/final snapshots from the original campaign in the owner's
local monorepo worktree are preserved in `baseline/` and explained by
`baseline/README.md`. At that time HEAD was unchanged at
`dbad50704cf6d60b571edddec9b616ae60ac8e16`; nothing was staged, committed,
pushed, merged, tagged or deployed **in that worktree**.

The GitHub landing is a separate step: base `82e3169`, port commit `391dc46`,
PR #22 merged as `ed302a0`. The inventory below describes the campaign edits
that were ported, not a claim about the GitHub branch's pre-PR state.

## Source files edited by this campaign

| File | Baseline state | Campaign purpose | RIC |
|------|----------------|------------------|-----|
| `src/persistence.rs` | Untracked owner WIP (present before baseline) | Strict actor merge, per-record anchor, attribution confidence, measured cross-subsystem anchor | RIC-001, 002, 009 |
| `src/secure_fs.rs` | Untracked owner WIP (present before baseline) | Typed stat absence/outcome, ordered metadata + sync, bounded temp collisions, test fault injection | RIC-003, 004, 005 |
| `src/telemetry.rs` | Tracked, modified at baseline (305 changed lines) | Independent visibility dimensions, TTL maintenance state, claim flags, masked aggregate corrected | RIC-006 |
| `src/bridge.rs` | Tracked, clean at baseline | Dimension wire block, identity-consistency wire field, request-head validation, bounded DNS, `not-applied` wire word | RIC-006, 010 |
| `src/detect.rs` | Tracked, modified at baseline (1411 changed lines) | Enrichment counters, measured anchor propagation, identity-consistency detail field | RIC-007, 009, 010 |
| `src/deliver.rs` | Tracked, modified at baseline (142 changed lines) | `queue_full`, `replay_failed`, delta self-findings | RIC-007 |
| `src/main.rs` | Tracked, modified at baseline (224 changed lines) | Six-stage delta telemetry, four-dimension logging, BPF reconciliation claims | RIC-007, 008 |
| `src/loader.rs` | Tracked, modified at baseline (632 changed lines) | Bounded snapshots, read-only kernel reconciliation, verdict/claim mapping | RIC-008 |
| `src/respond.rs` | Tracked, clean at baseline | `Action::NotApplied`, unanchored fallback proof gate | RIC-010 |
| `src/config_engine.rs` | Tracked, modified at baseline (132 changed lines) | One call-site adaptation to the typed `WriteOutcome` | RIC-004 |

`src/config.rs`, `src/resources.rs`, `config/*.toml`, `systemd/warden.service`,
`Cargo.toml`, `Cargo.lock`, LICENSE/SPDX/notices and SENTINEL files were
**not** edited by this campaign. Their baseline modifications, if any, belong to
the owner's earlier work and remain untouched.

## Documentation and evidence created by this campaign

- `evidence/residual_foundation_limitations_closure/` — baseline, phases,
  focused/static/integrated test outputs, matrix, decisions, source refs,
  limitations, test summary, research, hashes.
- `docs/security/WARDEN_RESIDUAL_FOUNDATION_LIMITATIONS_CLOSURE_FINAL_REPORT.md`
  — the required 24-section final report.
- `docs/security/WARDEN_RESIDUAL_LIMITATIONS_OPERATOR_NOTES.md` — operator
  interpretation of the new dimensions, drift verdicts and `not-applied`.

## Preservation statement

Untracked files that existed at baseline (`src/persistence.rs`,
`src/secure_fs.rs`, `evidence/persistence/`, and all unrelated owner work
including `ml_lab/`) were modified in place only where the campaign required it
or left untouched. No `git clean`, `reset`, `stash`, branch switch, worktree,
rebase, merge or commit was executed at any point.

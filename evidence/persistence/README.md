# Advanced Persistence Detection — evidence bundle

This directory holds the reproducible evidence for the persistence-lifecycle work in
`Warden/src/persistence.rs` and its integration into the existing detector.

All artifacts are text. No live host state, private key, `authorized_keys` line, PAM
input, environment block, file content, or raw config/script body is stored here.
The tests deliberately use synthetic path strings only.

| File | What it proves |
| --- | --- |
| `verification_log.txt` | Commands and outcomes captured from the working tree at the end of the mission, including unrelated in-progress owner failures. |
| `lifecycle_sequence.txt` | The event-to-stage sequence the unit test exercises, with the exact source lines that implement each transition. |
| `coverage_matrix.txt` | Mechanism-by-mechanism claim: observed, partially observed, or not observed. |
| `source_ledger.txt` | Authoritative sources fetched on 2026-11-28, with version and authority notes. |
| `privacy_invariants.txt` | What the code never reads, never stores, and how the bounded-state loss is reported. |

`verification_log.txt` records both the persistence-owned green gates and the
unrelated in-progress owner failures: five `cargo test` failures in `events.rs`,
`health.rs` and `loader.rs`, plus strict `-D warnings` clippy errors from the
new, not-yet-consumed credential-telemetry fields in `events.rs`. None are
attributed to this change.

The final owner-facing report is
`Warden/docs/security/WARDEN_PERSISTENCE_FINAL_REPORT.md`.

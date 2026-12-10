# WARDEN Quarantine and Replay Trust Model

Campaign: `WARDEN-POST-PR24-TRUST-BOUNDARY-AND-HEALTH-QUALIFICATION-01`
Workstream: `quarantine deduplication and replay integrity` (Phases A–B)

## 1. Trust boundary

The spool and dead-letter file are evidence, and an existing dead-letter file is
also an input to deduplication. Treating it as "just a list of strings" was the
defect: the previous code read the path with `std::fs::read(...).unwrap_or_default()`
and replayed it with an unbounded `read_to_string`. A symlink, a torn write, a
malformed line, or a file larger than the append cap could therefore change
whether a finding was counted as lost, duplicated, or silently skipped.

The implemented contract:

- resolve the parent once and hold its descriptor;
- open the final component with `O_NOFOLLOW`/`openat2`;
- read at most `QUARANTINE_MAX_BYTES` and detect growth or truncation across the
  read;
- reject invalid UTF-8, a missing terminating newline, blank lines, malformed
  JSON, missing/duplicate `event_id`, and a record without a finding;
- never synthesise an event id and never archive a file containing a row that
  was not fully validated;
- if the existing file cannot be read or validated for deduplication, report
  `dedupe_unavailable` and preserve every caller-owned row instead of appending
  or counting it `LOST`.

## 2. Deduplication

`quarantine_records()` writes only after the existing file has been read and
validated. The three outcomes are deliberately distinct:

| Outcome | File | Counters | Caller rows |
|---|---|---|---|
| resolved | append happens | `quarantined` | current batch rows are durably written |
| already present | no append | unchanged | duplicate rows are not counted twice |
| `dedupe_unavailable` | no append, file untouched | no `dropped` increment | every row remains eligible for retry |

`dedupe_unavailable` is not a loss and not a success. The Live and Draining
`Outcome::Permanent` paths and `isolate_batch()` keep the source rows when it is
reported, so a corrupt dead-letter file cannot turn into silent finding loss.
Write failure and cap exhaustion still use explicit `LOST` accounting.

A failed read after a partial read, a torn final record, a file with a blank or
malformed line, a symlinked file, and a file above the append cap all produce
`dedupe_unavailable` in the tests.

## 3. Replay

`replay_quarantine()` performs a bounded read and validates the whole file
before the first spool append. It refuses:

- a final-component symlink or untrusted path;
- invalid UTF-8;
- a missing terminating newline (`torn` final record);
- blank lines, malformed JSON, or a non-object finding;
- a missing, empty, or duplicate `event_id`;
- a file above `QUARANTINE_MAX_BYTES`;
- growth or truncation observed between the read and the re-stat;
- an existing archive target.

Only after validation does it append to the spool, `sync_data()`, and publish the
archive with `RENAME_NOREPLACE` (documented non-atomic fallback), then `fsync`
the directory. If the spool cannot be opened, an append fails, or the sync fails,
the source is preserved and the error names how many records exist only there.
The return value is `ReplayOutcome { replayed, pending, archive_durable }`, not a
bare count.

## 4. Tests and evidence

New deterministic tests cover:

- valid archive and replay;
- malformed record rejection without archiving or queueing;
- torn final record rejection with source preservation;
- missing and duplicate event ids;
- oversized file rejection before a large allocation;
- concurrent growth detection;
- final-component symlink refusal;
- existing-archive refusal;
- spool-open failure preserving the source;
- dedupe read EIO and partial-read EIO;
- malformed, torn, oversized, and symlinked existing dedupe files;
- `isolate_batch()` returning every row when dedupe is unavailable.

See `evidence/warden_post_pr24_trust_boundary_reconciliation_hardening_02/`
(`tests/deliver_tests.log`, `tests/all_targets_test.log`) for the recorded run.

## 5. Residual risks

- Parent creation is path-based before the secure walk.
- Group-writable agent-owned parent directories are accepted by the shared
  policy.
- `fchmod` cannot revoke an fd an attacker already opened.
- The `renameat2` fallback is not atomic.
- A partial replay retry can resubmit already-synced rows; stable event ids and
  WardenCloud idempotency are the mitigation, not a new local duplicate store.
- Archive directory-sync failure returns an error after rename; durability is
  explicitly unconfirmed rather than claimed.

## 6. Verdict

Quarantine deduplication now fails closed and replay validates the complete
source before archiving. The tested failure modes no longer produce silent
`LOST` accounting or skipped rows.

Phase verdict: `COMPLETE_WITH_LIMITATIONS`.

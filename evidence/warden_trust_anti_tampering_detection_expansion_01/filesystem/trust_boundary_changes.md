# Filesystem trust-boundary changes

Campaign: `WARDEN-TRUST-ANTI-TAMPERING-DETECTION-EXPANSION-01`

## Implemented

- `ensure_secure_parent_dir()` creates a 0700 parent when needed, then opens every component with `O_NOFOLLOW`. Spool and quarantine opens now hold that descriptor; all later reads, appends, archive renames and directory syncs are descriptor-relative.
- `open_secure_parent()` opens an existing parent without creating it. `Config::load()` and `Config::inspect_integrity()` now use this held descriptor, so ancestor symlinks are refused rather than followed.
- `open_trusted_read_in()` and `read_trusted_text_in()` validate the final component relative to an already-trusted directory fd.
- Loose inherited spool/quarantine modes are repaired with `fchmod` through the opened inode, never by chmod-by-path.
- Replay archive rename uses `renameat2(RENAME_NOREPLACE)` with a documented non-atomic fallback, followed by directory fsync. If any dead-letter row cannot be queued, the source is not archived.
- `atomic_write()` retains exclusive unpredictable temp names, pre-write target checks, file and directory fsync, and `PublishedUnconfirmed` durability semantics.

## Verified by deterministic tests

- 16 `secure_fs::tests`, including symlinked parent refusal, final-component symlink refusal, descriptor-relative append, mode repair through the inode, no-overwrite archive rename and directory-sync failure.
- 37 `deliver::tests`, including replay refusal of a final-component symlink and refusal to overwrite an existing archive.
- Focused logs: `tests/secure_fs_tests.log`, `tests/deliver_tests.log`.

## Residual limitations

- Parent creation is necessarily path-based before the secure walk.
- Group-writable but agent-owned parent directories are accepted by the shared policy.
- `fchmod` cannot revoke an fd an attacker already opened.
- The `renameat2` fallback is not atomic.
- A crash or replay failure after some rows are synced can duplicate rows on retry; Sentinel dedupe and stable event IDs remain the mitigation.
- Config-engine migrate/rollback/snapshot/backup and heartbeat sequence files retain separate path-based seams; they are documented, not silently claimed as closed.

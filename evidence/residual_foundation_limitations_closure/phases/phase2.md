# Phase 2 — Secure filesystem durability and error semantics (RIC-003..RIC-005)

Source: `src/secure_fs.rs`, with call-site adaptations in `src/config_engine.rs`
and `src/deliver.rs`.

- `stat_in_dir()` now returns `io::Result<Option<stat>>`: confirmed `ENOENT` is
  `Ok(None)`; `EACCES`, `EPERM`, `EIO`, `ENOTDIR`, `EBADF` and every other error
  propagate with an explicit "target state is UNKNOWN" / "unreadable target is
  NOT absent" context. No stat failure is ever treated as absence.
- `atomic_write()` ordering is now: verify parent → verify destination →
  exclusive temp creation → write bytes → `fchmod` through the descriptor →
  file `sync_all()` → `renameat()` → parent `fsync`. Metadata is durable before
  the sync that is claimed to make it durable.
- Typed `WriteOutcome` distinguishes `PublishedDurable` from
  `PublishedUnconfirmed`. A parent-directory `fsync` failure AFTER a successful
  rename is a success with an explicit logged durability caveat, never a blind
  replay. `Spool::rewrite` documents and enforces this.
- Bounded temp-name collision handling (`MAX_TEMP_ATTEMPTS = 4`): an `EEXIST`
  name is never unlinked — it belongs to someone else.
- Compile-time (`#[cfg(test)]`) thread-local fault injection exercises real
  syscall wrappers without destructive host operations.

Tests (10 passed, 0 failed): `tests/phase_secure_fs_focused.txt`.
Covers stat error propagation, confirmed absence, pre-write failures leaving no
temp inode, post-rename `PublishedUnconfirmed`, collision handling, symlink and
FIFO rejection, and concurrent writers.

## Verdict

`COMPLETE` — explicit absence, ordered metadata/sync, loss-accounted publication
outcome, no blind replay.

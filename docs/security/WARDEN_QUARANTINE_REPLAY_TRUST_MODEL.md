# WARDEN Quarantine and Replay Trust Model

Campaign: `WARDEN-TRUST-ANTI-TAMPERING-DETECTION-EXPANSION-01`
Workstream: `WARDEN-TRUST-BOUNDARIES-AND-RECONCILIATION-CLOSURE-03`, Phase 2

## 1. Trust boundary

The spool and dead-letter file are evidence. They must not be redirected by a symlink in the parent path or final component, must not be group/world writable, and must not be chmodded or renamed by path after validation.

## 2. Implemented model

- `ensure_secure_parent_dir()` creates the parent with mode `0700` if needed, then walks every component with `O_NOFOLLOW` and holds a directory descriptor.
- `open_trusted_append_in()` and `open_trusted_read_in()` open only the final component relative to that held descriptor, with `O_NOFOLLOW` and pre/post inode validation.
- Loose inherited spool/quarantine modes are repaired with `fchmod` on the opened inode.
- Replay reads the dead-letter source once through the held directory and uses the same descriptor for the archive rename.
- Archive publication uses `renameat2(RENAME_NOREPLACE)` with a documented non-atomic fallback, then `fsync` on the directory.
- If any row cannot be queued to the spool, replay fails before archiving; the source remains available for retry.
- No service is stopped, started or restarted by the replay implementation.

## 3. Evidence

- 16 `secure_fs::tests` and 37 `deliver::tests` passed.
- New tests cover symlinked parents, final-component symlinks, descriptor-relative append, inode mode repair, no-overwrite archive rename, directory-sync failure, replay symlink refusal and archive collision refusal.
- Logs: `evidence/.../tests/secure_fs_tests.log` and `evidence/.../tests/deliver_tests.log`.

## 4. Residual risks

- Parent creation is path-based before the secure walk.
- Group-writable agent-owned parent directories are accepted by the shared policy.
- `fchmod` cannot revoke an fd an attacker already opened.
- The `renameat2` fallback is not atomic.
- Partial replay can duplicate already-synced rows on retry; stable event IDs and Sentinel dedupe are the mitigation, not a new local duplicate store.
- Archive directory-sync failure returns an error after rename; durability is explicitly unconfirmed.
- The CLI replay gate still uses a best-effort `systemctl is-active` check; the descriptor checks remain the final authority on the path itself.

## 5. Verdict

The final-component and held-parent trust boundary is closed for the tested paths. Full replay idempotence and non-atomic fallback behavior remain limitations.

Phase verdict: `COMPLETE_WITH_LIMITATIONS`.

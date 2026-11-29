# Phase 0 — Baseline and preservation (original campaign)

This phase describes the owner's local monorepo worktree before the GitHub
port; see `../GITHUB_LANDING_NOTE.md` for the port and `../baseline/README.md`
for the historical snapshots.

- Authoritative root: owner's local workspace (`<workspace>`), path withheld.
- Branch at that time: `feature/warden-deep-network-intelligence-01`
- HEAD at that time: `dbad50704cf6d60b571edddec9b616ae60ac8e16`
- In that worktree: no branch switch, reset, rebase, stash, clean, commit,
  push, merge, tag, release or deploy.
- Owner WIP and untracked files (including `ml_lab/`) preserved untouched.
- Evidence: `../baseline/git_status_before.txt`, `git_diff_stat_before.txt`,
  `git_staged_before.txt`, `head_before.txt`, `branch_before.txt`,
  `incremental_link_before.txt`.
- Disk pressure was recorded locally at Phase 0 but the raw local disk snapshot
  was omitted from the public bundle. The incremental symlink
  `Warden/target/debug/incremental -> <local-incremental-cache>` was retained;
  no Cargo cache was deleted.

## Verdict

`COMPLETE` — all RIC-001..RIC-010 hypotheses confirmed present in the current
source before any edit. None were marked `ALREADY_RESOLVED`.

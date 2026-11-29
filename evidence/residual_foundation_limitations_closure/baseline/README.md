# Historical baseline snapshots

These files were captured in the owner's local monorepo worktree during the
original campaign, before the port to `SITorch/Warden`. They are historical
evidence, **not** the state of this GitHub branch.

- `head_before.txt` / `head_final.txt` — monorepo HEAD `dbad507…`, identical
  before and after the original campaign.
- `branch_before.txt` / `branch_final.txt` — monorepo branch
  `feature/warden-deep-network-intelligence-01`, unchanged during that campaign.
- `git_status_*.txt`, `git_diff_stat_*.txt`, `git_staged_*.txt` —
  monorepo-relative paths (`Warden/…`) and owner WIP captured at that time.
  The final snapshots include the campaign's uncommitted edits; no commit was
  made in that worktree.
- `incremental_link_before.txt` — local Cargo incremental symlink target,
  sanitized to `<local-incremental-cache>`.

The raw local disk snapshot was omitted from the public bundle. The GitHub
landing is documented in `../GITHUB_LANDING_NOTE.md`; hosted CI results are in
`../github_ci_gates.txt`.

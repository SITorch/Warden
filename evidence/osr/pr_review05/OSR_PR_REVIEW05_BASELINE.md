# OSR PR-REVIEW-05 Baseline and Live Remote State

Mission: `WARDEN-OSR-PR-REVIEW-05`
Review date: 2026-11-25
Mode: read-only remote review plus isolated local reproduction
Repository: `SITorch/Warden`
Visibility: private staging repository

## Scope and authorization

This review did not merge, approve, comment on, push to, rebase, or otherwise write to GitHub. No repository settings, visibility, secrets, collaborators, branch protection, rulesets, tags, releases, packages, or SENTINEL state were changed. The canonical WARDEN worktree was not modified.

## Directly observed live remote state

Evidence: `raw/PR05_GH_REPO.json`, `raw/PR05_GH_LS_REMOTE.txt`, `raw/PR05_GH_PR9.json`, `raw/PR05_GH_COMPARE.json`.

| Item | Observed value |
|---|---|
| Repository full name | `SITorch/Warden` |
| Visibility | `private` |
| Default branch | `main` |
| Repository `pushed_at` | `2026-11-25T18:42:50Z` |
| `main` via API PR base | `895a91d0fb9c032e13cd7b1f79fbc8508a3f6f98` |
| `main` via `git ls-remote` | `895a91d0fb9c032e13cd7b1f79fbc8508a3f6f98` |
| Head branch via `ls-remote` | `fix/osr-hotfix-04` |
| Head SHA via `ls-remote` | `b7485e3e6271c83aebb59a5fcb59dd59cc397fd3` |
| PR number | 9 |
| PR URL | `https://github.com/SITorch/Warden/pull/9` |
| PR state | `open` |
| Draft | `false` |
| Merged | `false` |
| Base branch / SHA | `main` / `895a91d0fb9c032e13cd7b1f79fbc8508a3f6f98` |
| Head branch / SHA | `fix/osr-hotfix-04` / `b7485e3e6271c83aebb59a5fcb59dd59cc397fd3` |
| Mergeable | `true` |
| Rebaseable | `true` |
| `mergeable_state` | `clean` |
| Commits in PR | 2 |
| Changed files | 3 |
| Additions / deletions | 70 / 6 |
| Reviews | 0 |
| Issue/PR comments | 0 |
| Requested reviewers / teams | none |

## Baseline verification

Evidence: `raw/PR05_GH_BASE_COMMIT.json`, `raw/PR05_GH_HEAD_COMMIT.json`, `raw/PR05_GH_COMPARE.json`, `raw/PR05_PR_COMMIT_LIST.txt`.

* Expected baseline SHA was confirmed as the live PR base and live `main`.
* Expected remediation SHA was confirmed as the live PR head.
* Compare API: `status=ahead`, `ahead_by=2`, `behind_by=0`, `total_commits=2`.
* Merge base: `895a91d0fb9c032e13cd7b1f79fbc8508a3f6f98`.
* PR contains exactly the two expected remediation commits:
  * `8e3f19d0da7f57d93860503c2ce4bce3f48b4a47` — `fix(ci): resolve Clippy, license policy, and Dependabot scan failures`
  * `b7485e3e6271c83aebb59a5fcb59dd59cc397fd3` — `fix(ci): preserve privileged-test SKIP as a non-failing stage`
* Both commits are authored by `aiprotect <qrbashayan@gmail.com>`.
* No tags are present in the isolated inspection clone; the tags API returned an empty array.

## Actions status directly observed for the head SHA

Evidence: `raw/PR05_GH_RUN.json`, `raw/PR05_GH_RUN_JOBS.json`, `raw/PR05_GH_CHECK_RUNS.json`, `raw/PR05_GH_COMMIT_STATUSES.json`, `raw/PR05_GH_RUNS_HEAD_SHA.json`.

* Run `45677956220`, workflow `warden-ci`, event `pull_request`, head branch `fix/osr-hotfix-04`, head SHA `b7485e3e6271c83aebb59a5fcb59dd59cc397fd3`, conclusion `success`.
* Four GitHub Actions check runs were present for the exact head SHA, all `completed` / `success`:
  * `Format, build, test, config and BPF integrity`
  * `Dependency audit and license policy`
  * `Secret scanning`
  * `Documentation link check`
* Commit statuses API returned an empty list; no legacy commit statuses were present.
* The successful run belongs to the exact PR head reviewed.

## Governance state

Evidence: `raw/PR05_GH_BRANCH_PROTECTION.json`, `raw/PR05_GH_RULESETS.json`, `raw/PR05_GH_RULES_BRANCH_MAIN.json`.

All three read-only API requests returned HTTP 403 with the message that upgrading to GitHub Pro or making the repository public is required to enable the feature. This means classic protection, repository rulesets, and branch rules could **not** be verified through this API path. The 403 response is not proof that no protection exists.

Prior-report-only context: an earlier inspection reportedly showed “Your main branch isn't protected.” That statement was not revalidated in this mission and is not treated as a current fact.

## Isolated inspection clone

* Path recorded in `/tmp/opencode/osr/prreview05_path.txt`.
* Fresh clone checked out at exact PR head `b7485e3e6271c83aebb59a5fcb59dd59cc397fd3`.
* Detached HEAD; 119 tracked Git files; 0 tags.
* No canonical worktree modification.

## Conclusion

The live remote state matches the expected baseline, head, run, and compare facts. There is no evidence that `main` moved during HOTFIX-04 or this review. PR #9 is open, unmerged, clean, rebaseable, conflict-free, and has no reviews or comments.

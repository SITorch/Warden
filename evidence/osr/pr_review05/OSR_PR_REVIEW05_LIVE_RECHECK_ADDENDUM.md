# OSR PR-REVIEW-05 Live GitHub Recheck Addendum

Mission: `WARDEN-OSR-PR-REVIEW-05`
Recheck timestamp: `2026-11-25T19:58:54Z`
Mode: read-only GitHub API plus read-only `git ls-remote`
Purpose: record material GitHub state changes observed after the point-in-time final report

This addendum does not modify the original review verdict. It supersedes only the remote-state fields that have changed since the earlier snapshot.

## 1. Material change: PR #9 was merged

Evidence: `raw/PR05_RECHECK_20261125T195854Z_PR9.json`, `PR9_TIMELINE.json`, `COMMIT_MAIN_23e57.json`, `LS_REMOTE.txt`.

| Field | Earlier snapshot | Current live state |
|---|---|---|
| PR #9 state | `open` | `closed` |
| Merged | `false` | `true` |
| Merged at | — | `2026-11-25T19:34:09Z` |
| Merged by | — | `SITorch` |
| Merge commit | — | `23e57a2821eca4178d1457250d23493c6870cd24` |
| `main` | `895a91d0fb9c032e13cd7b1f79fbc8508a3f6f98` | `23e57a2821eca4178d1457250d23493c6870cd24` |
| PR head | `b7485e3e6271c83aebb59a5fcb59dd59cc397fd3` | unchanged |
| PR commits/files/diff | 2 / 3 / +70 -6 | unchanged |

Merge commit `23e57a2821eca4178d1457250d23493c6870cd24` has parents:

1. `895a91d0fb9c032e13cd7b1f79fbc8508a3f6f98` (previous `main`)
2. `b7485e3e6271c83aebb59a5fcb59dd59cc397fd3` (PR head)

Message:

```text
Merge pull request #9 from SITorch/fix/osr-hotfix-04

fix(ci): verify OSR-HOTFIX-04 hosted CI remediation
```

Compare `main...fix/osr-hotfix-04` is now `status=behind`, `ahead_by=0`, `behind_by=1`, with merge base equal to the PR head. This means the reviewed PR head is now an ancestor of `main`; there is no divergence.

The PR still has zero reviews and zero comments. No GitHub approval was submitted by this reviewer.

## 2. Post-merge `main` CI passed

Evidence: `raw/PR05_RECHECK_20261125T195854Z_RUNS_RECENT.json`, `JOBS_PUSH_45686491894.json`, `CHECK_RUNS_MAIN_23e57.json`, `JOB_PUSH_SOURCE_139460343674_LOG.txt`.

Push run `45686491894`:

* event: `push`;
* branch: `main`;
* head SHA: `23e57a2821eca4178d1457250d23493c6870cd24`;
* conclusion: `success`;
* four jobs succeeded:
  * `Format, build, test, config and BPF integrity`
  * `Documentation link check`
  * `Dependency audit and license policy`
  * `Secret scanning`.

Source-gate log on the merge commit confirms:

* 723 passed / 0 failed / 2 ignored;
* additional BPF integrity tests 5 passed / 0 failed;
* `bpf object is current`;
* `privileged runtime test: SKIP (NOT_RUN), not PASS`;
* `SBOM verified: SPDX-2.3, 79 packages, 78 relationships`;
* no `##[error]` lines in the reviewed log.

Check runs API for `main` reports five successful contexts: the four workflow checks plus `Dependabot`. Commit statuses are empty.

Dynamic run `45686729234` on `main` also succeeded with one `Dependabot` job.

## 3. Secret-scan coverage changes

### Push scan

Evidence: `JOB_PUSH_SECRET_139460344381_LOG.txt`.

The merge into `main` did trigger the push-event Gitleaks path:

* `event type: push`;
* permissions `Contents: read`, `Metadata: read`, `PullRequests: read`;
* `gitleaks version: 8.24.3`;
* `no leaks found`;
* job conclusion `success`.

Important limitation: the log reports `0 commits scanned`. The job executed, but the scan was not a substantive multi-commit history scan. Status is therefore:

```text
GITLEAKS_PUSH=PASS_WITH_LIMITATION (EXECUTED; 0_COMMITS_SCANNED)
```

This is stronger than the previous `NOT_RUN`, but it is not full-history coverage.

### Dependabot PR scan

Evidence: `JOB_DEP6_SECRET_139461674714_LOG.txt`, `JOBS_DEP_PR6_45686874392.json`, `PRS_ALL.json`.

A real Dependabot PR now has a successful workflow result:

* PR #6: `deps(actions): bump actions/checkout from 4.4.0 to 7.0.1`;
* author: `dependabot[bot]`, `author_association=NONE`;
* current head: `3d3426b4f1e248454758f1039ea417896f465b79`;
* run `45686874392`, event `pull_request`, conclusion `success`;
* secret-scan job `139461674714`, `event type: pull_request`, `1 commits scanned`, `no leaks found`.

Status is therefore:

```text
GITLEAKS_DEPENDABOT_PR=PASS (PR #6, 1 commit scanned)
```

Normal PR #9 Gitleaks remains `PASS`. Full Git-history Gitleaks coverage is still not claimed.

## 4. New Dependabot pull requests

Evidence: `PRS_ALL.json`, `RUNS_RECENT.json`, `LS_REMOTE.txt`.

Eight open Dependabot PRs were created at `2026-11-25T17:19Z`:

| PR | Title summary | Latest run observed | Result |
|---:|---|---|---|
| 1 | signal-hook 0.4.6 | `45663460858` | failure |
| 2 | gitleaks-action update | `45663464052` | failure |
| 3 | serde_json 1.0.154 | `45663477949` | failure |
| 4 | rust-cache update | `45663480084` | failure |
| 5 | aya-obj 0.6.0 | `45663491174` | failure |
| 6 | actions/checkout 7.0.1 | `45686874392` | success |
| 7 | env_logger 0.11.12 | `45663510720` | failure |
| 8 | aya 0.16.0 | `45663523058` | failure |

PR #6 was later updated to a new head and rerun successfully after the HOTFIX-04 workflow fix reached `main`. The other seven still show their earlier failed runs at their current heads. Those failures were not re-adjudicated in this addendum; they remain separate Dependabot maintenance items.

## 5. Branch protection and governance

Evidence: `BRANCH_PROTECTION.json`, `RULESETS.json`, `RULES_BRANCH_MAIN.json`.

The three governance endpoints still returned HTTP 403 with the GitHub Pro/public-feature message. Therefore:

```text
MAIN_BRANCH_PROTECTED=NOT_VERIFIABLE_VIA_API_403
RULESET_STATUS=NOT_VERIFIABLE_VIA_API_403
```

The owner merged PR #9 directly. No API-visible evidence confirms whether branch protection or rulesets were configured, bypassed, or absent. The governance verification gap remains for future changes, but it no longer blocks the already-completed merge.

## 6. Impact on the prior decision

The original review was a point-in-time assessment of an open PR. The new GitHub results do not reveal a defect in the reviewed diff or invalidate the hosted CI evidence.

Updated status fields:

```text
PR_STATE=closed / merged
PR_MERGED=true
PR_MERGED_AT=2026-11-25T19:34:09Z
PR_MERGED_BY=SITorch
MERGE_COMMIT_SHA=23e57a2821eca4178d1457250d23493c6870cd24
CURRENT_MAIN_SHA=23e57a2821eca4178d1457250d23493c6870cd24
POST_MERGE_PUSH_CI=PASS
GITLEAKS_PUSH=PASS_WITH_LIMITATION
GITLEAKS_DEPENDABOT_PR=PASS
```

Unchanged statuses:

```text
PR_APPROVAL_SUBMITTED=NO
REMOTE_WRITES_BY_REVIEWER=NONE
PUBLIC_RELEASE=RELEASE_BLOCKED
PUBLICATION=NOT_PERFORMED
PRODUCTION=NOT_QUALIFIED / BLOCKED
PVR=BLOCKED / NOT_TESTED
BINARY_DISTRIBUTION=LEGAL_REVIEW_REQUIRED
```

The historical recommendations remain:

```text
PR_REVIEW=APPROVED_WITH_LIMITATIONS
MERGE_READINESS=READY_AFTER_OWNER_ADMIN_ACTION
```

The observed outcome is `MERGED_BY_OWNER`; this addendum does not claim that the reviewer performed or authorized the merge.

## 7. Read-only compliance

All recheck operations were read-only: GitHub REST API GET requests and `git ls-remote`. No approval, review, comment, merge, push, settings change, tag, release, package, secret, or visibility change was performed by this reviewer. No token or authorization header was stored in the evidence package.

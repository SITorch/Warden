# OSR PR-REVIEW-05 Evidence Index

Mission: `WARDEN-OSR-PR-REVIEW-05`
Private evidence root: `Warden/evidence/osr/pr_review05/`
Repository: `SITorch/Warden` (private staging)

This package is local and private. It was not committed to GitHub. It contains no token, authorization header, or credential value.

## Required deliverables

| # | File | Purpose |
|---:|---|---|
| 1 | `OSR_PR_REVIEW05_BASELINE.md` | Live remote state, baseline/head verification, compare result, repository and Actions status |
| 2 | `OSR_PR_REVIEW05_DIFF_REVIEW.md` | Exact PR diff, changed-file list, unexpected-file/secret checks, unchanged artifacts |
| 3 | `OSR_PR_REVIEW05_CLIPPY_REVIEW.md` | Independent semantic review of the `as_chunks::<8>()` fix and regression tests |
| 4 | `OSR_PR_REVIEW05_LICENSE_REVIEW.md` | SPDX/license policy review and stale notice discrepancy |
| 5 | `OSR_PR_REVIEW05_WORKFLOW_SECURITY_REVIEW.md` | Workflow permissions, triggers, action pins, exit-77 handling, least privilege |
| 6 | `OSR_PR_REVIEW05_HOSTED_CI_VERIFICATION.md` | Run `45677956220`, four jobs/steps, tool versions, test totals, check runs |
| 7 | `OSR_PR_REVIEW05_SECRET_SCAN_COVERAGE.md` | Normal PR, push, Dependabot, and full-history coverage distinctions |
| 8 | `OSR_PR_REVIEW05_BRANCH_PROTECTION_REVIEW.md` | API 403 governance gap and exact recommended protection policy |
| 9 | `OSR_PR_REVIEW05_MERGE_READINESS.md` | Private integration assessment and separation from release/production |
| 10 | `OSR_PR_REVIEW05_FINAL_REPORT.md` | Required final report header and full evidence-backed decision |
| 11 | `OSR_PR_REVIEW05_STATUS_LEDGER.json` | Machine-readable status ledger and authorization compliance |
| 12 | `OSR_PR_REVIEW05_EVIDENCE_INDEX.md` | This index |
| A1 | `OSR_PR_REVIEW05_LIVE_RECHECK_ADDENDUM.md` | Additional read-only recheck after the final report; records PR merge, `main` advancement, post-merge CI, push/Dependabot secret scans, and still-open governance gap |

## Raw live GitHub API responses

Stored under `raw/`:

* `PR05_GH_REPO.json` — repository metadata and visibility.
* `PR05_GH_PR9.json` — live PR state, branches, SHAs, mergeability, counts.
* `PR05_GH_PR9_COMMITS.json` — PR commit list.
* `PR05_GH_PR9_FILES.json` — GitHub-reported changed files.
* `PR05_GH_PR9_REVIEWS.json` — empty review list.
* `PR05_GH_PR9_COMMENTS.json` — empty comment list.
* `PR05_GH_COMPARE.json` — compare status, ahead/behind, merge base.
* `PR05_GH_BASE_COMMIT.json` — baseline commit data.
* `PR05_GH_HEAD_COMMIT.json` — head commit data.
* `PR05_GH_BRANCH_PROTECTION.json` — HTTP 403 response.
* `PR05_GH_RULESETS.json` — HTTP 403 response.
* `PR05_GH_RULES_BRANCH_MAIN.json` — HTTP 403 response.
* `PR05_GH_RUN.json` — hosted run metadata.
* `PR05_GH_RUN_JOBS.json` — hosted jobs and individual steps.
* `PR05_GH_RUNS_HEAD_SHA.json` — runs associated with exact head SHA.
* `PR05_GH_CHECK_RUNS.json` — four check runs for exact head SHA.
* `PR05_GH_COMMIT_STATUSES.json` — empty legacy status list.
* `PR05_GH_TAGS.json` — empty tag list.
* `PR05_GH_PVR.json` — HTTP 404 security-advisories response.
* `PR05_GH_LS_REMOTE.txt` — read-only `git ls-remote` result for `main` and head branch.

## Raw hosted logs

Downloaded from the run jobs API and normalized to remove ANSI escape sequences:

* `PR05_GH_JOB_139430467918_LOG.raw` / `.txt` — Dependency audit and license policy.
* `PR05_GH_JOB_139430468346_LOG.raw` / `.txt` — Documentation link check.
* `PR05_GH_JOB_139430468586_LOG.raw` / `.txt` — Secret scanning.
* `PR05_GH_JOB_139430468684_LOG.raw` / `.txt` — Format, build, test, config and BPF integrity.
* `PR05_HOSTED_LOG_FACTS.txt` — parsed and computed hosted facts, including test totals and no-error check.

## Independently generated diff and local evidence

* `PR05_FULL_DIFF.diff` — exact diff extracted from the isolated clone.
* `PR05_DIFF_STAT.txt` — diff statistics.
* `PR05_CHANGED_FILES.txt` — changed-file status list.
* `PR05_PR_COMMIT_LIST.txt` — independently listed PR commits.
* `PR05_LICENSE_DIGESTS.txt` — head-side digests of license/BPF artifacts.
* `PR05_LOCAL_REPRODUCTION.txt` — localized fmt/check/test/clippy reproduction output and environment limitation.

## Live recheck evidence (`PR05_RECHECK_20261125T195854Z_*`)

A second read-only GitHub snapshot was captured after the point-in-time final report. Files are prefixed `PR05_RECHECK_20261125T195854Z_` under `raw/` and include:

* `REPO.json`, `PR9.json`, `PR9_COMMITS.json`, `PR9_FILES.json`, `PR9_REVIEWS.json`, `PR9_COMMENTS.json`, `PR9_TIMELINE.json`.
* `PRS_ALL.json` — all nine PRs, including eight open Dependabot PRs.
* `BRANCH_MAIN.json`, `BRANCH_HEAD.json`, `COMPARE.json`.
* `BRANCH_PROTECTION.json`, `RULESETS.json`, `RULES_BRANCH_MAIN.json` — still HTTP 403.
* `RUNS_RECENT.json`, `RUN_45677956220.json`, `RUN_JOBS_45677956220.json`.
* `RUNS_MAIN_23e57.json`, `COMMIT_MAIN_23e57.json`, `CHECK_RUNS_MAIN_23e57.json`, `STATUSES_MAIN_23e57.json`.
* `JOBS_PUSH_45686491894.json`, `JOBS_DYNAMIC_45686729234.json`, `JOBS_DEP_PR6_45686874392.json`.
* `CHECK_RUNS_HEAD.json`, `STATUSES_HEAD.json`, `TAGS.json`, `SECURITY_ADVISORIES.json`, `LS_REMOTE.txt`.
* Normalized logs: `JOB_PUSH_SECRET_139460344381_LOG.txt`, `JOB_DEP6_SECRET_139461674714_LOG.txt`, `JOB_PUSH_SOURCE_139460343674_LOG.txt` (each also has a `.raw` original).

## Inspection environment

* Fresh isolated clone: `/tmp/opencode/osr/prreview05.CQiYJF/WARDEN`.
* Clone path recorded in `/tmp/opencode/osr/prreview05_path.txt`.
* Checkout: detached at exact PR head `b7485e3e6271c83aebb59a5fcb59dd59cc397fd3`.
* Rust toolchain used for reproduction: `1.100.0-x86_64-unknown-linux-gnu`.
* Canonical WARDEN worktree was not modified.

## Evidence provenance classes

* Directly observed on GitHub: API JSON and `ls-remote` files.
* Verified from raw logs: hosted job logs and parsed facts.
* Reproduced locally: diff extraction, secret scans, unchanged-file checks, fmt/check/focused tests/clippy.
* Prior-report only: earlier unprotected-`main` observation and sanitized-candidate scan status.
* Not verified: branch protection/rulesets, configured required checks, push-event scan, Dependabot scan, full-history Gitleaks coverage, PVR, binary distribution legality, production qualification.

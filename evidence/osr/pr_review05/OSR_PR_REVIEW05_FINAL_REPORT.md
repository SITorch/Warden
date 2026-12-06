MISSION_ID=WARDEN-OSR-PR-REVIEW-05

REMOTE_REVIEW=COMPLETED_READ_ONLY

REPOSITORY_VISIBILITY=PRIVATE

PR_NUMBER=9
PR_STATE=open
PR_HEAD_SHA=b7485e3e6271c83aebb59a5fcb59dd59cc397fd3
PR_BASE_SHA=895a91d0fb9c032e13cd7b1f79fbc8508a3f6f98

DIFF_FILES=3
UNEXPECTED_FILES=0

HOSTED_RUN_ID=45677956220
HOSTED_RUN_SHA=b7485e3e6271c83aebb59a5fcb59dd59cc397fd3
HOSTED_CI=PASS
REQUIRED_CHECKS=UNVERIFIED_API_403_4_CHECKS_SUCCESS

CLIPPY_REVIEW=PASS
LICENSE_REVIEW=PASS
WORKFLOW_SECURITY_REVIEW=PASS

GITLEAKS_PUSH=NOT_RUN
GITLEAKS_NORMAL_PR=PASS
GITLEAKS_DEPENDABOT_PR=NOT_RUN

MAIN_BRANCH_PROTECTED=NOT_VERIFIABLE_VIA_API_403
RULESET_STATUS=NOT_VERIFIABLE_VIA_API_403
MERGE_CONFLICTS=NONE

PR_REVIEW=APPROVED_WITH_LIMITATIONS
MERGE_READINESS=READY_AFTER_OWNER_ADMIN_ACTION

PR_APPROVAL_SUBMITTED=NO
MERGE_PERFORMED=NO
REMOTE_WRITES=NONE

PUBLIC_RELEASE=RELEASE_BLOCKED
PUBLICATION=NOT_PERFORMED
PRODUCTION=NOT_QUALIFIED / BLOCKED

---

> **Live-state update:** this report is a point-in-time review of PR #9 while it was open. A later read-only recheck found that the owner merged PR #9 and that `main` advanced. See `OSR_PR_REVIEW05_LIVE_RECHECK_ADDENDUM.md` for the current GitHub state and updated statuses.

# 1. Executive summary

PR #9 is a narrowly scoped remediation of the three HOTFIX-04 hosted CI failures. The live remote state matches the expected baseline and head. The exact head SHA `b7485e3e6271c83aebb59a5fcb59dd59cc397fd3` has a successful hosted `warden-ci` run `45677956220` with four successful jobs and four successful GitHub Actions checks. The exact diff contains only the three expected modified files, no unexpected files, no secret exposure, and no lockfile, SBOM, BPF source, or BPF object changes.

The Clippy fix, license/SPDX change, and workflow security changes were independently reviewed. Targeted local reproduction with Rust 1.100.0 passed formatting, check, focused BTF compatibility tests, and Clippy. A full local test attempt was blocked by local disk quota while tests wrote temporary files; this is an environment limitation, not a source defect, and hosted CI completed the full suite on the exact same SHA with 723 passed / 0 failed / 2 ignored.

The only material review limitation is governance verification: classic branch protection, repository rulesets, and branch rules endpoints returned HTTP 403 on this private repository because the feature requires GitHub Pro or public visibility. That response is not proof that no rules exist. The owner must confirm or resolve this gap before merge under the mission's governance criteria.

Final recommendation:

```text
PR_REVIEW = APPROVED_WITH_LIMITATIONS
MERGE_READINESS = READY_AFTER_OWNER_ADMIN_ACTION
```

No approval was submitted, no merge was performed, no comments were posted, and no remote state was changed.

# 2. Exact remote repository state

Evidence: `raw/PR05_GH_REPO.json`, `raw/PR05_GH_LS_REMOTE.txt`, `raw/PR05_GH_PR9.json`, `raw/PR05_GH_COMPARE.json`.

* Repository: `SITorch/Warden`.
* Visibility: private.
* Default branch: `main`.
* `main`: `895a91d0fb9c032e13cd7b1f79fbc8508a3f6f98` via both API and `git ls-remote`.
* Head branch `fix/osr-hotfix-04`: `b7485e3e6271c83aebb59a5fcb59dd59cc397fd3` via `git ls-remote`.
* PR #9: open, not draft, not merged.
* PR base: `main` at `895a91d0fb9c032e13cd7b1f79fbc8508a3f6f98`.
* PR head: `fix/osr-hotfix-04` at `b7485e3e6271c83aebb59a5fcb59dd59cc397fd3`.
* Reviews: 0. Comments: 0. Requested reviewers/teams: none.
* Mergeable: true. Rebaseable: true. `mergeable_state`: clean.
* Compare: `status=ahead`, `ahead_by=2`, `behind_by=0`, `total_commits=2`.
* Merge base: `895a91d0fb9c032e13cd7b1f79fbc8508a3f6f98`.
* Tags: none.

# 3. Exact PR head and base SHA

Expected and observed values agree:

```text
expected baseline = 895a91d0fb9c032e13cd7b1f79fbc8508a3f6f98
live base/main    = 895a91d0fb9c032e13cd7b1f79fbc8508a3f6f98

expected head     = b7485e3e6271c83aebb59a5fcb59dd59cc397fd3
live PR head      = b7485e3e6271c83aebb59a5fcb59dd59cc397fd3
hosted run head   = b7485e3e6271c83aebb59a5fcb59dd59cc397fd3
```

`main` did not move relative to the expected baseline. The PR head did not change relative to the expected remediation commit.

# 4. Full changed-file list

Evidence: `raw/PR05_FULL_DIFF.diff`, `raw/PR05_CHANGED_FILES.txt`, `raw/PR05_GH_PR9_FILES.json`.

| Status | File | Additions | Deletions |
|---|---|---:|---:|
| Modified | `.github/workflows/ci.yml` | 5 | 2 |
| Modified | `Cargo.toml` | 1 | 1 |
| Modified | `src/btf_compat.rs` | 64 | 3 |

Totals: `3 files changed, 70 insertions(+), 6 deletions(-)`.

No added, deleted, renamed, generated, documentation, binary, lockfile, SBOM, BPF source, BPF object, or private-evidence files were present.

`git diff --check` exited 0. No secret-pattern matches were found in the diff or inspected tree.

# 5. Independent source review

## Clippy fix

`src/btf_compat.rs` replaces `chunks_exact(8)` with `slice::as_chunks::<8>()` through a small helper. The 8-byte parameter size, bytes 4..8 type-id extraction, `.take(vlen)` cap, remainder behavior, truncation behavior, and existing error path are preserved. Two focused tests cover exact-chunk, remainder, partial-only, truncated, and empty/`usize::MAX` boundaries. No lint suppression was added. Result: `CLIPPY_REVIEW=PASS`.

## License and SPDX

`Cargo.toml` changes from `GPL-2.0` to the valid SPDX expression `GPL-2.0-only`. `LICENSE`, `deny.toml`, `Cargo.lock`, SBOM, and BPF source/object are unchanged. Hosted `cargo deny check licenses bans` succeeded. GitHub's API still reports the coarser legacy `GPL-2.0` detector value, which is not a broader grant. `THIRD_PARTY_NOTICES.md` contains a stale sentence saying the manifest declares `license = "GPL-2.0"`; this is non-blocking and should be corrected separately. Result: `LICENSE_REVIEW=PASS`.

## Workflow security

The PR adds read-only `pull-requests: read` to the `secret-scan` job and changes the privileged wrapper to `rc=0; bash scripts/test-privileged.sh || rc=$?`, still requiring exit `77`. No `write-all`, no `pull_request_target`, no new secret, no untrusted Dependabot credential path, and no unpinning of third-party Actions. All third-party Actions remain full-SHA pinned. Result: `WORKFLOW_SECURITY_REVIEW=PASS`.

## Local reproduction

In an isolated clone at exact head with Rust 1.100.0:

* `cargo fmt --all -- --check`: exit 0.
* `cargo check --all-targets --locked --offline`: exit 0.
* focused `cargo test --locked --offline btf_compat`: 6 passed / 0 failed, including both new tests.
* `cargo clippy --all-targets --all-features --locked --offline -- -D warnings`: exit 0.
* full local `cargo test`: environment-blocked by disk quota; hosted run supplies full-suite evidence.

# 6. Hosted CI run verification

Evidence: `raw/PR05_GH_RUN.json`, run job logs, `raw/PR05_HOSTED_LOG_FACTS.txt`.

Run `45677956220`:

* workflow: `warden-ci`;
* event: `pull_request`;
* head branch: `fix/osr-hotfix-04`;
* head SHA: `b7485e3e6271c83aebb59a5fcb59dd59cc397fd3`;
* status: completed;
* conclusion: success;
* actor/triggering actor: `SITorch`;
* runner: Ubuntu, image reference `ubuntu26/20261116.202`;
* Rust: `rustc 1.100.0 (0ef1bc386 2026-11-09)`.

The run belongs to the exact PR head reviewed. No `##[error]` lines were found in normalized logs.

# 7. Individual job and step results

| Job ID | Name | Conclusion |
|---:|---|---|
| `139430467918` | Dependency audit and license policy | success |
| `139430468346` | Documentation link check | success |
| `139430468586` | Secret scanning | success |
| `139430468684` | Format, build, test, config and BPF integrity | success |

All listed steps in all four jobs concluded `success`. Commit statuses API was empty. Check runs API reported the same four checks, all `completed` / `success`.

Key hosted results:

* `cargo-audit v0.23.0`, `cargo-deny v0.22.1`, `Scanning Cargo.lock for vulnerabilities (72 crate dependencies)`, `bans ok, licenses ok`.
* 723 tests passed, 0 failed, 2 ignored; additional BPF integrity tests 5 passed, 0 failed.
* `cargo clippy ... -- -D warnings`: success.
* release build: success.
* BPF object rebuild integrity: success.
* config and installer CLI regressions: success.
* `privileged runtime test: SKIP (NOT_RUN), not PASS`.
* `SBOM verified: SPDX-2.3, 79 packages, 78 relationships`.

The exact check contexts for any required-check configuration are:

1. `Format, build, test, config and BPF integrity`
2. `Dependency audit and license policy`
3. `Secret scanning`
4. `Documentation link check`

# 8. Secret-scanning coverage

* Normal PR Gitleaks: `PASS` — run event `pull_request`, `gitleaks version: 8.24.3`, `2 commits scanned`, `no leaks found`, permissions `Contents: read`, `Metadata: read`, `PullRequests: read`.
* Push Gitleaks: `NOT_RUN`. The push filter is `branches: [main]`; a future merge commit arriving on `main` will trigger that path, but it has not yet run.
* Dependabot Gitleaks: `NOT_RUN`. No suitable real Dependabot PR was available; no fabricated event was created.
* Full Git-history coverage: not claimed. The PR-event log reports 2 commits scanned, not full-history coverage.

# 9. Branch protection and ruleset findings

Classic branch protection, repository rulesets, and branch rules endpoints all returned HTTP 403 with a GitHub Pro/public-feature message. This prevents verification and must not be read as proof of absence.

```text
MAIN_BRANCH_PROTECTED=NOT_VERIFIABLE_VIA_API_403
RULESET_STATUS=NOT_VERIFIABLE_VIA_API_403
```

Prior-report-only context said `main` was not protected; that statement was not revalidated and is not used as a current fact.

The owner should inspect the GitHub UI or administrator-capable access and apply the exact policy in `OSR_PR_REVIEW05_BRANCH_PROTECTION_REVIEW.md` if needed. Recommended checks are the four exact names listed in section 7.

# 10. Merge conflict result

Evidence: `raw/PR05_GH_PR9.json`, `raw/PR05_GH_COMPARE.json`.

```text
MERGE_CONFLICTS=NONE
```

* `mergeable=true`
* `rebaseable=true`
* `mergeable_state=clean`
* compare `ahead_by=2`, `behind_by=0`
* `main` unchanged at the expected baseline

No conflict resolution, rebase, or history rewrite was performed.

# 11. Unresolved limitations

1. Branch protection/rulesets/rules could not be verified via API (HTTP 403).
2. Configured required-check list is unknown; only the four successful check contexts were observed.
3. Full local test suite was blocked by local disk quota; hosted full-suite evidence on the exact SHA is used instead.
4. `GITLEAKS_PUSH=NOT_RUN`; no remediation-branch push scan exists.
5. `GITLEAKS_DEPENDABOT_PR=NOT_RUN`; no suitable real Dependabot PR.
6. Full-history Gitleaks coverage is not claimed.
7. PVR remains `BLOCKED / NOT_TESTED`; the security-advisories endpoint returned HTTP 404.
8. `BINARY_DISTRIBUTION=LEGAL_REVIEW_REQUIRED`; native-library `NOASSERTION` items remain unresolved.
9. `THIRD_PARTY_NOTICES.md` has a stale manifest-license sentence.
10. Production qualification remains outside hosted CI and unexecuted.

# 12. Recommended owner actions

1. Confirm or resolve `main` branch protection/rulesets before merge.
2. If protection is absent, configure PR gating, force-push/deletion blocks, conversation resolution where appropriate, and the four exact check contexts.
3. Avoid an approval requirement that cannot be satisfied by the current maintainer structure.
4. Make the final merge decision; this review does not merge or approve.
5. Keep Public Alpha blockers separate from private integration.
6. Correct the stale `THIRD_PARTY_NOTICES.md` sentence in a separate change.
7. Complete binary-distribution legal review before any release or package publication.

# 13. Final PR decision

```text
PR_REVIEW=APPROVED_WITH_LIMITATIONS
MERGE_READINESS=READY_AFTER_OWNER_ADMIN_ACTION
```

Rationale: all reviewed engineering evidence is clean and hosted CI passed on the exact head, but branch governance could not be verified through available read-only APIs. This requires owner administrative confirmation or action and is not classified as a code defect.

# 14. Classification of conclusions

| Classification | Conclusions |
|---|---|
| Directly observed on GitHub | Repository visibility/default branch/SHA, PR state/head/base/mergeability/comments/reviews, compare result, run conclusion and metadata, check runs, empty commit statuses, branch-protection/ruleset API 403 responses |
| Verified from raw logs | Hosted jobs and steps, tool versions, permissions, test totals, Clippy result, BPF integrity, config/CLI regressions, SBOM facts, privileged SKIP message, no `##[error]` lines |
| Reproduced locally | Formatting, `cargo check`, focused BTF compatibility tests, Clippy with `-D warnings`, exact diff extraction, secret-pattern scans, unchanged-file verification |
| Based on previous reports only | Prior statement that `main` was unprotected; sanitized-candidate Gitleaks scan; prior lab/privileged-test boundaries |
| Not verified | Current classic protection/ruleset state, configured required-check list, push-event scan, Dependabot scan, full-history Gitleaks coverage, PVR, binary-distribution legality, production qualification |

# 15. Private evidence index

The full evidence package is at:

```text
Warden/evidence/osr/pr_review05/
```

See `OSR_PR_REVIEW05_EVIDENCE_INDEX.md` for the complete list of reports and raw evidence files. The evidence package was not committed to GitHub and contains no token, authorization header, or credential value.

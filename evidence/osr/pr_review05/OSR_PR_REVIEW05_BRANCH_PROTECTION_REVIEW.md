# OSR PR-REVIEW-05 Main Branch Protection and Governance Review

Mission: `WARDEN-OSR-PR-REVIEW-05`

## Evidence sources

* `raw/PR05_GH_BRANCH_PROTECTION.json`
* `raw/PR05_GH_RULESETS.json`
* `raw/PR05_GH_RULES_BRANCH_MAIN.json`
* `raw/PR05_GH_CHECK_RUNS.json`
* `raw/PR05_GH_RUN.json`
* `raw/PR05_GH_PR9.json`

## Read-only inspection result

Three read-only API calls were made:

| Endpoint | HTTP | Response |
|---|---:|---|
| `GET /repos/SITorch/Warden/branches/main/protection` | 403 | `Upgrade to GitHub Pro or make this repository public to enable this feature.` |
| `GET /repos/SITorch/Warden/rulesets` | 403 | Same feature/plan message |
| `GET /repos/SITorch/Warden/rules/branches/main` | 403 | Same feature/plan message |

Therefore:

```text
MAIN_BRANCH_PROTECTED = NOT_VERIFIABLE_VIA_API_403
RULESET_STATUS = NOT_VERIFIABLE_VIA_API_403
```

A 403 due to plan/feature restriction is **not** proof that classic branch protection or rulesets are absent. It is a verification gap. Prior-report-only context said the main branch was not protected, but that was not revalidated in this mission and is not treated as a current fact.

No settings were changed and no attempt was made to bypass the API limitation.

## Mergeability observed

The PR API directly reported:

* `mergeable: true`
* `rebaseable: true`
* `mergeable_state: clean`
* `merged: false`
* base `main` at `895a91d0fb9c032e13cd7b1f79fbc8508a3f6f98`
* head `b7485e3e6271c83aebb59a5fcb59dd59cc397fd3`

No required-check blocking state was reported for the PR under the currently visible API data. This does not establish what administrator-configured rules might exist behind the 403-gated endpoints.

## Exact check names from the successful run

These names are extracted directly from `raw/PR05_GH_CHECK_RUNS.json` and must be used verbatim if the owner configures required status checks:

1. `Format, build, test, config and BPF integrity`
2. `Dependency audit and license policy`
3. `Secret scanning`
4. `Documentation link check`

Do not invent check names. Do not require skipped or nonexistent contexts.

## Recommended `main` protection policy for owner action

The maintainer/repository administrator should inspect the GitHub UI or an administrator-capable API path and confirm/apply:

1. Require a pull request before merging to `main`.
2. Block force pushes to `main`.
3. Block deletion of `main`.
4. Require the four exact check contexts listed above.
5. Require conversation resolution where compatible with the repository workflow.
6. Require review approvals only if the maintainer structure can realistically satisfy them. The PR currently has zero reviews, so requiring approval now would change merge prerequisite behavior.
7. Avoid an approval count that cannot be met by the current maintainer setup.
8. Disable or tightly control administrative bypass where practical.
9. Do not enable auto-merge without a separate governance decision.
10. Do not change visibility to obtain ruleset API access unless that is an explicit owner decision.

## Governance impact

This is a governance gap, not a source-code defect. The PR is technically clean and all observed checks passed on the exact head, but the reviewer cannot confirm whether required checks or rulesets are configured. The owner must resolve or explicitly accept this gap.

Recommended merge-readiness treatment: `READY_AFTER_OWNER_ADMIN_ACTION`.

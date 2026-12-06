# OSR PR-REVIEW-05 Secret-Scan Coverage Review

Mission: `WARDEN-OSR-PR-REVIEW-05`

## Evidence sources

* `.github/workflows/ci.yml` in the isolated inspection clone.
* `raw/PR05_GH_JOB_139430468586_LOG.txt` — hosted Gitleaks job log.
* `raw/PR05_GH_RUN_JOBS.json` — job/step conclusions.
* `raw/PR05_HOSTED_LOG_FACTS.txt` — parsed hosted facts.
* `raw/PR05_FULL_DIFF.diff` — exact workflow change.

## Preserved prior statuses

The required distinctions are preserved:

```text
GITLEAKS_PUSH = NOT_RUN
GITLEAKS_NORMAL_PR = PASS
GITLEAKS_DEPENDABOT_PR = NOT_RUN
```

## Normal pull-request scan: PASS

Evidence: hosted run `45677956220`, job `139430468586`, event `pull_request`, exact PR head `b7485e3e6271c83aebb59a5fcb59dd59cc397fd3`.

Observed:

* Job conclusion: `success`.
* Step `Gitleaks`: `success`.
* Permissions reported by the action: `Contents: read`, `Metadata: read`, `PullRequests: read`.
* `gitleaks version: 8.24.3`.
* `event type: pull_request`.
* `2 commits scanned`.
* `no leaks found`.
* Checkout step uses `fetch-depth: 0` and `persist-credentials: false`.

The added job-level `pull-requests: read` is sufficient for the action to enumerate PR commits. No write scope was added.

## Push-event scan: NOT_RUN

The workflow push filter is:

```yaml
on:
  push:
    branches: [main]
```

No remediation-branch push-event Gitleaks scan exists in the reviewed evidence. This status remains `NOT_RUN`.

A commit arriving on `main` through a PR merge will trigger the `push` event path because the merge commit is pushed to `main`. That future push would run the same workflow, including the secret-scan job, but it has not happened before this review and is not claimed as completed coverage.

The filter was not modified merely to obtain an additional scan.

## Dependabot pull-request scan: NOT_RUN

No suitable real Dependabot PR with a completed workflow result on the fixed commit was available. No fabricated event was created. A normal PR is not treated as proof of Dependabot-specific compatibility.

`GITLEAKS_DEPENDABOT_PR=NOT_RUN` is retained.

## Historical Git data distinctions

The following are distinct and must not be conflated:

| Coverage type | Status in this review |
|---|---|
| Sanitized candidate scan | Prior HOTFIX-04 evidence only; not rerun here |
| Current canonical tree scan | No secret-pattern matches found in the isolated PR tree; this is a targeted pattern scan, not a Gitleaks full-history result |
| Push-event Gitleaks scan | `NOT_RUN` |
| Normal PR-event Gitleaks scan | `PASS`, exact head, 2 commits |
| Dependabot PR Gitleaks scan | `NOT_RUN` |
| Full Git-history Gitleaks scan | Not claimed; the PR-event log reports 2 commits scanned, not a full-history scan |

The checkout used `fetch-depth: 0`, but the logged Gitleaks result for a `pull_request` event explicitly reports 2 commits scanned. Full-history coverage is therefore not claimed.

## Conclusion

Normal PR secret scanning passed on the exact PR head. Push-event and Dependabot-specific coverage remain outstanding and are tracked separately from merge readiness. No secret value or token was stored in the evidence package.

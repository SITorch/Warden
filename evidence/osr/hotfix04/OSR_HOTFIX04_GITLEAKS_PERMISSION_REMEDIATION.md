# WARDEN-OSR-HOTFIX-04 — Gitleaks permission remediation

## Original failure

Dependabot-associated hosted log job `139379253744` shows:

```text
gitleaks version: 8.24.3
event type: pull_request
RequestError [HttpError]: Resource not accessible by integration
  status: 403
  url: https://api.github.com/repos/SITorch/Warden/pulls/4/commits
```

Source review at pinned action SHA
`dcedce43c6f43de0b836d1fe38946645c9c638dc` confirms that Gitleaks calls:

```text
GET /repos/{owner}/{repo}/pulls/{pull_number}/commits
```

to determine the scan base and head. The write-comment path only runs on detected
leaks and was not the failing operation. The failing operation was read-only PR
metadata access.

GitHub documentation for Dependabot on Actions confirms that `pull_request`
workflows triggered by Dependabot receive a read-only `GITHUB_TOKEN` by default
and Dependabot secrets, not ordinary Actions secrets.

## Least-privilege change

Only the `secret-scan` job in `.github/workflows/ci.yml` was changed:

```yaml
permissions:
  contents: read
  # Gitleaks uses the GitHub API to enumerate PR commits on pull_request
  # events. Read-only PR metadata is sufficient; no write scope is needed.
  pull-requests: read
```

Not added: `pull-requests: write`, `contents: write`, `write-all`, new secrets,
`pull_request_target`, or any new third-party action. All action pins remain
full verified commit SHAs:

| Action | Pin |
|---|---|
| `actions/checkout` | `11d5960a326750d5838078e36cf38b85af677262` |
| `dtolnay/rust-toolchain` | `39008827e6b4319a349e9a42dfc90579dd25f1ca` |
| `Swatinem/rust-cache` | `e9d7b9f1e587218970671bac74e5511ed9506e6a` |
| `gitleaks/gitleaks-action` | `dcedce43c6f43de0b836d1fe38946645c9c638dc` |
| `lycheeverse/lychee-action` | `e7477775783ea5526144ba13e8db5eec57747ce8` |

The hosted normal-PR job reported exactly:

```text
Contents: read
Metadata: read
PullRequests: read
```

## Local scanner verification

Gitleaks 8.24.3 (archive checksum verified against the upstream checksums file):

- `detect --source . --no-git --exit-code 1` → exit 0, no findings.
- `detect --source . --exit-code 1` → exit 0, 10 commits scanned, no leaks.

These are local source-tree checks only; they do not prove a hosted scan.

## Hosted execution paths

| Path | Status | Evidence |
|---|---|---|
| Push to remediation branch | `NOT_RUN` | Workflow push filter is `branches: [main]`; no push event was generated for `fix/osr-hotfix-04`. |
| Normal Pull Request | `PASS` | PR #9 `pull_request` run `45677956220`, `Secret scanning` job `139430468586` completed success: Gitleaks 8.24.3, event `pull_request`, 2 commits scanned, no leaks. |
| Dependabot Pull Request | `NOT_RUN` | No real Dependabot PR exists on the fixed commit. Existing Dependabot branches are based on the old baseline and were not rewritten. No event was fabricated. |

A successful normal-PR scan is not claimed as proof of Dependabot behavior.
The permission diagnosis and least-privilege change are evidence-backed, but an
actual Dependabot-event retest remains unavailable in this private staging repo.

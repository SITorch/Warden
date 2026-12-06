# OSR PR-REVIEW-05 GitHub Actions Security Review

Mission: `WARDEN-OSR-PR-REVIEW-05`
Target: `.github/workflows/ci.yml` at PR head `b7485e3e6271c83aebb59a5fcb59dd59cc397fd3`

## Evidence sources

* `raw/PR05_FULL_DIFF.diff` — exact workflow change.
* `.github/workflows/ci.yml` in the isolated inspection clone — complete current workflow.
* `raw/PR05_GH_JOB_139430468586_LOG.txt` — hosted Gitleaks permissions and result.
* `raw/PR05_GH_JOB_139430468684_LOG.txt` — hosted privileged-skip and SBOM evidence.
* `raw/PR05_GH_RUN_JOBS.json` — job and step conclusions.

## Triggers

```yaml
on:
  push:
    branches: [main]
  pull_request:
  workflow_dispatch:
```

* Push events are limited to `main`.
* Pull requests are not filtered by branch.
* Manual `workflow_dispatch` is allowed.
* No `pull_request_target` trigger was introduced.

## Permissions and least privilege

Workflow default:

```yaml
permissions:
  contents: read
```

Job scopes:

| Job | Permissions |
|---|---|
| `source-gates` | `contents: read` |
| `supply-chain` | `contents: read` |
| `secret-scan` | `contents: read`, `pull-requests: read` |
| `docs` | `contents: read` |

Review result:

* No `write-all`.
* No job-level write permission.
* No new secret.
* `GITHUB_TOKEN` is passed only to the Gitleaks action.
* All `actions/checkout` steps use `persist-credentials: false`.
* Hosted secret-scan log reports `Contents: read`, `Metadata: read`, `PullRequests: read`, and `Secret source: Actions`.
* No secret value was printed in any normalized hosted log reviewed.
* The added `pull-requests: read` is the minimum metadata scope needed for PR commit enumeration by the Gitleaks action.

## Third-party action pins

All third-party actions remain pinned to full-length commit SHAs:

| Action | Pin |
|---|---|
| `actions/checkout` | `11d5960a326750d5838078e36cf38b85af677262` |
| `dtolnay/rust-toolchain` | `39008827e6b4319a349e9a42dfc90579dd25f1ca` |
| `Swatinem/rust-cache` | `e9d7b9f1e587218970671bac74e5511ed9506e6a` |
| `gitleaks/gitleaks-action` | `dcedce43c6f43de0b836d1fe38946645c9c638dc` |
| `lycheeverse/lychee-action` | `e7477775783ea5526144ba13e8db5eec57747ce8` |

Hosted logs also show the lychee action downloaded by the pinned SHA.

## Tooling and build controls

* Rust toolchain: stable pinned by SHA-backed `dtolnay/rust-toolchain`; hosted logs show `rustc 1.100.0 (0ef1bc386 2026-11-09)`.
* `cargo-audit` pinned to `0.23.0`.
* `cargo-deny` pinned to `0.22.1`.
* Gitleaks `8.24.3` observed in hosted log.
* Cargo commands use `--locked --offline` after `cargo fetch --locked`.
* Release build is present.
* BPF source-to-object rebuild integrity uses `make bpf` and `git diff --exit-code`.
* BPF object/embedded-object integrity tests are present.
* SBOM verification pins the digest and asserts SPDX 2.3, 79 packages, and 78 relationships.

## Privileged exit-code 77 handling

Original form:

```bash
bash scripts/test-privileged.sh
rc=$?
```

Changed form:

```bash
rc=0
bash scripts/test-privileged.sh || rc=$?
if [ "$rc" -ne 77 ]; then
  echo "expected SKIP(77) on unprivileged CI, got $rc"
  exit 1
fi
echo "privileged runtime test: SKIP (NOT_RUN), not PASS"
```

Review result:

* The `|| rc=$?` form is necessary under the workflow's Bash execution with early-exit behavior; it captures the nonzero status instead of aborting before the explicit check.
* The stage still requires exactly `77`.
* Exit code `77` remains `SKIP / NOT_RUN`, not PASS.
* Hosted log printed `privileged runtime test: SKIP (NOT_RUN), not PASS`.
* The step is named `Privileged test remains skipped in ordinary CI` and concluded `success`; this means the workflow correctly verified the skip contract, not that privileged enforcement was executed.
* Downstream SBOM validation is unrelated and may continue after a recorded privileged skip.

## Failure propagation

* No `continue-on-error` was introduced by the PR diff.
* All four jobs completed with `success`.
* All listed steps in all four jobs completed with `success`.
* Normalized logs contain no `##[error]` lines.
* Conditional/post steps also completed successfully.

## Dependabot boundary

* No `pull_request_target` pattern.
* No Dependabot-specific credentials or secrets.
* No special privileged path for Dependabot contributions.
* No real Dependabot PR was available for this review; coverage remains `NOT_RUN`.

## Finding

`WORKFLOW_SECURITY_REVIEW=PASS`. The PR diff improves least privilege and preserves the privileged-test skip semantics. No meaningful new workflow security weakness was found in the exact change set.

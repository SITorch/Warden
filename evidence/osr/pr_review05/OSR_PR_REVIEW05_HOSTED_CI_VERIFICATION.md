# OSR PR-REVIEW-05 Hosted CI Run Verification

Mission: `WARDEN-OSR-PR-REVIEW-05`
Run: `45677956220`

## Evidence sources

* `raw/PR05_GH_RUN.json` — run metadata.
* `raw/PR05_GH_RUN_JOBS.json` — job and step conclusions.
* `raw/PR05_GH_CHECK_RUNS.json` — check runs for exact head SHA.
* `raw/PR05_GH_COMMIT_STATUSES.json` — legacy statuses.
* `raw/PR05_GH_JOB_139430467918_LOG.txt`
* `raw/PR05_GH_JOB_139430468346_LOG.txt`
* `raw/PR05_GH_JOB_139430468586_LOG.txt`
* `raw/PR05_GH_JOB_139430468684_LOG.txt`
* `raw/PR05_HOSTED_LOG_FACTS.txt` — parsed and computed facts.

## Run identity

| Field | Value |
|---|---|
| Run ID | `45677956220` |
| Workflow | `warden-ci` |
| Event | `pull_request` |
| Head branch | `fix/osr-hotfix-04` |
| Head SHA | `b7485e3e6271c83aebb59a5fcb59dd59cc397fd3` |
| PR head being reviewed | `b7485e3e6271c83aebb59a5fcb59dd59cc397fd3` |
| Actor / triggering actor | `SITorch` |
| Status | `completed` |
| Conclusion | `success` |
| Started | `2026-11-25T18:42:58Z` |
| Updated | `2026-11-25T18:51:40Z` |
| Repository | `SITorch/Warden`, private |

The run belongs to the exact PR head reviewed.

## Runner and toolchain facts from raw logs

* Runner OS: Ubuntu.
* Image reference: `ubuntu26/20261116.202`.
* Rust: `rustc 1.100.0 (0ef1bc386 2026-11-09)`.
* cargo-audit: `0.23.0`.
* cargo-deny: `0.22.1`.
* Gitleaks: `8.24.3`.
* Third-party actions remain SHA-pinned as recorded in `OSR_PR_REVIEW05_WORKFLOW_SECURITY_REVIEW.md`.

## Job results

| Job ID | Job name | Conclusion |
|---:|---|---|
| `139430467918` | Dependency audit and license policy | `success` |
| `139430468346` | Documentation link check | `success` |
| `139430468586` | Secret scanning | `success` |
| `139430468684` | Format, build, test, config and BPF integrity | `success` |

## Individual step results

### Dependency audit and license policy

All listed steps succeeded:

1. Set up job
2. Checkout source
3. Install pinned Rust toolchain
4. Install pinned audit tooling
5. Advisory audit of the locked dependency set
6. License and bans policy
7. Post Checkout source
8. Complete job

Key log facts:

* `Scanning Cargo.lock for vulnerabilities (72 crate dependencies)`
* `bans ok, licenses ok`

### Documentation link check

All listed steps succeeded:

1. Set up job
2. Checkout source
3. Markdown links (local targets only)
4. Post Checkout source
5. Complete job

### Secret scanning

All listed steps succeeded:

1. Set up job
2. Checkout full history for scanning
3. Gitleaks
4. Post Checkout full history for scanning
5. Complete job

Key log facts:

* `Contents: read`, `Metadata: read`, `PullRequests: read`
* `gitleaks version: 8.24.3`
* `event type: pull_request`
* `2 commits scanned`
* `no leaks found`

### Format, build, test, config and BPF integrity

All listed steps succeeded:

1. Set up job
2. Checkout source
3. Install pinned Rust components
4. Install native BPF build tools
5. Cache cargo artifacts
6. Fetch locked dependencies
7. Rust formatting
8. Compilation check
9. Unit and integration tests
10. Clippy
11. Release build
12. BPF source-to-object rebuild integrity
13. BPF object and embedded-object integrity
14. Strict configuration validation
15. Configuration-engine CLI regressions
16. Installer CLI regressions
17. Privileged test remains skipped in ordinary CI
18. SBOM format and inventory verification
19. Post Cache cargo artifacts
20. Post Checkout source
21. Complete job

Key log facts:

* Formatting, compilation check, tests, Clippy `-D warnings`, and release build all succeeded.
* Hosted unit/integration totals: `723 passed; 0 failed; 2 ignored`.
* Additional BPF integrity tests: `5 passed; 0 failed; 0 ignored`.
* `bpf object is current (all compile inputs + object hashes match bpf/.built-from)`.
* `warden: config validation: PASS_WITH_WARNINGS` for both checked configs.
* `ok: config engine CLI regression passed`.
* `ok: installer wizard regression passed`.
* `privileged runtime test: SKIP (NOT_RUN), not PASS`.
* `SBOM verified: SPDX-2.3, 79 packages, 78 relationships`.

## Check runs and statuses

* Check runs API: 4 GitHub Actions checks, all `completed` / `success`, with names exactly matching the four job names above.
* Commit statuses API: empty list. No legacy status results existed.
* Required status-check configuration could not be read because branch-protection/ruleset APIs returned HTTP 403. The exact successful check names are therefore recorded as recommended required checks, not claimed as currently configured requirements.

## Log integrity

* All four normalized job logs were fetched independently from the run.
* No `##[error]` line appears in any normalized log.
* No credential or token value appears in the normalized log facts reviewed.

## Conclusion

`HOSTED_CI=PASS` for exact head SHA `b7485e3e6271c83aebb59a5fcb59dd59cc397fd3`. No mandatory job is missing from the workflow definition, and all jobs that did run succeeded.

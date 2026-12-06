# WARDEN-OSR-HOTFIX-04 — Hosted CI results

## Runs observed

| Run | Commit | Event | Result | Reason |
|---:|---|---|---|---|
| `45663293297` | `895a91d0fb9c032e13cd7b1f79fbc8508a3f6f98` | push to `main` | `failure` | Original Clippy, cargo-deny and Dependabot Gitleaks findings |
| `45675557663` | `8e3f19d0da7f57d93860503c2ce4bce3f48b4a47` | `pull_request` | `failure` | Privileged test step aborted under `bash -e` with expected exit 77; SBOM stage did not execute |
| `45677956220` | `b7485e3e6271c83aebb59a5fcb59dd59cc397fd3` | `pull_request` | `success` | Final verification run; all four jobs completed successfully |

Final hosted run URL:
`https://github.com/SITorch/Warden/actions/runs/45677956220`

## Final run metadata

| Field | Value |
|---|---|
| Workflow | `warden-ci` |
| Run ID | `45677956220` |
| Head branch | `fix/osr-hotfix-04` |
| Head SHA | `b7485e3e6271c83aebb59a5fcb59dd59cc397fd3` |
| Event | `pull_request` |
| Actor | `SITorch` |
| Runner OS | Ubuntu 26.04 (`ubuntu26/20261116.202` image) |
| Rust | `rustc 1.100.0 (0ef1bc386 2026-11-09)` |
| cargo-audit | `0.23.0` |
| cargo-deny | `0.22.1` |
| Gitleaks | `8.24.3` |
| Start / end | `2026-11-25T18:42:58Z` / `2026-11-25T18:51:40Z` |

## Final job matrix

| Job | Job ID | Conclusion | URL |
|---|---:|---|---|
| Dependency audit and license policy | `139430467918` | `success` | https://github.com/SITorch/Warden/actions/runs/45677956220/job/139430467918 |
| Documentation link check | `139430468346` | `success` | https://github.com/SITorch/Warden/actions/runs/45677956220/job/139430468346 |
| Secret scanning | `139430468586` | `success` | https://github.com/SITorch/Warden/actions/runs/45677956220/job/139430468586 |
| Format, build, test, config and BPF integrity | `139430468684` | `success` | https://github.com/SITorch/Warden/actions/runs/45677956220/job/139430468684 |

No hosted job was skipped. Raw logs for every job are preserved in
`raw/OSR_HF04_HOSTED_FINAL_JOB_*_LOG.raw` and normalized `.txt` copies. No
`##[error]` line appears in any final-job log.

## Mandatory gate evidence from the final run

| Gate | Status | Evidence from hosted log |
|---|---|---|
| Rust formatting | PASS | `cargo fmt --all -- --check` step completed |
| Rust compilation | PASS | `cargo check --all-targets --locked --offline` step completed |
| Unit/integration tests | PASS | 14 result lines: 723 passed, 0 failed, 2 ignored |
| Clippy `-D warnings` | PASS | Clippy step completed after the `as_chunks` fix |
| Release build | PASS | `Finished release profile` at line 1598 |
| BPF rebuild / source-object integrity | PASS | `bpf object is current`; `git diff --exit-code` step completed |
| Embedded-object test | PASS | `the_embedded_object_is_byte_for_byte_the_object_on_disk ... ok` |
| Capability matrix | PASS | 4 tests passed |
| Strict config validation | PASS (exit 0) | Two `PASS_WITH_WARNINGS` results; warnings are pre-existing checkout mode/app-cgroup warnings |
| Config-engine CLI regressions | PASS | `ok: config engine CLI regression passed` |
| Installer CLI regressions | PASS | `ok: installer wizard regression passed` |
| cargo-audit | PASS | 72 locked crates scanned, no vulnerabilities |
| cargo-deny | PASS | `cargo deny check licenses bans` → `bans ok, licenses ok`; local full check also passed all four sections |
| Push secret scan | NOT_RUN | Push workflow filter is `branches: [main]`; no remediation-branch push event |
| Normal PR secret scan | PASS | Gitleaks 8.24.3, event `pull_request`, 2 commits scanned, no leaks |
| Dependabot PR secret scan | NOT_RUN | No real Dependabot PR exists on the fixed commit |
| Documentation checks | PASS | Documentation job `success` |
| SBOM validation | PASS | `SBOM verified: SPDX-2.3, 79 packages, 78 relationships` |

## Privileged stage handling

The privileged test remains intentionally outside hosted qualification. In the
final run the step printed:

```text
SKIP: not root (CAP_BPF cannot be assumed)
SKIP: privileged qualification was NOT executed (exit 77); this is not a PASS.
privileged runtime test: SKIP (NOT_RUN), not PASS
```

The workflow now treats exit 77 as the expected skip and continues to the SBOM
stage. This is not counted as a PASS.

## Action pins observed in the hosted logs

The runner logs show downloads of the exact pinned SHAs from the workflow; no
unpinned or new action was introduced:

- `actions/checkout@11d5960a326750d5838078e36cf38b85af677262`
- `dtolnay/rust-toolchain@39008827e6b4319a349e9a42dfc90579dd25f1ca`
- `Swatinem/rust-cache@e9d7b9f1e587218970671bac74e5511ed9506e6a`
- `gitleaks/gitleaks-action@dcedce43c6f43de0b836d1fe38946645c9c638dc`
- `lycheeverse/lychee-action@e7477775783ea5526144ba13e8db5eec57747ce8`

A Node.js 20 deprecation warning from the hosted runner is informational and
did not fail any job.

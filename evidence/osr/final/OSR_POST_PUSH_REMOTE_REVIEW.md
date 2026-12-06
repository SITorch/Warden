# OSR FINAL-03 — Post-push remote review (read-only)

Date: 2026-11-25  
Scope: read-only inspection of `https://github.com/SITorch/Warden.git` after the user-pushed candidate.  
Assistant-side remote writes: **NONE**. No push, tag, protection change, visibility change, release creation, issue/advisory creation, or workflow rerun was performed by the assistant.

## 1. Publication and tree identity

User push is confirmed and is the current remote state:

| Field | Value |
|---|---|
| Remote commit | `895a91d0fb9c032e13cd7b1f79fbc8508a3f6f98` |
| Author | `aiprotect <qrbashayan@gmail.com>` |
| Commit date | `2026-11-25T20:47:24+03:30` |
| Commit count on `main` | `1` |
| Tags | none |
| Remote tree vs frozen 119-file candidate | exact match |

Tree verification against `raw/OSR_FINAL_CANDIDATE_MANIFEST.sha256`:

```text
git_file_count=119
manifest_file_count=119
missing_from_remote=0
extra_in_remote=0
content_matched=119
content_mismatch=0
private_paths_in_tree=[]
```

The pushed tree is therefore byte-for-byte the locally frozen public candidate. The publication status is `PERFORMED_BY_USER`; it was not performed by the assistant.

## 2. Repository state

Read-only REST result (`raw/OSR_GH_REPO_POST_REVIEW.json`):

| Field | Value |
|---|---|
| `full_name` | `SITorch/Warden` |
| `private` | `true` |
| `visibility` | `private` |
| `default_branch` | `main` |
| `license` | `GPL-2.0` |
| `description` | `null` |
| `topics` | empty |
| `has_issues` | `true` |
| Branch protection API | `403` — requires GitHub Pro or a public repository |

Consequence: the public Alpha / public-repository gate remains **BLOCKED**. Repository visibility was not changed by the assistant.

## 3. Hosted CI — push run `45663293297`

The first push run of `warden-ci` completed with conclusion `failure` for commit `895a91d0fb9c`. Hosted CI is therefore **RUN and FAILED**, not `NOT_RUN` and not `PASS`.

Job results from `raw/OSR_GH_RUN_45663293297_JOBS.json`:

| Job | Result | Failing step |
|---|---|---|
| Format, build, test, config and BPF integrity | `failure` | Step 10, `Clippy` |
| Dependency audit and license policy | `failure` | Step 6, `License and bans policy` |
| Secret scanning | `success` | — |
| Documentation link check | `success` | — |

Head check-run API confirms the same two failures and two successes (`raw/OSR_GH_HEAD_CHECK_RUNS.json`).

### 3.1 Clippy failure — source/toolchain drift, not an environment abort

Command from `ci.yml`:

```sh
cargo clippy --all-targets --all-features --locked --offline -- -D warnings
```

Hosted toolchain: `rustc 1.100.0 (0ef1bc386 2026-11-09)`, selected by the pinned `dtolnay/rust-toolchain` action with input `stable`.

Exact failure (`raw/OSR_GH_JOB_139378588240_LOG.txt`, lines 1511–1524):

```text
error: using `chunks_exact` with a constant chunk size
   --> src/btf_compat.rs:335:34
335 |         for param in proto.extra.chunks_exact(8).take(proto.vlen as usize) {
    |                                  ^^^^^^^^^^^^^^^ help: consider using `as_chunks` instead: `as_chunks::<8>().0.iter()`
    = note: `-D clippy::chunks-exact-to-as-chunks` implied by `-D warnings`
```

Preceding gates in the same job passed: formatting, `cargo check`, all unit/integration tests. Later steps, including release build, BPF object integrity, strict config CLI, installer CLI, privileged-SKIP check, and SBOM verification, were `skipped` after this failure. Their hosted status is **NOT_RUN**, not PASS.

Local final gates had used `rustc 1.95.0`; this lint was not triggered there. This is toolchain drift exposed on the hosted `stable` channel, not a BPF/kernel environment failure.

Suggested source fix for a future user-authored candidate: replace the constant-size `chunks_exact(8)` iteration with the lint-recommended `as_chunks::<8>().0.iter().take(...)`, preserving the existing remainder/short-count check. An alternative would be pinning CI to an older toolchain, but that weakens the current stable-channel policy.

### 3.2 License policy failure — Cargo/SPDX metadata mismatch

Command from `ci.yml`:

```sh
cargo deny check licenses bans
```

Hosted tool: `cargo-deny 0.22.1`. `cargo audit --file Cargo.lock` passed immediately before this step.

Exact failure (`raw/OSR_GH_JOB_139378588816_LOG.txt`, lines 1218–1248):

```text
warning[parse-error]: error parsing SPDX license expression
  --> Cargo.toml:6:12
6 | license = "GPL-2.0"
  |            ------- a deprecated license identifier was used

error[rejected]: failed to satisfy license requirements
  --> Cargo.toml:6:12
6 | license = "GPL-2.0"
  |            -------
  |            rejected: license is not explicitly allowed

warning[license-not-encountered]: license was not encountered
  --> deny.toml:19:4
19 |   "GPL-2.0-only",
  |    unmatched license allowance

bans ok, licenses FAILED
```

`Cargo.toml` uses the deprecated identifier `GPL-2.0`, while `deny.toml` allows only `GPL-2.0-only`. No vulnerable advisory was reported; the failure is an SPDX policy mismatch. Local `cargo deny` was unavailable, so this was not caught in the local candidate gates.

Suggested fix for a future user-authored candidate: make the SPDX expressions consistent (normally `license = "GPL-2.0-only"` in `Cargo.toml`) and re-run the full hosted CI. Any license-metadata change should remain consistent with the repository notices and legal-review caveats.

## 4. Dependabot pull-request runs

The run list currently contains 11 runs: 4 `failure`, 2 `success`, 5 still `in_progress`/`queued`. The two completed PR failures examined (`45663480084`, `45663477949`) show the same Clippy and license failures.

Additionally, their Secret scanning jobs failed with a GitHub API permission error:

```text
GET https://api.github.com/repos/SITorch/Warden/pulls/4/commits
status: 403
x-accepted-github-permissions: pull_requests=read
message: 'Resource not accessible by integration'
```

The workflow currently sets only `contents: read`. The gitleaks action needs `pull-requests: read` on PR events. This is a workflow-permission defect; the push-event secret scan passed. No source-secret finding was reported in those logs.

## 5. Private vulnerability reporting (PVR)

Status remains **NOT_CONFIGURED / NOT_TESTED / BLOCKED**:

- `GET /repos/SITorch/Warden/security-advisories` returned `404`.
- No API-visible PVR enablement field is exposed by REST or the repository GraphQL fields.
- GitHub documentation requires repository-level admin enablement and monitored notifications, followed by an end-to-end private report test.
- No private test report was submitted; doing so would be a remote write and was not authorized for this review.

The presence of `SECURITY.md` and `.github/VULNERABILITY_REPORT.yml` in the tree is **not** a PVR pass. PVR must not be reported as enabled or verified.

## 6. Verdict

| Gate | Status |
|---|---|
| User push performed | `PERFORMED_BY_USER` |
| Remote tree matches frozen candidate | `PASS` |
| Hosted CI push run | `FAIL` |
| Hosted BPF/CLI/SBOM steps after Clippy | `NOT_RUN` (skipped) |
| Advisory audit | `PASS` on hosted run |
| Secret scanning, push event | `PASS` on hosted run |
| Documentation links, push event | `PASS` on hosted run |
| PVR | `BLOCKED` |
| Public Alpha / public repo | `RELEASE_BLOCKED` |
| Production qualification | `NOT_QUALIFIED / BLOCKED` |
| Assistant-side remote modification | `NONE` |

The local readiness conclusion `READY_WITH_LIMITATIONS` is unchanged as a description of the frozen candidate, but the externally observable release state is red: hosted CI failed, PVR is unverified, and the repository is private. No release, public Alpha, or production claim is supported by the current evidence.

## 7. Evidence

All artifacts are under `evidence/osr/final/raw/`:

- `OSR_GH_RUN_45663293297_JOBS.json`
- `OSR_GH_RUN_45663480084_JOBS.json`
- `OSR_GH_RUN_45663477949_JOBS.json`
- `OSR_GH_JOB_139378588240_LOG.txt` (normalized Clippy failure log)
- `OSR_GH_JOB_139378588816_LOG.txt` (normalized cargo-deny failure log)
- `OSR_GH_JOB_139379253744_LOG.txt`
- `OSR_GH_JOB_139379247622_LOG.txt`
- `OSR_GH_ACTIONS_RUNS_POST_REVIEW.json`
- `OSR_GH_HEAD_CHECK_RUNS.json`
- `OSR_GH_REPO_POST_REVIEW.json`
- `OSR_POST_PUSH_REMOTE_REVIEW_EVIDENCE.sha256`

The GitHub token was read from `/home/anonymous/Desktop/key.txt` only in memory for authenticated read-only API calls and authenticated clone; it is not present in any report, log artifact, manifest, or stored remote URL.

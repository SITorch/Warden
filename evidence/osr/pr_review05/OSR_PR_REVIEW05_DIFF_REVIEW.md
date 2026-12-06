# OSR PR-REVIEW-05 Exact PR Diff Review

Mission: `WARDEN-OSR-PR-REVIEW-05`
Target: PR #9, head `b7485e3e6271c83aebb59a5fcb59dd59cc397fd3`, base `895a91d0fb9c032e13cd7b1f79fbc8508a3f6f98`

## Evidence sources

* `raw/PR05_FULL_DIFF.diff` — independently extracted exact diff from the fresh isolated clone.
* `raw/PR05_DIFF_STAT.txt`, `raw/PR05_CHANGED_FILES.txt` — independently generated file list/statistics.
* `raw/PR05_GH_PR9_FILES.json` — live GitHub file list.
* `raw/PR05_GH_PR9_COMMITS.json`, `raw/PR05_PR_COMMIT_LIST.txt` — PR commit list.
* `raw/PR05_LICENSE_DIGESTS.txt` — head-side digests of licensing/BPF artifacts.

## Exact changed-file list

`git diff --check 895a91d0fb9c032e13cd7b1f79fbc8508a3f6f98..HEAD` exited 0.

| Status | File | Additions | Deletions |
|---|---|---:|---:|
| Modified | `.github/workflows/ci.yml` | 5 | 2 |
| Modified | `Cargo.toml` | 1 | 1 |
| Modified | `src/btf_compat.rs` | 64 | 3 |

Totals: `3 files changed, 70 insertions(+), 6 deletions(-)`.

The changed-file list and totals agree between the live GitHub API and the independently extracted diff.

## Unexpected-file and integrity checks

Expected values were confirmed:

```text
changed_files = 3
unexpected_files = 0
private_evidence_in_pr = 0
private_parent_history = 0
```

Checks performed:

* No added, deleted, renamed, generated, or binary files appeared in the diff.
* No `Cargo.lock` change.
* No documentation or SBOM change.
* No BPF source or BPF object change.
* No private evidence path or `evidence/` material in the PR tree.
* No secret-pattern matches in the diff (`ghp_`, `github_pat_`, private-key headers, `api_key=` forms).
* No secret-pattern matches in the inspected working tree outside `.git`.
* No suspicious path such as `target/`, `.git/`, `.zip`, or `private/`.

## Review of each changed file

### `.github/workflows/ci.yml`

Two narrowly scoped changes:

1. The privileged wrapper now uses `rc=0; bash scripts/test-privileged.sh || rc=$?` and continues to require `rc == 77`. This preserves SKIP/NOT_RUN semantics and prevents `bash -e` from aborting before the explicit check.
2. The `secret-scan` job gains job-level `permissions: pull-requests: read` in addition to `contents: read`, with an explanatory comment. No write scope is introduced.

Details are in `OSR_PR_REVIEW05_WORKFLOW_SECURITY_REVIEW.md`.

### `Cargo.toml`

One line changes from:

```toml
license = "GPL-2.0"
```

to:

```toml
license = "GPL-2.0-only"
```

No dependency, version, feature, build, or profile field changed. Details are in `OSR_PR_REVIEW05_LICENSE_REVIEW.md`.

### `src/btf_compat.rs`

The `chunks_exact(8)` parameter extraction is replaced with a small helper using `slice::as_chunks::<8>()`, plus two focused regression tests. Details are in `OSR_PR_REVIEW05_CLIPPY_REVIEW.md`.

## Unchanged-file verification

Evidence: `raw/PR05_LICENSE_DIGESTS.txt` and direct Git object-ID comparison in the isolated clone.

The following files are byte-identical between baseline and head:

* `LICENSE`
* `deny.toml`
* `Cargo.lock`
* `docs/release/warden_alpha1.spdx.json`
* `bpf/warden.bpf.c`
* `bpf/warden.h`
* `bpf/warden.bpf.o`

## Finding

No material defect was found in the exact diff. The change set is consistent with the stated HOTFIX-04 remediation scope and contains no unrelated commits or files.

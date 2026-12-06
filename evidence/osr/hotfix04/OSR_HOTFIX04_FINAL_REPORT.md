MISSION_ID=WARDEN-OSR-HOTFIX-04

BASELINE_COMMIT=895a91d0fb9c032e13cd7b1f79fbc8508a3f6f98

CLIPPY=PASS
LICENSE_POLICY=PASS
GITLEAKS_PUSH=NOT_RUN
GITLEAKS_NORMAL_PR=PASS
GITLEAKS_DEPENDABOT_PR=NOT_RUN

LOCAL_GATES=PASS
HOSTED_CI=PASS
REMOTE_BRANCH=PUSHED_AND_VERIFIED

MAIN_MODIFIED=NO
FORCE_PUSH=NO
PUBLIC_VISIBILITY_CHANGE=NO
PUBLICATION=NOT_PERFORMED

PVR=BLOCKED / NOT_TESTED
BINARY_DISTRIBUTION=LEGAL_REVIEW_REQUIRED
PRODUCTION=NOT_QUALIFIED / BLOCKED

Privileged runner: SKIP / NOT_RUN (exit 77). `LOCAL_GATES=PASS` covers all
applicable gates only; the privileged stage is not counted as a PASS.

# WARDEN-OSR-HOTFIX-04 — Final report

## 1. Initial diagnosis

The private repository `SITorch/Warden` was still at baseline
`895a91d0fb9c032e13cd7b1f79fbc8508a3f6f98`, private, with 119 files matching the
OSR-FINAL-03 manifest and no tags. Hosted run `45663293297` had three real
defects:

1. Rust 1.100.0 Clippy rejected constant-size `chunks_exact(8)` in
   `src/btf_compat.rs` with `clippy::chunks_exact_to_as_chunks`.
2. cargo-deny 0.22.1 could not parse the deprecated SPDX string `GPL-2.0` in
   `Cargo.toml` and did not see the configured `GPL-2.0-only` allow-list entry.
3. A Dependabot-associated Gitleaks run received HTTP 403 from
   `GET /repos/SITorch/Warden/pulls/4/commits` because the workflow granted only
   `contents: read` and the action needs read-only PR commit metadata.

The first hosted verification run on the remediation source, `45675557663`,
then failed for a fourth reason: the workflow invoked the privileged test under
`bash -e`, so its expected exit 77 aborted the step before the intended skip
handling could run. The SBOM stage therefore did not execute in that run.

## 2. Exact files changed

Final diff against baseline: 3 files changed, 70 insertions, 6 deletions.

```text
.github/workflows/ci.yml
Cargo.toml
src/btf_compat.rs
```

No change was made to `Cargo.lock`, `deny.toml`, `LICENSE`, SBOM, BPF source or
object, dependencies, documentation, or unrelated source.

## 3. Root cause of each original failure

- **Clippy:** new Rust 1.100.0 lint `clippy::chunks_exact_to_as_chunks` on a
  constant 8-byte chunk size in BTF function-prototype parsing.
- **License policy:** deprecated/ambiguous package metadata `GPL-2.0` did not
  parse as a current SPDX expression and did not match cargo-deny's
  `GPL-2.0-only` allow-list. The policy itself was correct for the intended
  grant.
- **Gitleaks 403:** pinned Gitleaks Action enumerates PR commits through the
  GitHub REST API. Dependabot-triggered `pull_request` events receive a
  read-only token; the job lacked `pull-requests: read`.
- **First remediation hosted failure:** `bash -e` treated expected exit 77 as a
  hard step failure before the `rc` check, preventing downstream SBOM
  verification.

## 4. Clippy code change and regression evidence

`src/btf_compat.rs` now uses stable `slice::as_chunks::<8>()` through a small
`prototype_param_type_ids` helper. Full-chunk semantics, remainder behavior,
`vlen` bounding, and the declared-vs-observed argument count error path are
preserved. No lint suppression was added. `as_chunks` stabilized in Rust 1.88;
the package declares no older MSRV and hosted CI uses Rust 1.100.0.

Two regression tests were added for exact chunks, multiple chunks, no complete
chunk, non-empty remainder, truncation, and empty input. Local targeted tests,
full Clippy `-D warnings`, and hosted Clippy on the exact final commit all
passed.

## 5. License decision and cargo-deny interpretation

The legal intent is `GPL-2.0-only`, supported by the GPLv2 license text,
`THIRD_PARTY_NOTICES.md`, `CONTRIBUTING.md`, the license-attribution report, and
the SBOM's `licenseConcluded`. `Cargo.toml` was changed from `GPL-2.0` to
`GPL-2.0-only`. `deny.toml` was not broadened; no `GPL-2.0-or-later`, wildcard,
or blanket copyleft allowance was added. `Cargo.lock` and license text are
byte-identical to baseline. Local cargo-deny 0.22.1 reported all four sections
ok; hosted cargo-deny 0.22.1 reported `bans ok, licenses ok`.

## 6. Gitleaks event/permission diagnosis

The exact failing API call was PR commit listing, not a write operation. The
`secret-scan` job now has:

```yaml
permissions:
  contents: read
  pull-requests: read
```

This is job-scoped and read-only. No write scope, new secret, new action, or
`pull_request_target` event was introduced; all action pins remain full SHAs.

Hosted normal-PR evidence: PR #9 run `45677956220`, secret-scan job
`139430468586` succeeded with `Contents: read`, `Metadata: read`,
`PullRequests: read`; Gitleaks 8.24.3 scanned 2 commits and found no leaks.

## 7. Local toolchain versions

```text
rustc/cargo        1.100.0 (0ef1bc386 2026-11-09)
cargo-deny         0.22.1
cargo-audit        0.23.0
gitleaks           8.24.3
bpftool            v7.7.0 (libbpf v1.7)
clang              Ubuntu clang 21.1.8
```

## 8. Full local test results

On the exact final commit, with the target directory under
`/home/anonymous/.cache/warden-hotfix04-target-1.100`:

```text
cargo fmt --check              PASS
cargo check --all-targets      PASS
cargo test                     PASS — 723 passed, 0 failed, 2 ignored
cargo clippy -D warnings       PASS
cargo build --release          PASS
make bpf                       PASS — object current, unchanged
BPF integrity tests            PASS
strict config validation       PASS
make config-check              PASS
make self-test                 PASS
make test-cli                  PASS
gitleaks (no-git and git)      PASS — no findings
cargo audit --file Cargo.lock  PASS — 0 vulnerabilities
cargo deny check               PASS — advisories/bans/licenses/sources ok
scripts/test-privileged.sh     SKIP / NOT_RUN — exit 77
```

`PASS` here means all applicable gates. The privileged runner is deliberately
not considered a pass.

## 9. Hosted Actions run ID and job matrix

Final run: `45677956220`, event `pull_request`, actor `SITorch`, commit
`b7485e3e6271c83aebb59a5fcb59dd59cc397fd3`, conclusion `success`.

| Job | ID | Conclusion |
|---|---:|---|
| Dependency audit and license policy | `139430467918` | success |
| Documentation link check | `139430468346` | success |
| Secret scanning | `139430468586` | success |
| Format, build, test, config and BPF integrity | `139430468684` | success |

All previously skipped downstream stages executed, including release build,
BPF integrity, config/CLI checks, and SBOM validation. Hosted tests reported
723 passed / 0 failed / 2 ignored in the main test step, plus 5 additional BPF
integrity tests. The privileged stage was explicitly `SKIP / NOT_RUN`, not PASS.

## 10. Dependabot-specific retest status

```text
GITLEAKS_PUSH            = NOT_RUN
GITLEAKS_NORMAL_PR       = PASS
GITLEAKS_DEPENDABOT_PR   = NOT_RUN
```

No push-event run was generated because the workflow push filter is
`branches: [main]`. No real Dependabot PR exists on the fixed commit; existing
Dependabot branches are based on the old baseline. No event was fabricated and
no write permission was granted.

## 11. New candidate path and manifest

```text
candidate = /tmp/opencode/osr/hotfix04.Cbcpsv/candidate/HOTFIX04_FINAL
manifest  = Warden/evidence/osr/hotfix04/raw/OSR_HF04_FINAL_CANDIDATE_MANIFEST.sha256
files     = 119
bytes     = 7,769,064
symlinks  = 0
executables = 5
forbidden files = 0
xattrs    = 0
verification = 119/119 OK, exit 0
```

The earlier `HOTFIX04` candidate was preserved as historical evidence.

## 12. New remediation branch and commit SHA

```text
branch = fix/osr-hotfix-04
final_commit = b7485e3e6271c83aebb59a5fcb59dd59cc397fd3
parent_of_final_commit = 8e3f19d0da7f57d93860503c2ce4bce3f48b4a47
branch_point = 895a91d0fb9c032e13cd7b1f79fbc8508a3f6f98
PR = https://github.com/SITorch/Warden/pull/9 (open, not merged)
```

## 13. Remote tree verification

Remote branch SHA equals local SHA. Fetch-back diff exit code was 0 with
left/right counts `0 0`. Remote tree had 119 files, zero missing, zero extra,
zero content mismatches, and zero private paths against the final manifest.
`main` remained at the exact baseline SHA throughout. No tags were created.

## 14. Outstanding GitHub administrator actions

- Branch protection/ruleset is blocked by the private-repository API plan;
  the maintainer must configure it after visibility/plan approval using the
  exact job names from run `45677956220`.
- Enable and test PVR after public visibility is explicitly authorized.
- If Dependabot Gitleaks verification is required, create a real suitable
  Dependabot PR against the fixed source and inspect its hosted job log.
- Do not merge PR #9 until the owner authorizes it.

## 15. Remaining release and production blockers

```text
PVR                   = BLOCKED / NOT_TESTED
BINARY_DISTRIBUTION   = LEGAL_REVIEW_REQUIRED
PRODUCTION            = NOT_QUALIFIED / BLOCKED
PUBLIC_REPOSITORY     = NOT_AUTHORIZED
```

Native runtime libraries with `NOASSERTION` remain unresolved. No armed
enforcement, multi-kernel test, soak test, or clean-host qualification was
performed. No release, package, tag, visibility change, or merge occurred.

## 16. Links to private evidence and raw logs

Evidence root:
`/home/anonymous/Desktop/Project/Warden/evidence/osr/hotfix04/`

Key files:

```text
OSR_HOTFIX04_BASELINE.md
OSR_HOTFIX04_CLIPPY_REMEDIATION.md
OSR_HOTFIX04_LICENSE_RECONCILIATION.md
OSR_HOTFIX04_GITLEAKS_PERMISSION_REMEDIATION.md
OSR_HOTFIX04_LOCAL_GATE_MATRIX.md
OSR_HOTFIX04_HOSTED_CI_RESULTS.md
OSR_HOTFIX04_REMOTE_TREE_VERIFICATION.md
OSR_HOTFIX04_BRANCH_PROTECTION_HANDOFF.md
OSR_HOTFIX04_EXTERNAL_BLOCKERS.md
OSR_HOTFIX04_FINAL_REPORT.md
OSR_HOTFIX04_EVIDENCE_INDEX.md
OSR_HOTFIX04_FINAL_STATUS_LEDGER.json
raw/OSR_HF04_FINAL_CANDIDATE_MANIFEST.sha256
raw/OSR_HF04_FINAL_MANIFEST_VERIFY.txt
raw/OSR_HF04_FINAL_REMEDIATION.diff
raw/OSR_HF04_LOCAL_GATE_EXITS_FINAL.tsv
raw/OSR_HF04_HOSTED_RUNS_FINAL.json
raw/OSR_HF04_HOSTED_FINAL_RUNS.json
raw/OSR_HF04_HOSTED_FINAL_JOBS.json
raw/OSR_HF04_HOSTED_FINAL_JOB_*_LOG.raw
raw/OSR_HF04_HOSTED_FINAL_JOB_*_LOG.txt
```

Final hosted run:
`https://github.com/SITorch/Warden/actions/runs/45677956220`

Private PR:
`https://github.com/SITorch/Warden/pull/9`

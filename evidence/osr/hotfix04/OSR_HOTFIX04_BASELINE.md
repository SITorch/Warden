# WARDEN-OSR-HOTFIX-04 — Baseline and scope verification

Date: 2026-11-25  
Classification: private evidence. Do not copy into the public remediation branch.

## Authoritative identity

| Field | Observed value |
|---|---|
| Repository | `SITorch/Warden` |
| Visibility | `private` (`private=true`, `visibility=private`) |
| Default branch | `main` |
| Baseline commit | `895a91d0fb9c032e13cd7b1f79fbc8508a3f6f98` |
| Previous candidate | OSR-FINAL-03 |
| Expected files | 119 |
| Failed initial hosted run | `45663293297` |
| Remediation branch | `fix/osr-hotfix-04` |
| Final remediation commit | `b7485e3e6271c83aebb59a5fcb59dd59cc397fd3` |

## Baseline verification performed before edits

The previously frozen candidate was still present at
`/tmp/opencode/osr/osr-final03.m9l70G/candidate/WARDEN`. It was verified against
`Warden/evidence/osr/final/raw/OSR_FINAL_CANDIDATE_MANIFEST.sha256`:

```text
files                 = 119
bytes                 = 7,766,000
symlinks              = 0
forbidden files       = 0
manifest checks       = 119/119 OK
missing               = 0
extra                 = 0
content mismatches    = 0
```

Key baseline digests independently recomputed:

| Object | Bytes | SHA-256 |
|---|---:|---|
| `bpf/warden.bpf.o` | 1,243,656 | `2461fbcded10b6caacef31d587df007e3ed935740327c47196a50fd7eaae5b3a` |
| `Cargo.lock` | 16,682 | `509d60d0d324a152ea174ed68da2bf79dca2dd8716266bc46d8d692946f51a8f` |
| `Cargo.toml` | 1,658 | `4a0b7785782a25f72b9e1ebd9df9ea604b7fd72c632524416f3666e41c8a086e` |
| `deny.toml` | 633 | `02d5de79f19e1fbe2ba1d7221125a68e1ad2afa02f5f20a1133ad190023aaf96` |
| `.github/workflows/ci.yml` | 6,640 | `88308833cd3f6f4c5e89db51dcf7383ba3a97ebb6216062f5dc1361d6acc99af` |
| `src/btf_compat.rs` | 28,070 | `92f0834baf8bd7c56c6d862fd58661205107e7f6cf3fca1ef9a6527a2589fd08` |

The remote `main` ref was `895a91d0fb9c032e13cd7b1f79fbc8508a3f6f98`, with no
tags. The repository API confirmed private visibility. No intervening or
unknown commits were present on `main`.

## Initial hosted failure evidence

Run `45663293297` had four jobs. The original Clippy job failed on Rust 1.100.0 at
`src/btf_compat.rs:335` with `clippy::chunks_exact_to_as_chunks`; the license job
failed under cargo-deny 0.22.1; and the Dependabot PR secret scan failed with
HTTP 403 on `GET /repos/SITorch/Warden/pulls/4/commits`. Raw logs are preserved in
`raw/OSR_HF04_JOB_*_LOG.raw` and `raw/OSR_HF04_JOB_*_LOG.txt`.

The prior read-only review was read from
`Warden/evidence/osr/final/OSR_POST_PUSH_REMOTE_REVIEW.md`, together with the
stored `OSR_GH_*` raw API responses.

## Isolated work environment

A fresh clone was created at:

```text
/tmp/opencode/osr/hotfix04.Cbcpsv/WARDEN
```

It contains only the existing public-candidate root commit, not the parent
project history and not the private evidence package. The branch
`fix/osr-hotfix-04` was created from the exact baseline commit. The destination
branch was absent before the first push. The canonical parent worktree was not
used for remediation edits; unrelated user modifications elsewhere in the parent
project were left untouched.

## Change scope

Two normal commits were made on the remediation branch:

1. `8e3f19d0da7f57d93860503c2ce4bce3f48b4a47` — three source/workflow fixes.
2. `b7485e3e6271c83aebb59a5fcb59dd59cc397fd3` — workflow fix for the hosted
   privileged-test SKIP handling discovered during verification.

Final diff against baseline: 3 files changed, 70 insertions, 6 deletions:

```text
.github/workflows/ci.yml
Cargo.toml
src/btf_compat.rs
```

No dependency, lockfile, license-text, SBOM, BPF object, or unrelated source
change was made.

# WARDEN-OSR-HOTFIX-04 — Remote tree and branch verification

## Remote identity

| Field | Value |
|---|---|
| Repository | `SITorch/Warden` |
| Visibility at final check | `private` |
| Default branch | `main` |
| `main` SHA (before and after) | `895a91d0fb9c032e13cd7b1f79fbc8508a3f6f98` |
| Remediation branch | `refs/heads/fix/osr-hotfix-04` |
| Remote remediation SHA | `b7485e3e6271c83aebb59a5fcb59dd59cc397fd3` |
| Local remediation SHA | `b7485e3e6271c83aebb59a5fcb59dd59cc397fd3` |
| Tags | none |

## Push history

Both pushes were normal GitHub pushes from the isolated clone:

```text
8e3f19d..b7485e3  fix/osr-hotfix-04 -> fix/osr-hotfix-04
```

No force push, force-with-lease, branch deletion, tag, merge, release, package,
visibility change, settings change, or secret change was performed.

After the second push the branch was fetched back and compared:

```text
local  = b7485e3e6271c83aebb59a5fcb59dd59cc397fd3
remote = b7485e3e6271c83aebb59a5fcb59dd59cc397fd3
git diff --exit-code HEAD refs/remotes/origin/fix/osr-hotfix-04 -> 0
left/right commit counts -> 0 0
```

Raw evidence: `raw/OSR_HF04_PUSH.txt`, `raw/OSR_HF04_PUSH2.txt`,
`raw/OSR_HF04_POSTPUSH_BRANCH.txt`, `raw/OSR_HF04_FINAL_REFS.txt`.

## Tree verification against the final manifest

The fetched remote branch tree was checked against
`raw/OSR_HF04_FINAL_CANDIDATE_MANIFEST.sha256`:

```text
remote_branch_files = 119
manifest_files      = 119
missing_from_remote = 0
extra_in_remote     = 0
content_mismatch    = 0
private_paths       = []
```

No evidence, log, target, credential, archive, or parent-project history path is
present in the remote tree.

## Final candidate

| Field | Value |
|---|---|
| Candidate path | `/tmp/opencode/osr/hotfix04.Cbcpsv/candidate/HOTFIX04_FINAL` |
| Earlier candidate preserved | `/tmp/opencode/osr/hotfix04.Cbcpsv/candidate/HOTFIX04` |
| Files | 119 |
| Bytes | 7,769,064 |
| Symlinks | 0 |
| Executables | 5 |
| Forbidden files | 0 |
| Extended attributes | 0 |
| Manifest verification | 119/119 `OK`, exit 0 |

Important unchanged digests in the final candidate:

| Object | SHA-256 |
|---|---|
| `bpf/warden.bpf.o` | `2461fbcded10b6caacef31d587df007e3ed935740327c47196a50fd7eaae5b3a` |
| `Cargo.lock` | `509d60d0d324a152ea174ed68da2bf79dca2dd8716266bc46d8d692946f51a8f` |
| `deny.toml` | `02d5de79f19e1fbe2ba1d7221125a68e1ad2afa02f5f20a1133ad190023aaf96` |
| `Cargo.toml` | `9976c4def287c1ff21d34e8094d968f855486af70eafc5a492243f838f6d573b` |
| `.github/workflows/ci.yml` | `0c2608624698c388fa1b1ac32388b202dcd9d0c473563287b577f51748955527` |
| `src/btf_compat.rs` | `23367501ae18f685477f9c75b7219231129fb54a433b82c4f6074390098152e8` |

## Final diff scope

```text
.github/workflows/ci.yml |  7 +++--
Cargo.toml               |  2 +-
src/btf_compat.rs        | 67 +++++++++++++++++++++++++++++++++++++++++++++---
3 files changed, 70 insertions(+), 6 deletions(-)
```

The exact diff is preserved in `raw/OSR_HF04_FINAL_REMEDIATION.diff`. A pattern
scan found no token, private key, or API-key material in the diff.

## Pull request

PR #9 remains open and unmerged:

```text
number = 9
state = open
merged = false
base  = main
head  = fix/osr-hotfix-04
head_sha = b7485e3e6271c83aebb59a5fcb59dd59cc397fd3
url = https://github.com/SITorch/Warden/pull/9
```

Raw response: `raw/OSR_HF04_GH_FINAL_PR9.json`.

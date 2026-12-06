# WARDEN OSR-FINAL-03 — Final Gate Matrix

status=`PASS` for local clean-export verification; privileged runtime is
`SKIP` and hosted CI is `NOT_RUN`. Prepared 2026-11-25. This is a private report.

All gates below were executed from the exact final candidate at
`/tmp/opencode/osr/osr-final03.m9l70G/candidate/WARDEN`, with
`CARGO_TARGET_DIR=/home/anonymous/.cache/prq-export-target`. The target directory
is outside the candidate and outside untrusted execution prefixes. Raw output:
`raw/OSR_FINAL_CLEAN_EXPORT_GATES.txt`; exit ledger:
`raw/OSR_FINAL_GATE_EXITS.tsv`.

## 1. Exit ledger

| Gate | Exit | Status |
|---|---:|---|
| `make bpf` | 0 | `PASS` |
| BPF object SHA-256 | 0 | `PASS` |
| `Cargo.lock` SHA-256 | 0 | `PASS` |
| `cargo fmt --all -- --check` | 0 | `PASS` |
| `cargo check --all-targets --offline --locked` | 0 | `PASS` |
| `cargo test --offline --locked` | 0 | `PASS` |
| `cargo clippy --all-targets --all-features --offline --locked -- -D warnings` | 0 | `PASS` |
| `cargo build --release --offline --locked` | 0 | `PASS` |
| Embedded-object + capability-matrix tests | 0 | `PASS` |
| Debug build | 0 | `PASS` |
| Strict config validation (example) | 0 | `PASS` |
| Strict config validation (full fixture) | 0 | `PASS` |
| Config-engine CLI regressions | 0 | `PASS` |
| Installer CLI regressions | 0 | `PASS` |
| Privileged runtime runner | 77 | `SKIP` / `NOT_RUN` |
| SBOM format/inventory validation | 0 | `PASS` |
| Fallback secret-pattern scan | 0 | `PASS` (classification required) |

## 2. Test totals

`cargo test --offline --locked` reported 16 test binaries: **726 passed,
0 failed, 2 ignored**. The two ignored tests are the privileged runtime case;
the dedicated runner separately returned exit 77 with the message
`SKIP: privileged qualification was NOT executed (exit 77); this is not a PASS.`

The separate embedded-object gate passed (`the_embedded_object_is_byte_for_byte_the_object_on_disk`)
and the capability matrix passed (4 tests).

## 3. Integrity values

| Item | Value |
|---|---|
| BPF object bytes | 1,243,656 |
| BPF object SHA-256 | `2461fbcded10b6caacef31d587df007e3ed935740327c47196a50fd7eaae5b3a` |
| Cargo.lock bytes | 16,682 |
| Cargo.lock SHA-256 | `509d60d0d324a152ea174ed68da2bf79dca2dd8716266bc46d8d692946f51a8f` |
| SBOM digest | `09dd1a06bc11ac6ac7acd995c87b9e1f251c52953f15dc9e9f3820122bdaf218` |
| SBOM inventory | SPDX-2.3; 79 packages; 78 relationships |
| Manifest verification | 119/119 files `OK` |

## 4. Supporting scans

| Check | Evidence | Result |
|---|---|---|
| gitleaks 8.30.1 candidate, `--no-git` | `raw/OSR_GITLEAKS_candidate.*` | exit 0, 0 findings |
| gitleaks 8.30.1 canonical tree, `--no-git` | `raw/OSR_GITLEAKS_canonical.*` | exit 0, 0 findings |
| cargo-audit 0.23.0 final lockfile | `raw/OSR_CARGO_AUDIT.txt` | exit 0, 0 advisories, 72 dependencies, 1568 advisories loaded, DB `b9b8a3c2cb1f2a3c76ab17a551193568c9f8b7a4` |
| Local Markdown links | `raw/OSR_LOCAL_LINK_CHECK.txt` | 54 files, 22 local links, 11 anchors, 0 broken; 2 external URLs not checked offline |
| Fallback pattern detail | `raw/OSR_FALLBACK_PATTERN_DETAIL.txt` | See `OSR_FALLBACK_PATTERN_CLASSIFICATION.md` |
| Worktree diff hygiene | `raw/OSR_FINAL_INTEGRITY.txt` | `git diff --check` exit 0 |

## 5. Preserved diagnostic failures

The following failed runs were preserved, not overwritten, and are explained by
the environment rather than by a source-code defect:

- `raw/OSR_FINAL_CLEAN_EXPORT_GATES.initial-failed.txt`: target directory under
  `/tmp`; Rust tests treat that prefix as untrusted executable space and three
  detect tests failed.
- `raw/OSR_FINAL_CLEAN_EXPORT_GATES.no-space.txt`: target under `/home` ran out
  of space (`os error 28`).
- `raw/OSR_FINAL_CLEAN_EXPORT_GATES.var-tmp-failed.txt`: target under
  `/var/tmp` produced the same untrusted-prefix detect failures.
- `raw/OSR_FINAL_CLEAN_EXPORT_GATES.stale-binary-failed.txt`: reused PRQ target
  contained a stale test binary with an absent `CARGO_MANIFEST_DIR`, causing the
  embedded-object test to look for a nonexistent BPF path.
- `raw/OSR_FINAL_CLEAN_EXPORT_GATES.pre-link-fix.txt`: two README links pointed
  to an excluded operator guide; canonical links were corrected and the candidate
  rebuilt. `pre-parent-redaction.txt` and `pre-doc-pointer-fix.txt` preserve the
  immediately preceding successful states before later export-only/document
  pointer corrections.

Final resolution was `cargo clean -p warden` in the trusted target directory
followed by a full rebuild of the candidate tests. No canonical source or
dependency change was used to obtain the green result.

# WARDEN OSR-FINAL-03 — Final Evidence Index

Prepared 2026-11-25. This private index maps each claim in the OSR-FINAL-03
readiness reports to retained evidence. Raw files are in `raw/`, reproduction
scripts in `scripts/`, and pre-existing baseline references in `reference/`.

## 1. Private reports in this directory

| File | Purpose |
|---|---|
| `OSR_FINAL_READINESS_REPORT.md` | Overall readiness verdicts and bounded claims |
| `OSR_FINAL_GATE_MATRIX.md` | Exact local gate exits, test totals, integrity values, preserved failures |
| `OSR_GITHUB_MAINTAINER_HANDOFF.md` | External maintainer sequence and action-pin verification |
| `OSR_EXTERNAL_BLOCKERS.md` | Release blockers, production gaps, legal gaps, `warden2.zip` status |
| `OSR_LICENSE_INVENTORY.md` | SBOM/dependency license inventory |
| `OSR_LEGAL_UNCERTAINTY_REPORT.md` | Native-library and binary-distribution uncertainty |
| `OSR_FALLBACK_PATTERN_CLASSIFICATION.md` | Classification of broad regex matches |
| `OSR_FINAL_EVIDENCE_INDEX.md` | This index |

## 2. Candidate identity and inventory

| Evidence | What it proves |
|---|---|
| `raw/OSR_FINAL_CANDIDATE_MANIFEST.sha256` | 119 frozen candidate file digests; generated outside the candidate |
| `raw/OSR_FINAL_MANIFEST_VERIFY.txt` | 119/119 digests verified from candidate root |
| `raw/OSR_FINAL_CANDIDATE_INVENTORY.txt` | 7,766,000 bytes, BPF/lock digests, 0 symlinks, 0 forbidden files, 0 xattrs, 5 executables |
| `raw/OSR_FINAL_EXPORT_BUILD.json` | Allow-list entries, export redaction counts, symlink/forbidden-file checks |
| `scripts/build_candidate.py` | Reproduces the allow-list export and export-only redactions |

## 3. Build and test gates

| Evidence | What it proves |
|---|---|
| `raw/OSR_FINAL_CLEAN_EXPORT_GATES.txt` | Full final gate output, including 726 passed / 0 failed / 2 ignored and explicit `SKIP` |
| `raw/OSR_FINAL_GATE_EXITS.tsv` | Final exit ledger: all required gates 0; privileged runner 77 |
| `scripts/run_gates.sh` | Reproduces the gate sequence with trusted `CARGO_TARGET_DIR` |
| `raw/OSR_FINAL_CLEAN_EXPORT_GATES.*.txt` | Preserved earlier failed/intermediate runs; not used to claim a pass |
| `raw/OSR_FINAL_GATE_EXITS.*.tsv` | Preserved exit ledgers for those runs |

## 4. Secret, advisory, link, and fallback scans

| Evidence | What it proves |
|---|---|
| `raw/OSR_GITLEAKS_candidate.json` | 0 gitleaks findings in candidate |
| `raw/OSR_GITLEAKS_candidate.stdout.txt` | 6.52 MB scanned, `no leaks found` |
| `raw/OSR_GITLEAKS_canonical.json` | 0 gitleaks findings in canonical Warden tree |
| `raw/OSR_GITLEAKS_canonical.stdout.txt` | Canonical no-git scan summary |
| `raw/OSR_GITLEAKS_SCAN_EXITS.tsv` | Both scans exit 0 |
| `raw/OSR_CARGO_AUDIT.txt` | 0 advisories, 72 dependencies, 1568 advisories loaded |
| `raw/OSR_LOCAL_LINK_CHECK.txt` | 54 Markdown files, 0 broken local links/anchors |
| `scripts/check_links.py` | Local-only Markdown link verifier |
| `raw/OSR_FALLBACK_PATTERN_DETAIL.txt` | Path/line/value snippets for broad regex matches |
| `raw/OSR_FALLBACK_PATTERN_DETAIL.pre-parent-redaction.txt` | Pre-redaction detail preserved |
| `scripts/classify_fallback.py` | Broad regex detail generator |

## 5. SBOM, licenses, and integrity

| Evidence | What it proves |
|---|---|
| `raw/OSR_LICENSE_INVENTORY_RAW.txt` | SPDX 2.3, 79 packages, 78 relationships, license counts |
| `raw/OSR_FINAL_INTEGRITY.txt` | HEAD, branch, status counts, BPF/lock digests, toolchain, `git diff --check` exit 0 |
| `reference/phase0_baseline.txt` | Phase 0 authoritative baseline and preserved user-work counts |
| `reference/action_refs.txt` | Verified tag SHAs for checkout, rust-cache, gitleaks, lychee actions |
| `reference/dtolnay_stable.txt` | Verified `dtolnay/rust-toolchain` stable-branch head SHA |
| `reference/github_files.txt` | GitHub documentation references used for PVR requirements |
| `reference/gitleaks_setup.txt` | Official gitleaks release acquisition/checksum evidence |
| `reference/security_docs.txt` | Security-policy files reviewed at baseline |
| `reference/tools.txt` | Observed local toolchain versions |

## 6. Chain of custody

- Phase 0 used a collision-safe run directory and recorded the authoritative
  tree before any OSR edit.
- The final candidate was rebuilt after three truthfulness corrections:
  README targets to an included operator handoff, parent-area redaction in
  source comments, and a release-note pointer to the included checklist.
  Each rebuild was followed by a full gate run.
- No historical authority document or evidence file was rewritten to erase the
  earlier FINAL-02 record. Dated OSR reconciliation sections were appended to
  the relevant `docs/release/` files.
- No commit, tag, push, remote change, repository creation, visibility change,
  or publication was performed.

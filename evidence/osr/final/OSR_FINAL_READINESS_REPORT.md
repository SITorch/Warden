# WARDEN OSR-FINAL-03 — Local Readiness Report

status=`READY_WITH_LIMITATIONS` for local preparation; public release remains
`RELEASE_BLOCKED`; publication remains `NOT_PERFORMED`. Prepared 2026-11-25.
This is a private report. It does not authorize publication.

## 1. Scope

- Mission: WARDEN-OSR-FINAL-03 — locally prepare and verify a professional,
  security-conscious GitHub Public Alpha candidate without publishing.
- Authority baseline: HEAD `e4d5f7adea0f957d37c70dbc162782583a0ce01c`, branch
  `main`, FINAL-02 tag `w-r4-closed-d45097d`, two configured remotes.
- No commit, tag, push, remote modification, repository creation, visibility
  change, release asset upload, or publication was performed.
- M16 remains closed as `COMPLETED_WITH_LIMITATIONS` / `LAB_VALIDATED`; it was
  not reopened.

## 2. Candidate

| Item | Value |
|---|---|
| Local candidate root | `/tmp/opencode/osr/osr-final03.m9l70G/candidate/WARDEN` |
| File count | 119 |
| Candidate bytes | 7,766,000 |
| Manifest | `raw/OSR_FINAL_CANDIDATE_MANIFEST.sha256` (outside candidate) |
| Manifest verification | 119/119 `OK` |
| BPF object | 1,243,656 bytes; SHA-256 `2461fbcded10b6caacef31d587df007e3ed935740327c47196a50fd7eaae5b3a` |
| Cargo.lock | 16,682 bytes; SHA-256 `509d60d0d324a152ea174ed68da2bf79dca2dd8716266bc46d8d692946f51a8f` |
| Symlinks / forbidden files / xattrs | 0 / 0 / 0 |
| Export-only redactions | 4 home-path occurrences, 21 parent-area tokens |

The candidate is an allow-list export from the current authoritative tree, plus
eight OSR-FINAL-03 public repository files. It excludes `.git`, `target/`,
`evidence/`, `scratch/`, both ZIP archives, `scripts/LIVE_VALIDATION.md`, and all
private OSR reports. No private history was rewritten or exported.

## 3. Verification summary

| Gate | Result | Status |
|---|---|---|
| Clean-export build/test gates | All required gates exit 0 | `PASS` |
| Rust unit + integration tests | 726 passed, 0 failed, 2 ignored | `PASS` |
| Privileged runtime runner | Exit 77, explicit `SKIP` | `SKIP` / `NOT_RUN` |
| Embedded object and capability matrix | Exit 0 | `PASS` |
| Strict config validation and CLI regressions | Exit 0 | `PASS` |
| BPF rebuild integrity | Exit 0; canonical digest unchanged | `PASS` |
| SBOM validation | SPDX-2.3, 79 packages, 78 relationships | `PASS` |
| gitleaks 8.30.1, candidate + canonical tree | 0 findings each | `PASS` local |
| cargo-audit 0.23.0, final lockfile | 0 vulnerabilities, 72 dependencies | `PASS` local |
| Local Markdown link check | 0 broken links; 54 files | `PASS` |
| cargo-deny | Not installed locally | `NOT_RUN` |
| Hosted GitHub Actions | No authorized repository/runner | `NOT_RUN` |
| Private vulnerability reporting | Not configured or tested | `BLOCKED` |

A skipped privileged test is never reported as a pass. Hosted CI is not claimed.

## 4. Readiness verdicts

| Subject | Verdict | Reason |
|---|---|---|
| Local preparation | `READY_WITH_LIMITATIONS` | Exact candidate is inventoried, sanitized, built, tested, scanned, and auditable locally |
| Public Alpha publication | `READY_AFTER_EXTERNAL_MAINTAINER_ACTION` | PVR, repository creation, metadata, hosted CI, and final maintainer review are external |
| Production | `NOT_QUALIFIED / BLOCKED` | No full enforcement matrix, extra-kernel matrix, soak, clean-host recovery, or live SENTINEL qualification |
| Public release decision | `RELEASE_BLOCKED` | PVR gate is not satisfied; no monitored private channel was enabled or end-to-end tested |
| Publication | `NOT_PERFORMED` | No remote/publication action was taken |

## 5. `warden2.zip`

```text
status      = ABSENT
cause       = USER_CONFIRMED_INTENTIONAL_DELETION
recovery    = NOT_REQUIRED
replacement = NOT_CREATED
```

This current-readiness status supersedes the earlier FINAL-02 `UNKNOWN`
classification for OSR purposes only, without rewriting historical evidence.
The archive was not restored, reconstructed, searched for indefinitely, or
substituted. `Warden/warden.zip` remains absent as a pre-existing tracked
deletion and was not modified.

## 6. Boundaries

- FINAL-02 armed VM results remain narrow representative lab `PASS` cases on
  Debian 13 `6.12.107+deb13-amd64`; they are not a full matrix or production
  proof.
- Real SENTINEL integration remains `BLOCKED / NOT_RUN`; only local collector
  contract validation is claimed.
- Binary redistribution involving dynamically linked native libraries remains
  `LEGAL_REVIEW_REQUIRED`; no userspace release binary is part of this candidate.
- No contact, maintainer identity, team, SLA, bug bounty, certification,
  customer, benchmark, or production claim was fabricated.

## 7. Handoff

See `OSR_GITHUB_MAINTAINER_HANDOFF.md` and `OSR_EXTERNAL_BLOCKERS.md`. Raw
evidence is in `raw/`; scripts are in `scripts/`; baseline references are in
`reference/`.

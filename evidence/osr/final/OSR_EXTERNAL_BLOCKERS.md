# WARDEN OSR-FINAL-03 — External Blockers and Open Limitations

status=`BLOCKED` for public release until the items below are closed by the
repository administrator. Prepared 2026-11-25. This is a private report.

## 1. Release-blocking external actions

| Blocker | Status | Owner | Evidence / next action |
|---|---|---|---|
| GitHub Private Vulnerability Reporting enabled | `NOT_CONFIGURED` | Repository administrator | Candidate repository does not exist; no admin action was taken |
| PVR notifications monitored | `NOT_TESTED` | Repository administrator | No account was confirmed; no harmless test report was submitted |
| End-to-end private report test | `NOT_TESTED` / `BLOCKED_EXTERNAL_MAINTAINER_ACTION` | Repository administrator | Must use the real repository form, not a file or invented address |
| Public repository created from sanitized candidate | `NOT_RUN` | Maintainer | Use 119-file candidate and a fresh initial commit only |
| Repository metadata, license selection, branch protection | `NOT_RUN` | Maintainer | Set GPL-2.0-only and truthful Alpha description/topics |
| Hosted CI executed and triaged | `NOT_RUN` | Maintainer | Four jobs in pinned `.github/workflows/ci.yml` |
| `cargo deny` policy check | `NOT_RUN` | Hosted CI | Not available locally; pinned `0.22.1` in CI with `deny.toml` |
| Hosted full-history gitleaks | `NOT_RUN` | Hosted CI | Local no-git scans are clean; hosted result is not claimed |
| Final public-docs review after export | `NOT_RUN` | Maintainer | Confirm no deployment detail was reintroduced |

`SECURITY.md` and `.github/VULNERABILITY_REPORT.yml` are prepared content only.
They do not enable or test a private channel. No fabricated contact, team, SLA,
bounty, certification, customer, or benchmark claim substitutes for these gates.

## 2. Production qualification gaps

| Gap | Status | Notes |
|---|---|---|
| Full enforcement matrix (BPF-LSM kill, cgroup egress, all guarded axes) | `BLOCKED / NOT_RUN` | FINAL-02 armed VM results are narrow representative lab `PASS` cases only |
| Extra kernels/distributions | `UNKNOWN` | Verification recorded for Debian 13 `6.12.107+deb13-amd64`; build-host BTF read only for the other observed kernel |
| Long-duration soak and resource stability | `NOT_RUN` | No hours/days acceptance criteria were executed |
| Clean-host install/start/reload/uninstall/recovery | `NOT_RUN` | No clean-host exercise was performed in this mission |
| Live SENTINEL integration | `BLOCKED / NOT_RUN` | No authorized endpoint, tenant, credentials, or live delivery test |
| Production qualification | `NOT_QUALIFIED / BLOCKED` | Cannot be inferred from clean source gates or local lab proofs |

M16 remains `COMPLETED_WITH_LIMITATIONS` / `LAB_VALIDATED`; this mission did not
reopen it or expand its evidence beyond what was recorded.

## 3. Legal and distribution gaps

- Six native runtime libraries in the SBOM are `NOASSERTION`:
  `libssl.so.3`, `libcrypto.so.3`, `libgcc_s.so.1`, `libc.so.6`, `libz.so.1`,
  `libzstd.so.1`.
- The optional direct mTLS feature dynamically links OpenSSL 3. No native
  library is bundled in the source candidate.
- Binary redistribution terms remain `LEGAL_REVIEW_REQUIRED` / `PARTIAL`.
  No userspace release binary or third-party binary is included in the candidate.
- `cargo deny` license/bans policy is configured but was not locally executed.

## 4. `warden2.zip`

```text
status      = ABSENT
cause       = USER_CONFIRMED_INTENTIONAL_DELETION
recovery    = NOT_REQUIRED
replacement = NOT_CREATED
```

The prior FINAL-02 `UNKNOWN` cause is superseded only for present-day readiness.
No reconstruction, indefinite search, restoration, or substitute was performed;
the deletion is not classified as accidental data loss.

## 5. Non-blocking local limitations

- Hosted CI is not claimed; only local gates ran.
- External Markdown URLs were not checked offline; local links were checked.
- Broad fallback regexes produce synthetic/test matches; dedicated gitleaks
  found zero findings. See `OSR_FALLBACK_PATTERN_CLASSIFICATION.md`.
- CI uses `ubuntu-latest`; the exact runner image is mutable and is not pinned
  by this workflow.

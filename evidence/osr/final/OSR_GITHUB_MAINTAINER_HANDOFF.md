# WARDEN OSR-FINAL-03 — GitHub Maintainer Handoff

status=`READY_AFTER_EXTERNAL_MAINTAINER_ACTION`. Prepared 2026-11-25. This is a
private handoff for the repository administrator. Nothing in this file performs
or authorizes publication.

## 1. What is ready locally

1. The sanitized candidate is frozen at
   `/tmp/opencode/osr/osr-final03.m9l70G/candidate/WARDEN`.
2. `raw/OSR_FINAL_CANDIDATE_MANIFEST.sha256` contains 119 file digests.
   Verify from the candidate root with:
   `sha256sum -c /path/to/OSR_FINAL_CANDIDATE_MANIFEST.sha256`.
3. `raw/OSR_FINAL_GATE_EXITS.tsv` shows all local gates exit 0; the privileged
   runner exits 77 (`SKIP`), which must remain a skip.
4. `raw/OSR_GITLEAKS_candidate.json` and `raw/OSR_CARGO_AUDIT.txt` record local
   secret and advisory scans with zero findings.
5. `raw/OSR_FINAL_CANDIDATE_INVENTORY.txt` records file count, byte total,
   BPF/lock digests, zero symlinks, zero forbidden files, and zero xattrs.

## 2. Required external sequence

### Step 1 — Private vulnerability reporting (blocking)

1. Create or use the actual public repository as the repository administrator.
2. In repository settings, enable **Private vulnerability reporting**. GitHub
   documentation confirms this requires owner/admin action and that a reporter
   submits through the repository's private form.
3. Confirm that notifications reach an account the maintainer actually monitors.
4. Submit one harmless end-to-end test report through the real form and record
   the result privately. Do not count merely creating
   `SECURITY.md` or `.github/VULNERABILITY_REPORT.yml` as completion.
5. Only then set the release gate to `PASS`. Current status:
   `NOT_CONFIGURED` / `NOT_TESTED` / `BLOCKED_EXTERNAL_MAINTAINER_ACTION`.

No email address, PGP key, security team identity, bug bounty, response SLA, or
third-party reporting account has been invented. Do not add one without a real
owner.

### Step 2 — Create the public repository from the candidate

1. Initialize the public repository from the 119-file candidate only.
2. Use a single fresh initial commit. Do not push, rewrite, or expose the
   private parent Git history.
3. Set description and topics truthfully. Select GPL-2.0-only to match `LICENSE`,
   `Cargo.toml`, and the eBPF SPDX headers.
4. Enable branch protection and require the hosted CI checks below.

### Step 3 — Run hosted CI

Run all four workflows in `.github/workflows/ci.yml` on the real repository and
confirm:

- `source-gates`: format, check, test, clippy, release build, BPF rebuild
  integrity, embedded-object test, strict config validation, CLI regressions,
  privileged runner `SKIP(77)`, and SBOM digest verification.
- `supply-chain`: pinned `cargo-audit 0.23.0` and `cargo-deny 0.22.1`, with
  `deny.toml` license/bans policy. `cargo deny` was `NOT_RUN` locally.
- `secret-scan`: full-history gitleaks action. Local no-git scans are already
  clean, but hosted full-history execution is not claimed.
- `docs`: offline local Markdown link check via lychee action.

Triage every finding. Never change exit 77 to a pass.

### Step 4 — Final maintainer review and decision

1. Re-read public docs for deployment-specific detail introduced after export.
2. Confirm safe defaults remain: `mode = observe`, `enforce.arm = false`, no
   kill responder, no egress denial, and no bridge in the public example.
3. Record a new release decision after PVR and hosted CI are genuinely green.
4. Only then tag or publish. This handoff does not do so.

## 3. Action pin verification

| Action | Verified SHA |
|---|---|
| `actions/checkout@v4` | `11d5960a326750d5838078e36cf38b85af677262` |
| `dtolnay/rust-toolchain@stable` | `39008827e6b4319a349e9a42dfc90579dd25f1ca` |
| `Swatinem/rust-cache@v2` | `e9d7b9f1e587218970671bac74e5511ed9506e6a` |
| `gitleaks/gitleaks-action@v2` | `dcedce43c6f43de0b836d1fe38946645c9c638dc` |
| `lycheeverse/lychee-action@v2` | `e7477775783ea5526144ba13e8db5eec57747ce8` |

The workflow uses `permissions: contents: read`, job-level least privilege,
no `pull_request_target`, and keeps privileged qualification outside hosted CI.

## 4. Public claims to preserve

Use: experimental Public Alpha, observe-first, optional off-by-default response,
narrow representative lab proofs on one Debian 13 kernel, no full enforcement
matrix, no soak qualification, no live SENTINEL integration, no production
qualification, `RELEASE_BLOCKED` until external gates close.

Do not claim: production readiness, certification, customer use, benchmark
numbers, full kernel compatibility, full denial coverage, monitored support SLA,
bug bounty, or live platform delivery.

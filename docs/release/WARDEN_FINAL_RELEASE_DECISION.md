## Requalification addendum — 2026-12-07

- The Beta 2 tree now builds the eBPF object `253dc6f1e2e0bc7e96454a0ca299352737d3566e2a6117a68a666aff2b06f8a5` (1,534,688 bytes, FNV-1a `2ee7d3726011fb4f`) after the six live-E2E fixes and the kernel-7.0 `lsm/mmap_file` null-check.
- One portable artifact (`1e19c81b717cff505abdf4766f2096f3153482879603dcc3002ececd5f14e144`) was run on five kernels: Debian 12 `6.1.0-57`, Rocky Linux 9.9 `5.14.0-741` (2 `io_uring` SKIPs), Ubuntu 22.04 `5.15.0-208`, Debian 13 `6.12.118` and Ubuntu 26.04 `7.0.0-15-generic`. Every harness row is PASS except the declared SKIPs; see `docs/release/PRQ_05_KERNEL_COMPATIBILITY_MATRIX.md`.
- This is release-candidate evidence. Production remains `NOT QUALIFIED` / `BLOCKED`: no soak test was run. Statements below that name the earlier `eda09fe6…` object are historical.

---

## Current Beta 2 source addendum — 2026-12-06

- PR #39 (Beta 2 version metadata and integrity gates) was merged into `main` as `73141842980bb753fcb47bb83126229890e24781`.
- The latest observed `main` push at that commit completed four workflow runs successfully: `warden-ci`, Release Security Gate, CodeQL, and Workflow and shell static analysis. This is hosted CI evidence, not privileged kernel qualification.
- The Beta 2 BPF object was rebuilt after FINAL-02; the then-current object SHA-256 was `eda09fe645e448d8a120d0b67bd8f25b953b63afc1cf320a878a2a5a5d781389`. FINAL-02 VM `PASS` results remain historical and do not qualify that object. Current-object privileged requalification was `NOT_RUN` at that time; see the 2026-12-07 addendum above for the requalified object.
- PVR remains API-verified enabled; notification receipt and one harmless end-to-end report remain `NOT_TESTED`. Do not treat hosted CI as satisfying those external reporting checks.
- Production qualification remains `NOT QUALIFIED` / `BLOCKED`.

---

# Current publication-status addendum — 2026-12-02

This addendum supersedes only the historical publication-state statements below; it does not rewrite the decision that was made on 2026-11-24.

- Repository visibility: `PUBLIC` — `https://github.com/SITorch/Warden`.
- The earlier statement that creation of the public repository was still pending is historical and no longer describes the current repository state.
- This historical decision does not establish that a GitHub Release or version tag exists.
- The hardened 42-program tree was merged into public `main` as `f5f4af2` as `v0.1.0-beta.2` (PR #33, 12/12 checks passing). A **tagged** release remains gated on the two outstanding PVR checks below.
- Private Vulnerability Reporting (PVR): **enabled** and API-verified on 2026-12-02 (`{"enabled": true}`). Notification receipt by a monitored maintainer account and one harmless end-to-end private report remain `NOT_TESTED`; do not describe the channel as fully validated until both are recorded.
- Production qualification remains `NOT QUALIFIED` / `BLOCKED` as described in the technical evidence and known limitations.

---

# WARDEN — FINAL-02 Public Release Decision

**Public release: `RELEASE_BLOCKED`. Local content readiness: `PASS`.
Publication: `NOT_PERFORMED`.** Prepared 2026-11-24. This is a decision record,
not a publishing action.

No commit, tag, push, remote change, repository visibility change, or parent
SENTINEL modification was performed. The sanitized snapshot is a local staging
directory only.

## 1. Alpha criteria

| Requirement | Status | Evidence |
|---|---|---|
| Sanitized snapshot from a fresh export, no inherited private Git history | `PASS` | Allow-list export; `.git` absent; exact manifest in `PRQ_FINAL_EVIDENCE_INDEX.md` |
| License and attribution | `PASS` / `PARTIAL` | Unmodified GPL-2.0 text, SPDX headers, SBOM; native-library binary distribution unresolved |
| Real, monitored private vulnerability reporting channel | `BLOCKED` | Not configured; no email, PGP key, team identity or third-party account invented |
| Clean-clone build and reliable statuses | `PASS` locally / `NOT_RUN` hosted | Clean-export gates green; host `SKIP` exit 77 is not a pass; VM privileged exit 0 is recorded separately; hosted CI unavailable |
| Honest documentation | `PASS` | FINAL-02 corrections, six mandatory limitations preserved, representative VM proof caveats stated, no production claim |
| Safe defaults | `PASS` | `mode = observe`, `enforce.arm = false`, kill off, egress disabled/unarmed, no bridge in public example, config `0640` |
| Contributor-ready structure | `PASS` | CI workflow, issue/PR templates, CONTRIBUTING, CoC, CHANGELOG, `.gitignore`, `.gitattributes` |
| Secret / history / advisory gates | `PASS` locally / `NOT_RUN` hosted | gitleaks 8.30.1 and cargo-audit 0.23.0 verified locally; hosted CI not run, `cargo deny` unavailable |

## 2. Why the decision remains blocked

A public security project must give reporters a real, monitored private channel
before release. The mission rules forbid inventing an address, PGP key or
account. `SECURITY.md` names GitHub Private Vulnerability Reporting as the
intended mechanism and marks enabling it as an external gate. Until a maintainer
enables it and submits a harmless test report through the real channel, this
gate cannot be called complete. No `PASS_WITH_LIMITATIONS` substitute is used.

Creating the public repository from the sanitized export is also an external
maintainer action. The canonical private history must not be pushed or rewritten
to satisfy this gate.

## 3. Completed locally vs external actions

| Item | Locally completed | External / still open |
|---|---|---|
| Fresh sanitized export and manifest | `PASS` | Create the public repository from it (`NOT_RUN`) |
| Secret and history audit | `PASS` local tools | Hosted full-history gitleaks (`NOT_RUN`) |
| Advisory audit | `PASS` for exact lockfile | Re-run in hosted CI (`NOT_RUN`) |
| License/SBOM review | `PASS` / `PARTIAL` | `cargo deny` policy + native-license decision (`NOT_RUN`) |
| Clean-export build and tests | `PASS` | Hosted CI four jobs (`NOT_RUN`) |
| Documentation truth and safe defaults | `PASS` | Final public docs review by maintainer (`NOT_RUN`) |
| Private vulnerability reporting | not possible locally | Enable and test channel (`BLOCKED`) |
| SENTINEL live integration | local collector contract only | Authorized endpoint/tenant/credentials (`BLOCKED`) |
| Production qualification | representative armed VM proofs `PASS`; full matrix open | `NOT QUALIFIED` / `BLOCKED` |

## 4. Required sequence when unblocked

1. Enable the real private reporting channel and prove it with a harmless test
   report; record the result privately.
2. Create the public repository from the final sanitized export with a fresh
   initial commit. Do not rewrite or expose canonical history.
3. Set description, topics, GPL-2.0-only license selection, branch protection
   and the verified reporting channel.
4. Run all four CI jobs; triage findings; confirm the privileged job reports
   `SKIP` on unprivileged runners, not `PASS`.
5. Re-export from the final tree and re-run the local gates if any file changed
   after this decision.

Only after those steps is a new release decision warranted. Nothing in this
document authorizes publication by itself.

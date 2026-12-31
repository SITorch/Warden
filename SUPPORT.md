# Support

WARDEN is a community-maintained release candidate (`v0.1.0-rc.14`). This document describes the
support boundary that actually exists; it does not promise a service level.

## Supported versions

| Version | Security fixes | General help |
|---|---|---|
| `v0.1.0-rc.14` (current source candidate) | Best effort on the current candidate line | Current source only; unpublished and not qualified. Current artifact `target/release/warden`, 11,553,976 bytes, SHA-256 `71248152e05467579c01d4c3e5cc2135fff76986dd0f26e14de9cd20d2c92de2` (Zig 0.14.1, glibc 2.34; `libc`/`libm` only; `GLIBC_2.34`), embeds object `78e64fe579828bec8d1f9cd5fbe283073fd2b867591a6361247da8975a8a4f90` (2,190,632 bytes, FNV-1a `7cc7028511f5bce3`, source digest `140beb3c2180e15e2c9e5528fea42fae9d34e85db5efb2ca953b8dd9cc0e5867`). On this artifact/object the 2026-12-31 campaign recorded five-kernel guest matrix `PASS` 5/5 (Debian 12, Debian 13, Rocky Linux 9.9, Ubuntu 22.04, Ubuntu 24.04; 252/0/0 each; 1,260/0/0 total; `evidence/rc14-kernel-matrix-71248152/`), standalone exhaustive egress `PASS` 96/0/0, standalone kill-responder `PASS` 49/0/0, bare-host `PASS` 57/0/0/0, clean-host `PASS` 84/0/0/0 across reboot, synthetic 24 h soak `PASS` 15/15, and campaign Phases 1, 2-posture, 3, Wave-5 and Phase 4 bounded harness PASS. **Phase 2 containment is a genuine condition `FAIL`** (164 PASS / 2 FAIL / 0 BLOCKED; `contain.egress.tcp4_lifeline` and `contain.egress.tcp6_lifeline`: operator extra `lifeline_cidrs` egress blocked while armed). Live production WardenCloud/SENTINEL delivery, E-09, official Phase 4 adjudication, real-environment measurement, the explicit per-guest containment-armed check and standalone/bare-host thirty-hook matrix remain `NOT_RUN` on the current Release Candidate 14 object; production `NOT QUALIFIED` |
| `v0.1.0-rc.13` (previous source candidate) | Historical only | Historical only; unpublished and unqualified; superseded by `v0.1.0-rc.14`. No rc.13 privileged qualification row, kernel matrix, qualification campaign phase or soak was executed; its artifact `3e90970e…` / object `45d1cd2f…` (2,239,312 bytes), one-command installer and prior fixes apply only to rc.13 and do not transfer |
| `v0.1.0-rc.12` (previous source candidate) | Historical only | Historical only; unpublished and unqualified; superseded by `v0.1.0-rc.13`. No rc.12 privileged qualification row, kernel matrix, qualification campaign phase or soak was executed; its artifact `c71522d2…` / object `45d1cd2f…` and `ProcessIdentityEngine` fix apply only to rc.12 and do not transfer |
| `v0.1.0-rc.11` (previous source candidate) | Historical only | Historical only; unpublished and unqualified; superseded by `v0.1.0-rc.12`. No rc.11 privileged qualification row, kernel matrix, qualification campaign phase or soak was executed; its artifact `aff6aafa…` / object `45d1cd2f…` apply only to rc.11 and do not transfer to rc.12 |
| `v0.1.0-rc.10` (previous source candidate) | Historical only | Historical only; unpublished and unqualified; superseded by `v0.1.0-rc.11`. Its evidence belongs to artifact `9a08ad49…` / object `c050b2e6…` (rc.10), including five guest rows, standalone egress/kill-responder matrices, bare-host and clean-host rows, qualification campaign Phases 1–4 with their recorded boundaries, and the completed 24 h soak `FAIL` solely on `soak.memory` (+27.4% vs the unchanged ≤25% bound, other 14 criteria `PASS`); it does not transfer to rc.11 |
| `v0.1.0-rc.9` (previous source candidate) | Historical only | Historical only; unpublished and unqualified; superseded by `v0.1.0-rc.10`. Its evidence belongs to artifact `93456cbe…` / object `c050b2e6…` (rc.9) and does not transfer |
| `v0.1.0-rc.8` (previous source candidate) | Historical only | Historical only; unpublished and unqualified; superseded by `v0.1.0-rc.10`. Its frozen artifact `034c7517…` / object `de280808…` passed five guest-kernel rows (253 PASS / 0 FAIL / 0 BLOCKED each; 1,265 PASS total) that apply only to that frozen artifact/object; other rows remain `NOT_RUN` there and no evidence transfers |
| `v0.1.0-rc.7` (previous source candidate) | Historical only | Historical only; unpublished and unqualified; superseded by `v0.1.0-rc.8`; its evidence belongs to artifact `a5c297e8…` / object `5cec550c…` and does not transfer |
| `v0.1.0-rc.6` (previous source candidate) | Historical only | Historical only; superseded by `v0.1.0-rc.7`; its evidence belongs to artifact `80828fb0…` / object `241dd44b…` and does not transfer |
| `v0.1.0-rc.5` (previous source candidate) | Historical only | Historical only; superseded by `v0.1.0-rc.6`; its armed egress attach failed on every tested kernel |
| `v0.1.0-rc.4` (previous source candidate) | Historical only | Historical only; superseded by `v0.1.0-rc.5` |
| `v0.1.0-rc.3` (previous source candidate) | Historical only | Historical only; superseded by `v0.1.0-rc.4` |
| `v0.1.0-rc.2` (last published pre-release) | Best effort on the previous candidate line | Current published pre-release only |
| `v0.1.0-rc.1` (previous candidate) | Historical only | Historical only |
| development `main` | Preferred target for current-code reports | Current source only |
| pre-Beta / Alpha internal builds | Not supported | Not supported |

There are no older public releases to support.

## Where to ask for help

The public repository is available at `https://github.com/SITorch/Warden`.

- Use GitHub Issues for reproducible, non-security bugs and installation
  questions. Use the supplied issue templates and redact host details.
- Use Discussions only if the maintainer enables them; no discussion forum is
  assumed by this candidate.
- For suspected vulnerabilities, use the repository's Private Vulnerability
  Reporting (PVR) channel (*Security -> Report a vulnerability*). Per
  `SECURITY.md`, PVR is verified **enabled** (`PASS` via repository API on
  2026-12-02), while maintainer notification monitoring and an end-to-end test
  report remain `NOT_TESTED`. Do not disclose sensitive findings in public
  issues. See `SECURITY.md`.

No support email, chat channel, commercial support desk, security team, or
response-time commitment is claimed by this candidate.

## What is in scope for help

- Building the shipped source and running the documented local checks.
- Configuration validation and the read-only self-test.
- Unprivileged test behaviour and documented release-candidate limitations.
- Clarifying the difference between compile-time support, runtime detection,
  successful BPF verification/attachment, observed events, and enforcement.

## What is not in scope

- Production deployment design, tuning, or incident response.
- Live WardenCloud integration; it is `BLOCKED / NOT_RUN` in this release candidate.
- Multi-kernel compatibility certification or long-duration soak qualification.
- Privileged testing on a shared, production, or sole SSH-accessible host.
- Third-party kernel, OpenSSL, systemd, or distribution issues.

## Before opening an issue

Record the exact command, exit status, WARDEN commit, distribution, kernel
release (`uname -r`), architecture, and whether BTF and the `bpf` LSM are
available. State `PASS`, `FAIL`, `SKIP`, `BLOCKED`, `UNKNOWN`, `NOT_RUN`, or
`NOT_APPLICABLE` truthfully. A skipped privileged test is not a pass.

Do not paste credentials, guarded-file contents, signed heartbeat URLs,
customer data, private hostnames, private IPs, usernames, or absolute home
paths. Suspected security issues must not be opened as public issues.

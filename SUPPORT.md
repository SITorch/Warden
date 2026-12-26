# Support

WARDEN is a community-maintained release candidate (`v0.1.0-rc.11`). This document describes the
support boundary that actually exists; it does not promise a service level.

## Supported versions

| Version | Security fixes | General help |
|---|---|---|
| `v0.1.0-rc.11` (current source candidate) | Best effort on the current candidate line | Current source only; unpublished and not qualified. No rc.11 privileged qualification row, kernel matrix, qualification campaign phase or soak has been executed (`NOT_RUN` on the current Release Candidate 11 object). The host-built candidate binary (`target/release/warden`, 11,529,512 bytes, SHA-256 `01e9799bd1fd277e1465a3c4bac21aa18ce447b19af579564675df56ce11269a`, `GLIBC_2.39`, dynamically linked only to `libc`/`libm`/`libgcc_s`, no `libssl`/`libcrypto`) embeds rebuilt object `296b0174fd2fe125a1c2bc1010b136956f83af96949e83e5b5ad9fa52742f7c6` (2,208,392 bytes, FNV-1a `c0822507787a121d`, source digest `9d3fc3fb216598cc2b52c964fe087b4d79e563b0457609fed673ee1863e35c4f`); production `NOT QUALIFIED` |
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

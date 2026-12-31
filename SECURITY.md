# Security Policy

WARDEN is experimental Release Candidate software that runs with elevated
privileges and interacts with kernel security hooks. Security reports are taken seriously and
handled with coordinated disclosure.

> **Release gate status (2026-12-02):** this policy designates GitHub Private
> Vulnerability Reporting (PVR) as the private channel. `SITorch/Warden` is
> public and PVR is **enabled**; that state was verified through the repository
> API (`private-vulnerability-reporting` returned `{"enabled": true}`). The
> report form is available under *Security → Report a vulnerability*. Two checks
> remain `NOT_TESTED` and must be recorded before a **tagged** release:
> confirmation that a monitored maintainer account receives notifications, and
> one harmless end-to-end private report. Repository publication itself is not
> blocked by this policy statement. No email address, PGP key, security team,
> bug bounty, response SLA, or third-party reporting account has been invented.

## Private channel verification record

The repository administrator records all three checks here:

| Check | Status | Evidence |
|---|---|---|
| PVR enabled on `SITorch/Warden` | `PASS` | `gh api repos/SITorch/Warden/private-vulnerability-reporting` → `{"enabled": true}`, 2026-12-02 |
| Notifications monitored by an existing maintainer account | `NOT_TESTED` | Maintainer confirmation pending |
| Harmless end-to-end private report completed | `NOT_TESTED` | Maintainer confirmation pending |

## Supported versions

| Version | Supported |
|---|---|
| `v0.1.0-rc.14` (current source candidate) | Unpublished and unqualified; security fixes on the current line on a best-effort basis, no stability guarantee. On the current 11,553,976-byte artifact / object the 2026-12-31 campaign recorded five-kernel guest matrix `PASS` 5/5 (1,260 PASS / 0 FAIL / 0 BLOCKED; `evidence/rc14-kernel-matrix-71248152/`), standalone exhaustive egress `PASS` 96/0/0, standalone kill-responder `PASS` 49/0/0, bare-host `PASS` 57/0/0/0, clean-host `PASS` 84/0/0/0 across reboot, synthetic 24 h soak `PASS` 15/15 (`evidence/rc14-soak-24h-rebuilt/`), and campaign Phases 1, 2-posture, 3, Wave-5 and Phase 4 bounded local harness PASS. **Phase 2 containment is a genuine product `FAIL`** (164 PASS / 2 FAIL / 0 BLOCKED): `contain.egress.tcp4_lifeline` and `contain.egress.tcp6_lifeline` failed on operator extra `lifeline_cidrs` egress blocked while armed. Live production WardenCloud/SENTINEL delivery, E-09, official Phase 4 adjudication, real-environment measurement, the explicit per-guest containment-armed check and standalone/bare-host thirty-hook matrix remain `NOT_RUN` on the current Release Candidate 14 object; production remains `NOT QUALIFIED`. See [`docs/release/WARDEN_FINAL_KNOWN_LIMITATIONS.md`](docs/release/WARDEN_FINAL_KNOWN_LIMITATIONS.md) for current boundaries. |
| `v0.1.0-rc.13` (previous source candidate) | Historical only; unpublished and unqualified; superseded by `v0.1.0-rc.14`. No rc.13 privileged qualification row, kernel matrix or soak was executed; its candidate artifact `3e90970e…` / object `45d1cd2f…` (2,239,312 bytes), one-command installer and prior fixes apply only to rc.13 and do not transfer |
| `v0.1.0-rc.12` (previous source candidate) | Historical only; unpublished and unqualified; superseded by `v0.1.0-rc.13`. No rc.12 privileged qualification row, kernel matrix or soak was executed; its candidate artifact `c71522d2…` / object `45d1cd2f…` and `ProcessIdentityEngine` tombstone-compaction fix apply only to rc.12 and do not transfer |
| `v0.1.0-rc.11` (previous source candidate) | Historical only; unpublished and unqualified; superseded by `v0.1.0-rc.12`. No rc.11 privileged qualification row, kernel matrix or soak was executed; its candidate artifact `aff6aafa…` / object `45d1cd2f…` and Wave-19 changes apply only to rc.11 and do not transfer |
| `v0.1.0-rc.10` (previous source candidate) | Historical only; unpublished and unqualified; superseded by `v0.1.0-rc.11`. Its evidence belongs to artifact `9a08ad49…` / object `c050b2e6…` (rc.10), including the completed 24 h soak `FAIL` solely on `soak.memory` (+27.4% vs the unchanged ≤25% bound), and does not transfer |
| `v0.1.0-rc.9` (previous source candidate) | Historical only; unpublished and unqualified; superseded by `v0.1.0-rc.10`; its evidence belongs to artifact `93456cbe…` / object `c050b2e6…` (rc.9) and does not transfer |
| `v0.1.0-rc.8` (previous source candidate) | Historical only; unpublished and unqualified; superseded by `v0.1.0-rc.10`; its frozen artifact `034c7517…` / object `de280808…` five-guest-row evidence applies only to that frozen artifact/object and does not transfer |
| `v0.1.0-rc.7` (previous source candidate) | Historical only; unpublished and unqualified; superseded by `v0.1.0-rc.8`; its evidence belongs to artifact `a5c297e8…` / object `5cec550c…` and does not transfer |
| `v0.1.0-rc.6` (previous source candidate) | Historical only; unpublished and unqualified; superseded by `v0.1.0-rc.7`; its five-guest compatibility, containment and clean-host evidence belongs to artifact `80828fb0…` / object `241dd44b…` and does not transfer |
| `v0.1.0-rc.5` (previous source candidate) | Historical only; superseded by `v0.1.0-rc.6`; its egress enforcement attach failed on every kernel (`bpf_link_create EINVAL`) and is not a supported build |
| `v0.1.0-rc.4` (previous source candidate) | Historical only; superseded by `v0.1.0-rc.5` |
| `v0.1.0-rc.3` (previous source candidate) | Historical only; superseded by `v0.1.0-rc.4` |
| `v0.1.0-rc.2` (last published pre-release) | Security fixes on a best-effort basis; superseded by `v0.1.0-rc.10` |
| `v0.1.0-rc.1` (previous candidate) | Historical only; superseded by `v0.1.0-rc.2` |
| development `main` | Yes — preferred target for reports against current code |

The current portable candidate embeds the rebuilt working-tree object 2,190,632 bytes, SHA-256
`78e64fe579828bec8d1f9cd5fbe283073fd2b867591a6361247da8975a8a4f90`, FNV-1a
`7cc7028511f5bce3` (`bpf/.built-from` source digest
`140beb3c2180e15e2c9e5528fea42fae9d34e85db5efb2ca953b8dd9cc0e5867`). The
current rc.14 candidate binary is `target/release/warden`, 11,553,976 bytes,
SHA-256
`71248152e05467579c01d4c3e5cc2135fff76986dd0f26e14de9cd20d2c92de2`, built with
Zig 0.14.1 targeting glibc 2.34 (`GLIBC_2.34`; dynamically linked only to
`libc.so.6` and `libm.so.6`; no `libgcc_s`/`libssl`/`libcrypto` linkage). On
this exact artifact/object the 2026-12-31 campaign recorded: five-kernel guest
matrix `PASS` 5/5 (Debian 12, Debian 13, Rocky Linux 9.9, Ubuntu 22.04 and
Ubuntu 24.04; 252 PASS / 0 FAIL / 0 BLOCKED each; 1,260 PASS / 0 FAIL / 0
BLOCKED total; `evidence/rc14-kernel-matrix-71248152/`), standalone exhaustive
egress `PASS` 96/0/0, standalone kill-responder edge matrix `PASS` 49/0/0,
bare-host `PASS` 57/0/0/0, clean-host `PASS` 84/0/0/0 across reboot, synthetic
24 h soak `PASS` 15/15 criteria (`evidence/rc14-soak-24h-rebuilt/`), Phase 1
runtime 3/3 `PASS`, Phase 2 posture/CIS 5/5 `PASS`, Phase 3 remote actions
51/51 `PASS`, Wave-5 28/28 `PASS`, and Phase 4 bounded local harness 141/141
`PASS` (official adjudication and external SENTINEL `NOT_RUN`). **Phase 2
containment `FAIL`ed 2 genuine lifeline checks** (`contain.egress.tcp4_lifeline`,
`contain.egress.tcp6_lifeline`; 164 PASS / 2 FAIL / 0 BLOCKED; operator extra
`lifeline_cidrs` egress blocked while contained;
`evidence/rc14-qualification-campaign/`). Live production WardenCloud/SENTINEL
delivery, E-09 forced insert refusal, official Phase 4 TP/FN/TN/FP
adjudication, 24 h real-environment measurement, the explicit per-guest
`lsm.socket_create.containment_armed_denied` check and the standalone/bare-host
thirty-hook matrix remain `NOT_RUN` on the current Release Candidate 14 object;
production remains `NOT QUALIFIED`. The earlier five-kernel guest matrix on the
superseded rc.14 artifact `25208d21…` / object `aa3449fd…` failed overall (3
PASS / 2 FAIL; 1,258 PASS / 2 FAIL / 0 BLOCKED; Debian 13 and Rocky Linux 9.9
failed solely on `privileged.xdp_cgroup`, verifier `ENOSPC`/`StorageFull`) and
is preserved under `evidence/rc14-kernel-matrix/` without transfer. Historical
`8d7a2ddc…`/11,553,136-byte rc.14 evidence (`evidence/rc14-kernel-matrix-rebuilt/`,
`evidence/rc14-verifier-fix-validation/`, `evidence/rc14-soak-24h-aborted/`)
applies only to that superseded artifact and does not transfer. Historical
rc.10 evidence — including the completed 24 h soak `FAIL` solely on
`soak.memory` (+27.4% vs the unchanged ≤25% bound, other 14 criteria `PASS`) —
applies only to the rc.10 artifact/object and does not transfer. See
[`docs/release/WARDEN_FINAL_KNOWN_LIMITATIONS.md`](docs/release/WARDEN_FINAL_KNOWN_LIMITATIONS.md)
for current boundaries.

The last published pre-release is `v0.1.0-rc.2`; earlier candidates are
historical only and are not supported.

## Where to report (private channel)

Use GitHub's **private vulnerability reporting** facility for this repository
(*Security → Report a vulnerability*). Its availability is API-verified; whether
notifications are monitored has not been verified here. If the private channel
is unavailable, do not publish vulnerability details in an issue; use an
already-established private maintainer contact, if one exists.

- Do **not** open a public issue for a vulnerability.
- Do **not** include real credentials, guarded-file contents, signed heartbeat
  URLs (`mac=` parameters), or production data in a report.
- If the private channel is not available, do not publish the finding publicly.
  Contact the maintainers through an already-established private channel, if one exists.

## What a report should contain

- Affected version or commit, distribution, kernel release (`uname -r`),
  architecture, and whether BTF / the `bpf` LSM were available.
- A clear statement of the security boundary you believe was crossed.
- Minimal reproduction steps and observed vs expected behaviour.
- Any relevant log lines, with all credentials, private hostnames/IPs,
  usernames, and local absolute paths redacted.
- Whether the finding needs root / `CAP_BPF` / a disposable VM to reproduce.

## What is *not* a vulnerability

The following documented product limitations are not private security bugs (they are tracked publicly in `docs/release/WARDEN_FINAL_KNOWN_LIMITATIONS.md`):

- WARDEN is not a complete EDR, host firewall, or intrusion-prevention system.
- Detection findings (including C2 cadence findings) do not block traffic; they
  are analytic leads that never set `wants_kill`.
- File/inode denial is limited to explicit guarded inodes and only when the
  `bpf` LSM is active, the program attached, and enforcement armed. It does not
  revoke descriptors or mappings opened before arming.
- cgroup egress denial is scoped to the configured cgroup and is not a full-host
  firewall; it is not enabled by default.
- IPv6 volume accounting is IPv6-**socket-path** accounting, not all IPv6 wire
  traffic. UDP counts are per `sendmsg`/`recvmsg` operation, not per packet.
- Live WardenCloud delivery and long-duration soak are not yet qualified;
  multi-kernel compatibility is bounded to the recorded guest-kernel rows.

Reports that only restate these known limits are useful as documentation
feedback but are not treated as new vulnerabilities.

## Severity and triage

Reports are triaged against the boundary they cross:

- **Critical** — remote code execution, credential disclosure, or reliable
  privilege escalation with no preconditions.
- **High** — local privilege escalation, bypass of an armed denial, or silent
  data loss in the delivery path under realistic conditions.
- **Medium** — misleading security state, incomplete redaction, or a
  denial-of-service in the agent under bounded conditions.
- **Low / Informational** — hardening opportunities, documentation errors, or
  issues requiring already-privileged local access.

Maintainers acknowledge reports through the private channel, investigate,
agree a severity, and coordinate a fix and disclosure timeline with the
reporter. Fixes are prepared privately and released with an advisory. Reporters
are credited if they wish.

## Coordinated disclosure

Please give maintainers a reasonable opportunity to investigate and prepare a
fix before public disclosure. WARDEN will not seek to delay disclosure of
actively exploited issues.

When a fix is ready, the intended path is a GitHub Security Advisory and a
public release note describing the affected versions and mitigation. No
advisory, fix, or user notification has been issued by this candidate. The
actual maintainer must confirm that advisory notifications reach a monitored
account before publication.

## Bug bounty program

No bug bounty program exists for this candidate and none is claimed. Reports are
accepted through the private reporting channel described above once it is
actually enabled and monitored.

## Scope

In scope: the Rust agent, shipped eBPF programs and their ABI, the configuration
engine and its strict-validation gate, the delivery/bridge/HMAC/TLS paths, the
installer and systemd units, and the security claims made in documentation.

Out of scope: the upstream Linux kernel, third-party dependencies, third-party
services the agent reports to, and vulnerabilities that require root to exploit
against a host the attacker already fully controls.

## Testing boundaries relevant to reporters

Ordinary CI is unprivileged: it never loads BPF, attaches LSM/cgroup programs,
or exercises kill responders. The privileged BPF-LSM runtime test is `#[ignore]`d
and is reachable only through `scripts/test-privileged.sh` in a disposable VM.
A skipped test is never reported as a pass. See
`docs/release/PRQ_02_SECURITY_REVIEW.md`,
`docs/release/PRQ_06_ENFORCEMENT_QUALIFICATION.md`, and
`docs/release/WARDEN_FINAL_KNOWN_LIMITATIONS.md`.

## Hardening assumptions

The deployed configuration must be mode `0640` or stricter and owned by the
service account/root. The public sample and operational fixture are both
`0640` (historically `0664`); any deployed copy must remain `0640 root:warden`.
The optional mTLS bridge requires
complete CA/cert/key material and always verifies the peer; there is no
"verification off" option. Cleartext HTTP transport is the default and assumes
TLS is terminated at a trusted edge.

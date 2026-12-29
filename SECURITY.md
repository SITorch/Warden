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
| `v0.1.0-rc.14` (current source candidate) | Unpublished and unqualified; security fixes on the current line on a best-effort basis, no stability guarantee. The rebuilt rc.14 object/artifact fixes the `privileged.xdp_cgroup` verifier budget; focused disposable-VM validation passed `xdp_cgroup_privileged` and `preopened_fd_guard` (1/0 each) on Debian 13 and Rocky Linux 9.9, and the full five-kernel guest matrix on the rebuilt artifact/object PASSed 5/5 (Debian 12, Debian 13, Rocky Linux 9.9, Ubuntu 22.04, Ubuntu 24.04; 252 PASS / 0 FAIL / 0 BLOCKED each; 1,260 PASS / 0 FAIL / 0 BLOCKED total; `evidence/rc14-kernel-matrix-rebuilt/`). The earlier five-kernel guest matrix on the superseded rc.14 artifact `25208d21…` / object `aa3449fd…` failed overall (3 PASS / 2 FAIL; 1,258 PASS / 2 FAIL / 0 BLOCKED; Debian 13 and Rocky Linux 9.9 failed solely on `privileged.xdp_cgroup`, verifier `ENOSPC`/`StorageFull`) and is preserved without transfer. Standalone exhaustive egress and kill-responder edge matrices, bare-host and clean-host rows, campaign phases, E-09, official Phase 4 adjudication, real-environment measurement and the soak remain `NOT_RUN` on the rebuilt Release Candidate 14 object; the portable candidate binary (`8d7a2ddc…`, `GLIBC_2.34`) embeds the rebuilt object `78e64fe5…` (2,190,632 bytes). It adds verifier-compatible guard programs for Linux 5.14/5.15 and 6.8, the `privileged.xdp_cgroup` verifier-budget fix (per-CPU `egress_pkt_scratch` map), the out-of-process plugin system, and installer hardening while keeping the rc.13 one-command installer and the rc.12 `ProcessIdentityEngine` tombstone-compaction fix for the rc.10 `soak.memory` growth; production remains `NOT QUALIFIED`. See [`docs/release/WARDEN_FINAL_KNOWN_LIMITATIONS.md`](docs/release/WARDEN_FINAL_KNOWN_LIMITATIONS.md) for current boundaries. |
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
`140beb3c2180e15e2c9e5528fea42fae9d34e85db5efb2ca953b8dd9cc0e5867`). Focused
validation in fresh disposable VMs on this rebuilt object/artifact passed
`xdp_cgroup_privileged` and `preopened_fd_guard` (1 passed / 0 failed each) on
Debian 13 and Rocky Linux 9.9 (`evidence/rc14-verifier-fix-validation/`). The
full five-kernel guest matrix on the rebuilt artifact/object then PASSed all
five rows in five fresh disposable VMs (all deleted after the run; no protected
VM touched): Debian 12, Debian 13, Rocky Linux 9.9, Ubuntu 22.04 and Ubuntu
24.04, each 252 PASS / 0 FAIL / 0 BLOCKED, total 1,260 PASS / 0 FAIL / 0
BLOCKED (`evidence/rc14-kernel-matrix-rebuilt/`). The earlier five-kernel
guest matrix ran on the superseded artifact `25208d21…` / object `aa3449fd…`
and failed overall (3 PASS / 2 FAIL; 1,258 PASS / 2 FAIL / 0 BLOCKED; Debian
13 and Rocky Linux 9.9 failed solely on `privileged.xdp_cgroup`, verifier
`ENOSPC`/`StorageFull`); it is preserved under `evidence/rc14-kernel-matrix/`
and does not transfer. Standalone exhaustive egress and kill-responder edge
matrices, bare-host and clean-host rows, campaign phases, E-09, official Phase
4 adjudication, real-environment measurement and the soak remain `NOT_RUN` on
the rebuilt Release Candidate 14 object; production remains `NOT QUALIFIED`. The
rc.14 candidate binary
(`8d7a2ddc…`, 11,553,136 bytes) adds verifier-compatible guard programs for
Linux 5.14/5.15 and 6.8, the `privileged.xdp_cgroup` verifier-budget fix
(per-CPU `egress_pkt_scratch` array reloaded by the noinline phases of
`warden_egress_pkt`; existing map names/keys unchanged), the out-of-process
plugin system, and installer hardening while keeping the rc.13 one-command
installer and the rc.12
`ProcessIdentityEngine` tombstone-churn fix for the rc.10 `soak.memory` growth. Historical rc.10
evidence —
including the completed 24 h soak `FAIL` solely on `soak.memory` (+27.4% vs
the unchanged ≤25% bound, other 14 criteria `PASS`) — applies only to the rc.10
artifact/object and does not transfer. See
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

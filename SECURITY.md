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
| `v0.1.0-rc.9` (current source candidate) | Unpublished and unqualified; security fixes on the current line on a best-effort basis, no stability guarantee. The current rebuilt working-tree object `c050b2e6…` has not been requalified as a whole: on the current Release Candidate 9 object the five guest-kernel rows were separately executed from scratch and all passed 253 PASS / 0 FAIL / 0 BLOCKED each (1,265 PASS total; all 30 BPF-LSM hooks attached), the standalone egress (96/96) and kill-responder (49/49) matrices `PASS` on one Debian 12 guest, the rebuilt object's `warden_egress_pkt` passed a kernel-7.0 verifier-load diagnostic (`LOAD OK`, not a qualification row), the bare-host qualification row `PASS`ed 57/0/0/0 with host config unchanged, the clean-host installer/operator row `FAIL`ed its pre-reboot phase 57 PASS / 4 FAIL / 0 BLOCKED / 0 SKIPPED on four `systemctl reload` checks (post-reboot `NOT_RUN`), and every remaining unexecuted privileged qualification row is `NOT_RUN`; frozen rc.8 evidence applies only to artifact `034c7517…` / historical object `de280808…` |
| `v0.1.0-rc.8` (previous source candidate) | Historical only; unpublished and unqualified; superseded by `v0.1.0-rc.9`; its frozen artifact `034c7517…` / object `de280808…` five-guest-row evidence applies only to that frozen artifact/object and does not transfer |
| `v0.1.0-rc.7` (previous source candidate) | Historical only; unpublished and unqualified; superseded by `v0.1.0-rc.8`; its evidence belongs to artifact `a5c297e8…` / object `5cec550c…` and does not transfer |
| `v0.1.0-rc.6` (previous source candidate) | Historical only; unpublished and unqualified; superseded by `v0.1.0-rc.7`; its five-guest compatibility, containment and clean-host evidence belongs to artifact `80828fb0…` / object `241dd44b…` and does not transfer |
| `v0.1.0-rc.5` (previous source candidate) | Historical only; superseded by `v0.1.0-rc.6`; its egress enforcement attach failed on every kernel (`bpf_link_create EINVAL`) and is not a supported build |
| `v0.1.0-rc.4` (previous source candidate) | Historical only; superseded by `v0.1.0-rc.5` |
| `v0.1.0-rc.3` (previous source candidate) | Historical only; superseded by `v0.1.0-rc.4` |
| `v0.1.0-rc.2` (last published pre-release) | Security fixes on a best-effort basis; superseded by `v0.1.0-rc.9` |
| `v0.1.0-rc.1` (previous candidate) | Historical only; superseded by `v0.1.0-rc.2` |
| development `main` | Yes — preferred target for reports against current code |

The current rebuilt working-tree object is 2,249,120 bytes, SHA-256
`c050b2e61ce9b66f0e5545956398e2cd04d8f245cee4fb4df3adb1da842d4db6`, FNV-1a
`c05189a4cf75ef6d` (`bpf/.built-from` source digest
`2b64f01cdfd2cd7fd4df3e569d9b9a827b455c0dd144a35455354819714f4be3`; 84
program sections / 90 program symbols: 75 logical programs including 32
observational sensors, 6 `fexit` counters and thirty BPF-LSM hooks, 4 cgroup
egress gates, 2 `cgroup_skb` wire taps and 1 optional XDP shield; plus 6
cross-kernel ABI variants and 9 `fentry` trampolines). It includes the Wave-4
through Wave-8 post-audit hardening fixes, the P0/P1/P2 master-audit fixes,
pinned `rustls`/`ring` TLS replacing OpenSSL linkage (no custom crypto), the
Phase 1c broker privilege boundary, and the phase-decomposed
`warden_egress_pkt` implementation that fixes the kernel-7.0 verifier failure;
those source changes do not change the qualification boundary. **This rebuilt
object has not been requalified as a whole**: on the current Release Candidate
9 object the five guest-kernel rows were separately executed from scratch and
all passed 253 PASS / 0 FAIL / 0 BLOCKED each (1,265 PASS total; all 30 BPF-LSM
hooks attached), the standalone egress (96/96) and kill-responder (49/49)
matrices `PASS` on one Debian 12 guest; the bare-host qualification row
`PASS`ed 57 PASS / 0 FAIL / 0 BLOCKED / 0 SKIPPED with host config unchanged
on host kernel `7.0.0-15-generic`; the clean-host installer/operator row
`FAIL`ed its pre-reboot phase 57 PASS / 4 FAIL / 0 BLOCKED / 0 SKIPPED
(`verdict=FAIL`, post-reboot `NOT_RUN`) on four `systemctl reload` checks
because the armed self-cgroup guard blocks systemd's reload helper cgroup
attach (`status=219/CGROUP`); `evidence/rc9-kernel-matrix-v3/TOTALS.txt`
records `pass=1524 fail=4 blocked=0`; the rebuilt object's `warden_egress_pkt`
passed a kernel-7.0 verifier-load diagnostic (`LOAD OK: warden_egress_pkt`,
`processed 42774 insns`; not a qualification row); earlier rc.9 v2 bare-host
attempts on the superseded rc.9 artifact/object are historical only (see
`PRQ_05` §0.5); and every remaining unexecuted privileged qualification row is
`NOT_RUN`, and production remains `NOT QUALIFIED`.
The frozen Release Candidate 8 artifact is an unpublished, unqualified
portable candidate binary built from `main` at `bb90fb6` inside an Ubuntu
22.04.5 container (highest required symbol `GLIBC_2.34`)
(`target/release/warden`, 9,897,368 bytes, SHA-256
`034c7517fdcad697bee6bed4d2c3f0c4bf3fce50fb7f3fed00c34eec9f46a10a`, reporting
`warden 0.1.0-rc.8 — eBPF object 2321824 bytes (fnv-1a a0bc87a7299d31ab)`). It
embeds the historical object
`de280808ef456edf68879add280b96d33849f78a151a89bfdc54ffde556d7932`
(2,321,824 bytes, FNV-1a `a0bc87a7299d31ab`; 82 program sections / 88 program
symbols: 73 logical programs, 6 cross-kernel ABI variants and 9 `fentry`
fast-path trampolines; superseded `bpf/.built-from` source digest
`709f8c8c…`). Five guest-kernel rows passed on that frozen artifact/object
only (253 PASS / 0 FAIL / 0 BLOCKED each; 1,265 PASS total), while the
bare-host row, standalone exhaustive egress matrix, standalone kill-responder
edge matrix, real host containment, deep remote actions, Phase 2 posture,
live WardenCloud/SENTINEL delivery, E-09 forced insert refusal, clean-host
installer/operator row and 24 h soak remain `NOT_RUN`. That evidence must not
be carried forward as qualification of the current Release Candidate 9
object, and on the current rebuilt working-tree object the five guest-kernel
rows were separately executed from scratch and all passed 253 PASS / 0 FAIL / 0 BLOCKED each
(1,265 PASS total), the standalone
egress (96/96) and kill-responder (49/49) matrices `PASS` on one Debian 12
guest, the rebuilt object's `warden_egress_pkt` passed a kernel-7.0
verifier-load diagnostic (`LOAD OK`, not a qualification row), the bare-host
qualification row `PASS`ed 57/0/0/0 with host config unchanged (see `PRQ_05`
§0.4.1), the clean-host installer/operator row `FAIL`ed its pre-reboot phase
57 PASS / 4 FAIL / 0 BLOCKED / 0 SKIPPED on four `systemctl reload` checks
(post-reboot `NOT_RUN`; see `PRQ_05` §0.4.2), and every remaining unexecuted
privileged row is `NOT_RUN`. The frozen artifact is
not tagged, packaged, published or recorded as a qualification artifact. All
earlier rc.8 builds and objects — including the Wave-4 local binary
`99fcaf4e…` / object `9dab3b20…`, the earlier host-built candidate
`a66ac5a5…` (10,050,080 bytes, `GLIBC_2.39`, never qualified),
loader-rejected `86608833…`, verifier-rejected `dcf413fb…` / object
`1885a842…`, and the other intermediates listed in `PRQ_05` §1.2.1 — are
superseded and must not be paired with the frozen final artifact/object.

Pre-Alpha internal builds are not supported. Because there are no prior public
releases, there is no supported older line.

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
- Live WardenCloud delivery, multi-kernel compatibility, and long-duration soak are
  not yet qualified.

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

Out of scope: the upstream Linux kernel, OpenSSL, third-party services the agent
reports to, and vulnerabilities that require root to exploit against a host the
attacker already fully controls.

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

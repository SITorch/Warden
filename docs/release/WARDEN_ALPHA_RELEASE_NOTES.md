# WARDEN — Public Beta 2 Release Notes (`v0.1.0-beta.2`)

> **Legacy path notice:** this filename is retained to preserve historical PRQ and inbound links. The document describes the public Beta 2 candidate, not an Alpha release.

These notes describe the `v0.1.0-beta.2` source candidate: an **experimental,
observe-first** Linux host sensor with optional, off-by-default enforcement. It
is **not production-qualified**. The `SITorch/Warden` repository is public, but
this document does **not** claim that a GitHub Release or version tag has been
published. The candidate was merged into public `main` as `f5f4af2` through PR
#33; a tag and GitHub Release are created only after the checks in the status
table below pass.

## Status

| Item | State |
|---|---|
| Public repository `SITorch/Warden` | Public; latest observed `main` push (`7314184`, 2026-12-05): all four workflow runs completed successfully |
| GitHub Private Vulnerability Reporting | Enabled (API-verified 2026-12-02) |
| PVR notification receipt confirmed | `NOT_TESTED` |
| One harmless end-to-end PVR report | `NOT_TESTED` |
| PR #33 candidate checks | PASS (12/12 checks; historical candidate result) |
| Latest observed `main` CI | PASS (4/4 workflow runs on `7314184`; unprivileged hosted checks only) |
| Tag / GitHub Release | Not created |
| Production qualification | Not achieved |

## What WARDEN is

WARDEN is one Rust agent plus one prebuilt eBPF object and one configuration
model. It observes process, privilege, network, persistence, file-integrity, and
kernel activity, and can optionally deny access to explicitly guarded files or
egress from an explicitly isolated cgroup. Response and enforcement are off by
default.

The public repository contains the open-source Agent only. The Agent includes a
Warden Cloud client for signed policy/IoC synchronization and a fixed allowlist of
defensive control commands; the Cloud service itself is separate, proprietary,
and not part of this repository. The SENTINEL event bridge is a distinct optional
integration. Neither live Cloud nor SENTINEL delivery is production-qualified by
this Beta 2 candidate.

## What is included in this candidate

- 48 CO-RE eBPF programs: 28 observational sensors (including the six
  `set*id` entry/return credential-attempt probes, the `io_uring` ring-creation
  sensor, and both in-memory exec guards), 6 volume counters, 7
  BPF-LSM file guards, 4 optional cgroup egress hooks, 2 `cgroup_skb` wire
  taps, and 1 optional XDP ingress shield.
- Zero-content-read taint tracking with fork/exit propagation and
  `exfiltration_from_tainted_lineage` findings.
- Anonymous `mmap(PROT_WRITE|PROT_EXEC)` observation through the
  `kprobe/security_mmap_file` hook.
- Heartbeat mTLS and signed cloud uplink, with the wire/trust contract in
  `docs/CLOUD_INGEST_CONTRACT.md`.
- Hardening for mTLS file handling, absolute-path `systemctl`, bounded
  config reads/writes, bounded `/proc/<pid>/cmdline` reads, and audit-chain
  continuity across `SIGHUP`.
- Systemd units, a safe public example config, a preview-first install wizard,
  unprivileged CI, contributor documents, GPL-2.0-only license, and an SPDX
  SBOM.

Private-only qualification evidence and stability manifests are deliberately
excluded from this public tree.

## Safe defaults

- `mode = observe`
- `enforce.arm = false`
- kill responders off
- `[egress] enabled = false`, `arm = false`
- no cloud/SENTINEL bridge configured in the public example
- config mode `0640`

## Build and verify

```sh
cargo fmt --all -- --check
cargo check --all-targets --locked --offline
cargo test --locked --offline
cargo clippy --all-targets --all-features --locked --offline -- -D warnings
cargo build --release --locked --offline
make bpf   # must report the committed object as current
```

`scripts/test-privileged.sh` returns `0` pass, `1` fail, or `77` skip. It is for
disposable VMs with verified recovery. `77` is `SKIP`, never a pass.

## Honest status and known limitations

- The latest observed public `main` push (`7314184`, 2026-12-05) has four
  completed successful workflow runs: `warden-ci`, Release Security Gate,
  CodeQL, and Workflow and shell static analysis. These are hosted checks, not
  privileged kernel-enforcement qualification.
- Repository publication: `PUBLIC` — `https://github.com/SITorch/Warden`.
- GitHub Release / version tag: not created; do not infer one from repository
  visibility.
- Public release: source published on `main` (`f5f4af2`); no tag or Release
  exists.
- Production: `NOT QUALIFIED`.
- Narrow armed VM proofs exist in the historical FINAL-02 record for one
  Debian 13 kernel and a prior BPF object (pre-opened-fd LSM, selected egress
  TCP4/UDP4/TCP6 cases, and one kill-takedown case). The Beta 2 BPF object was
  rebuilt afterward; those proofs do **not** qualify the current object. **2026-12-07 requalification:** the current object (`253dc6f1…`) passed the harness on five kernels with one artifact (`1e19c81b…`); full exhaustive matrices and soak remain open.
- Real SENTINEL/cloud delivery is not qualified. The cloud uplink in this
  candidate is new and observe-only by default.
- Five kernels are qualified for the current object (Debian 12 6.1, Rocky Linux 9.9 5.14 with two `io_uring` SKIPs, Ubuntu 22.04 5.15, Debian 13 6.12, Ubuntu 26.04 7.0); other distributions and long-duration soak remain `UNKNOWN`.
- Private vulnerability reporting: enabled (API-verified); notification delivery
  and one harmless end-to-end report remain `NOT_TESTED`.
- Not a complete EDR, host firewall, or intrusion-prevention system.

Read the [authoritative Beta 2 limitations](WARDEN_FINAL_KNOWN_LIMITATIONS.md)
before evaluating. `WARDEN_KNOWN_LIMITATIONS.md` is retained as a historical
PRQ-01 snapshot and is not the current authority. Historical VM cases are not
current-object qualification; no host-wide containment, full-matrix denial,
production stability, real backend delivery, or zero-risk claim is made.

## License and reporting

WARDEN is GPL-2.0-only. Report vulnerabilities through GitHub Private
Vulnerability Reporting (*Security → Report a vulnerability*); do not open a
public issue for a security finding. Before inviting sensitive reports, confirm
that notification delivery is monitored and complete one harmless end-to-end
report. See `SECURITY.md` for scope, triage, and the remaining channel checks.

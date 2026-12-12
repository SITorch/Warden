# WARDEN — Public Release Candidate 2 Release Notes (`v0.1.0-rc.2`)

> **Legacy path notice:** this filename is retained to preserve historical PRQ and inbound links. The Release Candidate 1 and Beta 2 notes are retained below as historical appendices.
>
> **Superseded draft notice:** the RC.2 identity and inventory lines in this
> draft predate the final freeze. They describe an earlier RC.2 build
> (eBPF object `1433eda3…`, 1,783,880 B). The published `v0.1.0-rc.2`
> artifact is `f170751f…`, with eBPF object `1343ce72…` (1,672,728 B); see
> [`RELEASE_LEDGER.md`](RELEASE_LEDGER.md) and the GitHub pre-release. Do not
> cite this draft for artifact identity.

These notes describe the `v0.1.0-rc.2` source candidate: an **experimental,
observe-first** Linux host sensor with optional, off-by-default enforcement. It
is **not production-qualified**. RC.2 was tagged and published only as a GitHub
**pre-release** with unsigned packages; it is never a production release.
RC.2 carries the `warden_v9` + `warden_v9.1` hardening work and a rebuilt
1,783,880-byte eBPF object (`1433eda3…`, FNV-1a `42b8253480540a0c`) in the draft
recorded below. The 2026-12-09 five-kernel harness was run against the previous
RC.1 object and does not qualify RC.2.

## Status (Release Candidate 2)

| Item | State |
|---|---|
| Version | `0.1.0-rc.2` (published only as a GitHub pre-release with unsigned packages) |
| Dependency basis | `Cargo.toml`, `Cargo.lock` and `fuzz/Cargo.lock` at `0.1.0-rc.2` |
| eBPF object | Draft value (superseded): 1,783,880 bytes, SHA-256 `1433eda336014abd9d3e63275a280d999a29f2a7a2d6e0d242f149e87648ba89`, FNV-1a `42b8253480540a0c`. Published object: 1,672,728 bytes, `1343ce72…`, FNV-1a `e11c42ed061bc706` |
| Privileged harness | `NOT_RUN` on the RC.2 object; the 2026-12-09 five-kernel result belongs to the previous RC.1 object |
| Five-kernel harness (RC.1 object) | 78 PASS, 0 FAIL, 2 SKIP (Rocky `io_uring`) on 2026-12-09; historical evidence only |
| Public repository `SITorch/Warden` | Public |
| GitHub Private Vulnerability Reporting | Enabled (API-verified 2026-12-02) |
| PVR notification receipt confirmed | `NOT_TESTED` |
| One harmless end-to-end PVR report | `NOT_TESTED` |
| Tag / GitHub Release | `v0.1.0-rc.2` annotated tag and GitHub **pre-release** created 2026-12-12 (unsigned packages) |
| Production qualification | Not achieved (`NOT QUALIFIED`) |

## What changed in Release Candidate 2

- Completed the `warden_v9` / `warden_v9.1` remediation set: all reported
  library and test-target Clippy findings are fixed, and `cargo fmt --check`
  and `cargo clippy --all-targets -D warnings` are clean.
- Added a versioned audit-chain preimage: `v2` is `v2|`-tagged, length-prefixed
  and commits to a `detail_hash`; legacy 7-field `v1` seals still verify.
  WardenCloud mirrors the same golden vectors and accepts `v2` then falls back
  to `v1`, so an agent/Cloud rollout skew is not misreported as tampering.
- Bounded the incident correlator's secondary PID indexes and made the
  regression assert the bound rather than a hash-order-dependent survivor.
- Corrected the insecure-parent diagnostic to distinguish group-writable from
  world-writable parents.
- Made the test target deterministic under a desktop `umask 002` by pinning
  `umask 022` in `make test`.
- Reconciled public metadata to the true 54-entry / 51-logical-program object
  inventory (30 observational, 6 fexit, 8 BPF-LSM, 4 cgroup, 2 cgroup_skb,
  1 XDP) and refreshed the SPDX document identity.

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
this Release Candidate 2.

## What is included in this candidate

- 51 logical CO-RE eBPF programs in a 54-entry object: 30 observational sensors
  (including the six `set*id` entry/return credential-attempt probes, the
  `io_uring` ring-creation sensor, and both in-memory exec guards), 6 volume
  counters, 8 BPF-LSM file guards, 4 optional cgroup egress hooks, 2
  `cgroup_skb` wire taps, and 1 optional XDP ingress shield. The other 3 object
  entries are cross-kernel ABI compatibility variants
  (`warden_guard_inode_setattr_legacy`, `warden_vol_udp_in_legacy`, and
  `warden_vol_udp6_in_legacy`).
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

## Release assets

No `v0.1.0-rc.2` binary, `SHA256SUMS` or published SBOM asset exists yet; the
candidate has not been tagged. When assets are published, verify them with
`sha256sum -c SHA256SUMS` before use.

## Honest status and known limitations

- Repository publication: `PUBLIC` — `https://github.com/SITorch/Warden`.
- GitHub Release / version tag: none for `v0.1.0-rc.2`; `v0.1.0-rc.1` remains
  the last published GitHub **pre-release** (2026-12-09).
- Production: `NOT QUALIFIED`.
- The 2026-12-09 five-kernel harness (78 PASS, 0 FAIL, 2 SKIP) was run against
  the previous RC.1 object (`253dc6f1…`), not this 54-entry object. RC.2
  privileged requalification is `NOT_RUN`; full exhaustive per-hook matrices and
  a soak run remain open.
- Narrow armed VM proofs exist in the historical FINAL-02 record for one
  Debian 13 kernel and a prior BPF object (pre-opened-fd LSM, selected egress
  TCP4/UDP4/TCP6 cases, and one kill-takedown case). Those proofs do **not**
  qualify the current object.
- Real SENTINEL/cloud delivery is not qualified. The cloud uplink in this
  candidate is observe-only by default.
- Five kernels were exercised against the previous RC.1 object (Debian 12 6.1,
  Debian 13 6.12, Rocky Linux 9.9 5.14 with two `io_uring` SKIPs, Ubuntu 22.04
  5.15, Ubuntu 26.04 7.0); other distributions, the current object, and
  long-duration soak remain `UNKNOWN`.
- Private vulnerability reporting: enabled (API-verified); notification delivery
  and one harmless end-to-end report remain `NOT_TESTED`.
- Not a complete EDR, host firewall, or intrusion-prevention system.

Read the [authoritative Release Candidate 2 limitations](WARDEN_FINAL_KNOWN_LIMITATIONS.md)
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

---

## Appendix — Release Candidate 1 release notes (historical, 2026-12-09)

These notes described the superseded `v0.1.0-rc.1` release candidate: an
**experimental, observe-first** Linux host sensor with optional, off-by-default
enforcement. It is kept for lineage only. RC.1 was **not production-qualified**.
It was rebuilt over `serde_json` 1.0.157 after PR #45 and published as a GitHub
**pre-release** with an annotated `v0.1.0-rc.1` tag on 2026-12-09.

| Item | State at RC.1 |
|---|---|
| Version | `0.1.0-rc.1` (GitHub pre-release; annotated tag `v0.1.0-rc.1`) |
| Dependency basis | Rebuilt over `serde_json` 1.0.157 (PR #45); `Cargo.toml`, `Cargo.lock` and `fuzz/Cargo.lock` all at `0.1.0-rc.1` |
| eBPF object | Unchanged at `253dc6f1…` (1,534,688 bytes, FNV-1a `2ee7d3726011fb4f`); no object rebuild |
| Qualification artifact | `d2dde3fd…`, 7,715,776 bytes, built in Ubuntu 22.04; maximum symbol `GLIBC_2.34` / `OPENSSL_3.0.0` |
| Five-kernel harness | 78 PASS, 0 FAIL, 2 SKIP (Rocky `io_uring`) on 2026-12-09; see `PRQ_05_KERNEL_COMPATIBILITY_MATRIX.md` |
| Public repository `SITorch/Warden` | Public |
| GitHub Private Vulnerability Reporting | Enabled (API-verified 2026-12-02) |
| PVR notification receipt confirmed | `NOT_TESTED` |
| One harmless end-to-end PVR report | `NOT_TESTED` |
| Tag / GitHub Release | Annotated tag `v0.1.0-rc.1` and GitHub pre-release, 2026-12-09 |
| Production qualification | Not achieved (`NOT QUALIFIED`) |

### What changed in Release Candidate 1

- Rebased onto public `main` so the release builds over the patched
  `serde_json` 1.0.157 from PR #45, and bumped the package, both lockfiles and
  the example-config banner to `0.1.0-rc.1`.
- Rebuilt one portable artifact in Ubuntu 22.04 (glibc 2.35) so the same bytes
  run on every tested kernel; the host build on Ubuntu 26.04 requires
  `GLIBC_2.39` and is deliberately not shipped.
- Requalified that single artifact on five kernels: Debian 12 `6.1`, Debian 13
  `6.12`, Rocky Linux 9.9 `5.14` (two `io_uring` SKIPs), Ubuntu 22.04 `5.15`,
  and Ubuntu 26.04 `7.0`. Totals: 78 PASS, 0 FAIL, 2 SKIP.
- Fixed the qualification harness victim launcher for hosts whose `/bin/sleep`
  is a renamed uutils multicoreutils multicall: it now probes the copied
  launcher and falls back to a copied interpreter while keeping
  `comm`/`exe` = `wtest-victim`.

### RC.1 release assets (historical)

| Asset | SHA-256 | Size |
| :--- | :--- | ---: |
| `warden-0.1.0-rc.1-linux-x86_64` | `d2dde3fd418b4f4fe220f2904215034b8151ce496f9056575c4893caa1c83865` | 7,715,776 B |
| `warden-0.1.0-rc.1.spdx.json` | `7e5c953ab0eeca058412d593634449b5c6792e8260c8e051cf8eee9c76326087` | 68,588 B |
| `SHA256SUMS` | covers both assets above | — |

### RC.1 status boundary (historical)

The RC.1 object (`253dc6f1…`) was exercised on five kernels on 2026-12-09; that
result does not qualify RC.2 (the draft recorded here used `1433eda3…`; the
published object is `1343ce72…`). Narrow armed VM
proofs in the FINAL-02 record belong to a still-earlier object. No host-wide
containment, full-matrix denial, production stability, real backend delivery, or
zero-risk claim was made for RC.1.

---

## Appendix — Beta 2 release notes (historical, 2026-12-02)

These notes described the superseded `v0.1.0-beta.2` source candidate: an
**experimental, observe-first** Linux host sensor with optional, off-by-default
enforcement. It is kept for lineage only. Beta 2 was **not production-qualified**
and was published source-only. The candidate was merged into public `main` as
`f5f4af2` through PR #33.

| Item | State at Beta 2 |
|---|---|
| Public repository `SITorch/Warden` | Public; latest observed `main` push (`7314184`, 2026-12-05): all four workflow runs completed successfully |
| GitHub Private Vulnerability Reporting | Enabled (API-verified 2026-12-02) |
| PVR notification receipt confirmed | `NOT_TESTED` |
| One harmless end-to-end PVR report | `NOT_TESTED` |
| PR #33 candidate checks | PASS (12/12 checks; historical candidate result) |
| Latest observed `main` CI | PASS (4/4 workflow runs on `7314184`; unprivileged hosted checks only) |
| Tag / GitHub Release | Not created |
| Production qualification | Not achieved |

Beta 2 introduced the 48-program object, zero-content-read taint tracking,
anonymous `mmap` observation, heartbeat mTLS, the hardening set, systemd units,
the preview-first install wizard, GPL-2.0-only license and an SPDX SBOM. Safe
defaults were `mode = observe`, `enforce.arm = false`, kill responders off, and
`[egress] enabled = false`. Beta 2's own BPF object was later replaced; its VM
results do not qualify the current Release Candidate 2 object.

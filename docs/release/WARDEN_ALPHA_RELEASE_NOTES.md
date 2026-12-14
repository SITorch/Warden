# WARDEN — Public Release Candidate 4 Release Notes (`v0.1.0-rc.4`)

> **Legacy path notice:** this filename is retained to preserve historical PRQ and inbound links. The Release Candidate 2, Release Candidate 1, and Beta 2 notes are retained below as historical appendices.
>
> **Current candidate is not published.** `v0.1.0-rc.4` exists only as an
> unpublished build: there is no tag, no published package, and no published
> binary asset. Its eBPF object `241dd44b…` (1,744,440 bytes) has **no
> compatibility-matrix row and no soak**: every qualification row is `NOT_RUN`
> and the candidate is explicitly unqualified. The rc.3 object's five guest rows
> (93 PASS / 0 FAIL / 2 SKIP) and its 6 h short soak (`soak.ring_drops` FAIL)
> belong to the previous object and do not transfer. The last published
> pre-release is `v0.1.0-rc.2`.

These notes describe the `v0.1.0-rc.4` source candidate: an **experimental,
observe-first** Linux host sensor with optional, off-by-default enforcement. It
is **not production-qualified** and has not been published. The candidate
carries the ring-buffer reservation fix plus the `fentry` fast-path, bridge
keep-alive, provenance-cache, and state reclamation work listed in `CHANGELOG.md`.

## Status (Release Candidate 4)

| Item | State |
|---|---|
| Version | `0.1.0-rc.3` (source candidate; not tagged, not published) |
| Dependency basis | `Cargo.toml` and `Cargo.lock` at `0.1.0-rc.3` |
| eBPF object | 1,741,312 bytes, SHA-256 `59e6447ed5752e58aad10681ba54289837879b6012542bb9cb42ad4ce2aa19e3`, FNV-1a `e70e70569ffaaa01`; 63 entries |
| Provenance stamp | `bpf/.built-from` source digest `1125e08e…` paired with the object above |
| Privileged harness probes | `PASS` in the five guest rows (LSM denial, pre-opened fd, XDP/cgroup attach, takedown); the full eight-hook armed matrix is `NOT_RUN` |
| Five-kernel harness | `PASS` (harness) on five guest rows: 93 PASS / 0 FAIL / 2 SKIP; bare-host row `BLOCKED` |
| 24 h soak | `NOT_RUN`; a 6 h short soak (a deviation) passed 15 of 16 criteria but `FAILED soak.ring_drops` (329 startup events lost) and cannot satisfy the 24 h criterion |
| Tag / GitHub Release | None for `v0.1.0-rc.4`; `v0.1.0-rc.2` remains the last published pre-release |
| Production qualification | Not achieved (`NOT QUALIFIED`) |

## What changed in Release Candidate 3

- Nine `fentry` fast-path trampolines share hook bodies with the kprobe entries
  and attach through BTF trampolines where available, with kprobe fallback.
  The object grows from 54 to 63 entries; the logical inventory stays at 51.
- The bridge pools one HTTP/1.1 keep-alive connection (plain TCP or mTLS) across
  delivery batches and parses framing strictly, refusing ambiguous
  `Content-Length`/`Transfer-Encoding` combinations.
- A bounded five-second provenance trust-tier cache per `(pid, starttime)`
  removes repeated packaged-binary inspection; failed inspections are never
  cached.
- Exited-PID state is reclaimed by `(pid, starttime)` and batched eviction
  replaces repeated O(n²) scans; merged-usr SUID/capability walks deduplicate
  resolved `(dev, ino)` pairs.
- Warden publishes its own tgid in `CFG_AGENT_TGID` only inside the initial PID
  namespace, dropping self-procscan `ptrace` noise without blinding observation
  of external actors.
- The staging-binary privilege finding no longer masks the richer `uid_to_root`
  finding, and IP-literal bridge targets no longer consume a bounded DNS slot.
- The wall-clock Phase 2 benchmark is `#[ignore]`d by default.

## What WARDEN is

WARDEN is one Rust agent plus one prebuilt eBPF object and one configuration
model. It observes process, privilege, network, persistence, file-integrity, and
kernel activity, and can optionally deny access to explicitly guarded files or
egress from an explicitly isolated cgroup. Response and enforcement are off by
default.

The public repository contains the open-source Agent only. The Agent includes a
Warden Cloud client for signed policy/IoC synchronization and a fixed allowlist
of defensive control commands; the Cloud service itself is separate,
proprietary, and not part of this repository. The SENTINEL event bridge is a
distinct optional integration. Neither live Cloud nor SENTINEL delivery is
production-qualified by this Release Candidate 3.

## What is included in this candidate

- 51 logical CO-RE eBPF programs in a 63-entry object: 30 observational sensors
  (including the six `set*id` entry/return credential-attempt probes, the
  `io_uring` ring-creation sensor, and both in-memory exec guards), 6 volume
  counters, 8 BPF-LSM file guards, 4 optional cgroup egress hooks, 2
  `cgroup_skb` wire taps, and 1 optional XDP ingress shield. The remaining
  entries are 3 cross-kernel ABI compatibility variants
  (`warden_guard_inode_setattr_legacy`, `warden_vol_udp_in_legacy`, and
  `warden_vol_udp6_in_legacy`) plus 9 `fentry` fast-path trampolines for
  existing hooks.
- Zero-content-read taint tracking with fork/exit propagation and
  `exfiltration_from_tainted_lineage` findings.
- Anonymous `mmap(PROT_WRITE|PROT_EXEC)` observation through the
  `kprobe/security_mmap_file` hook.
- Heartbeat mTLS and signed cloud uplink, with the wire/trust contract in
  `docs/CLOUD_INGEST_CONTRACT.md`.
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

No `v0.1.0-rc.4` binary, `SHA256SUMS`, or published SBOM asset exists. The
candidate has not been tagged and is not a release. When assets are published,
verify them with `sha256sum -c SHA256SUMS` before use.

## Honest status and known limitations

- Repository publication: `PUBLIC` — `https://github.com/SITorch/Warden`.
- GitHub Release / version tag: none for `v0.1.0-rc.4`; `v0.1.0-rc.2` remains
  the last published GitHub **pre-release** (2026-12-12).
- Production: `NOT QUALIFIED`.
- Five-kernel compatibility matrix: `PASS` (harness) on five guest rows for
  object `59e6447e…` — 93 PASS / 0 FAIL / 2 SKIP. The bare-host Ubuntu 26.04
  row is `BLOCKED` (no root path) and is not a pass.
- 24 h soak: `NOT_RUN` on object `59e6447e…`. A 6 h short soak is reported
  separately as a deviation and cannot satisfy the 24 h criterion. It passed
  15 of 16 criteria, including `soak.cpu` at mean 14.28 % / p95 19.28 %, but
  **failed `soak.ring_drops`**: 329 events were lost during the first start's
  attach window with the shipped 256 KiB ring. The last completed 24 h soak
  belongs to the rc.2 object and **FAILED** the pre-registered `soak.cpu` bound
  (mean 18.45 %, p95 20.18 %, bound 15 %); that failure is retained.
- Armed-enforcement qualification: `NOT_RUN` on object `59e6447e…`. Narrow
  armed VM proofs in the historical FINAL-02 record belong to a prior object and
  do not qualify this one.
- Real SENTINEL/cloud delivery is not qualified. The cloud uplink in this
  candidate is observe-only by default.
- Private vulnerability reporting: enabled (API-verified); notification delivery
  and one harmless end-to-end report remain `NOT_TESTED`.
- Not a complete EDR, host firewall, or intrusion-prevention system.

Read the [authoritative Release Candidate 3 limitations](WARDEN_FINAL_KNOWN_LIMITATIONS.md)
before evaluating. `WARDEN_KNOWN_LIMITATIONS.md` is retained as a historical
PRQ-01 snapshot and is not the current authority. Historical VM cases are not
current-object qualification; no host-wide containment, full-matrix denial,
production stability, real backend delivery, or zero-risk claim is made.

## Superseded — Release Candidate 2 (published 2026-12-12, historical)

`v0.1.0-rc.2` was published as a GitHub **pre-release** with unsigned packages.
Its portable artifact is 8,304,912 bytes, SHA-256
`f170751f6c6b1f6312c6b17b9a6128228b2daefd977963b7641d93cc0e85f79e`, carrying
eBPF object `1343ce72…` (1,672,728 bytes, FNV-1a `e11c42ed061bc706`, 54
entries). It passed the 7-row compatibility harness (119 checks: 115 PASS,
0 FAIL, 4 SKIP), but its 24 h soak **failed** `soak.cpu` at mean 18.45 % and
p95 20.18 % against a 15 % bound. No rc.2 result transfers to the rc.3 object.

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

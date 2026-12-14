# WARDEN — Public Release Candidate 5 Release Notes (`v0.1.0-rc.5`)

> **Legacy path notice:** this filename is retained to preserve historical PRQ and inbound links. The Release Candidate 4, Release Candidate 2, Release Candidate 1, and Beta 2 notes are retained as historical record; rc.4 is recorded in `CHANGELOG.md` and the release ledger.

> **Current candidate is not published.** `v0.1.0-rc.5` exists only as an
> unpublished source tree: there is no tag, no published package, and no
> published binary asset. Its eBPF object `241dd44b…` (1,744,440 bytes) has
> **no compatibility-matrix row and no soak**: every qualification row is
> `NOT_RUN` and the candidate is explicitly unqualified. The rc.3 object's five
> guest rows (93 PASS / 0 FAIL / 2 SKIP) and its 6 h short soak
> (`soak.ring_drops` FAIL) belong to the previous object and do not transfer.
> The last published pre-release is `v0.1.0-rc.2`.

These notes describe the `v0.1.0-rc.5` source candidate: an **experimental,
observe-first** Linux host sensor with optional, off-by-default enforcement. It
is **not production-qualified** and has not been published. The candidate
integrates the audit-fix set, the Phase 1 realtime Cloud control plane with
signed host containment and deep remote actions, and the Phase 2 posture and
compliance agent onto the rc.4 ring fix.

## Status (Release Candidate 5)

| Item | State |
|---|---|
| Version | `0.1.0-rc.5` (source-only candidate; not tagged, not published) |
| Dependency basis | `Cargo.toml` and `Cargo.lock` at `0.1.0-rc.5` |
| eBPF object | 1,744,440 bytes, SHA-256 `241dd44b84be807368ced6506830f4f0f5bbcaddec13a093eca7c948222554d0`, FNV-1a `242f69259ab6f9b3`; 63 entries |
| Provenance stamp | `bpf/.built-from` source digest `143a4068…` paired with the object above |
| Privileged harness probes | `NOT_RUN` on this candidate |
| Five-kernel harness | `NOT_RUN` on this candidate; rc.3 five-row history (93 PASS / 0 FAIL / 2 SKIP, bare-host `BLOCKED`) does not transfer |
| 24 h soak | `NOT_RUN` on this candidate; rc.2 `soak.cpu` FAIL and rc.3 `soak.ring_drops` FAIL are retained for their own objects only |
| Tag / GitHub Release | None for `v0.1.0-rc.5`; `v0.1.0-rc.2` remains the last published pre-release |
| Production qualification | Not achieved (`NOT QUALIFIED`) |

## What changed in Release Candidate 5

- **Realtime Cloud control plane:** an optional persistent outbound
  `GET /api/v1/agent/stream` SSE connection wakes the signed poll loop for
  sub-second command and policy delivery, with automatic fallback to polling
  when the server does not expose the stream.
- **Signed deep remote actions:** `contain_host`, `lift_containment`,
  `kill_process`, `freeze_cgroup`, `thaw_cgroup`, `quarantine_file`,
  `fetch_forensics`, `set_posture`, and `scan_posture` are added to the signed,
  node-bound, expiry-limited, replay-ledgered command allowlist. Commands are
  verified over the canonical payload hash and Ed25519 signature; arbitrary
  shell execution is not an action.
- **Host containment:** cgroup egress and XDP denial are engaged as one
  transaction with a Cloud/DNS/default-route lifeline, optional session
  severing, optional auto-lift, and recovery after restart. The command refuses
  to engage when no kernel network hook is attached.
- **Phase 2 posture agent:** read-only package inventory (dpkg/apk), delta
  upload to `POST /api/v1/agent/posture`, local CIS hardening checks and drift
  events, enabled with cloud control through `posture_enabled` (default true,
  300 s delta, 21,600 s full resync).
- **Audit fixes:** pid-recycle refusal in the responder before any signal,
  `egress_pkt_arm` refusal without an attached program, shared guarded-inode
  capacity accounting, zero-mask guarded-file refusal, trusted-directory open
  for TLS PEM reads, constant-time Ed25519 verification input handling, and an
  accurate parent-permission error.
- **Ring-buffer and fast-path work from rc.3/rc.4:** the 4 MiB events ring,
  counted reservation helper, nine `fentry` fast-path trampolines, bridge
  keep-alive, provenance cache, and state reclamation remain in the object and
  userspace.
- **Live end-to-end tests:** cross-process Agent ↔ WardenCloud runs cover mTLS,
  SSE, signed remote actions, and posture/CIS upload. They pass against the
  local WardenCloud binary; they are not deployment qualification.

## What WARDEN is

WARDEN is one Rust agent plus one prebuilt eBPF object and one configuration
model. It observes process, privilege, network, persistence, file-integrity, and
kernel activity, and can optionally deny access to explicitly guarded files or
egress from an explicitly isolated cgroup. Response and enforcement are off by
default.

The public repository contains the open-source Agent only. The Agent includes a
Warden Cloud client for signed policy/IoC synchronization, a fixed allowlist of
defensive control commands, and an optional posture reporter; the Cloud service
itself is separate, proprietary, and not part of this repository. The SENTINEL
event bridge is a distinct optional integration. Neither live Cloud nor SENTINEL
delivery is production-qualified by this Release Candidate 5.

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
- Heartbeat mTLS, signed cloud uplink, SSE wakeups, signed remote actions, host
  containment, and Phase 2 posture, with the wire/trust contract in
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
- `[cloud_control] enabled = false` (no cloud bridge configured in the public
  example)
- config mode `0640`

When cloud control is explicitly enabled, `stream_enabled` and `posture_enabled`
default to `true`; set either to `false` to keep polling-only control or to
disable posture collection. `allow_remote_commands` remains `false` by default
and must be enabled before any command is executed.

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

No `v0.1.0-rc.5` binary, `SHA256SUMS`, or published SBOM asset exists. The
candidate has not been tagged and is not a release. When assets are published,
verify them with `sha256sum -c SHA256SUMS` before use.

## Honest status and known limitations

- Repository publication: `PUBLIC` — `https://github.com/SITorch/Warden`.
- GitHub Release / version tag: none for `v0.1.0-rc.5`; `v0.1.0-rc.2` remains
  the last published GitHub **pre-release** (2026-12-12).
- Production: `NOT QUALIFIED`.
- Five-kernel compatibility matrix: `NOT_RUN` on this candidate's object
  `241dd44b…`. The rc.3 five-row history belongs to object `59e6447e…` and does
  not transfer.
- 24 h soak: `NOT_RUN` on this candidate's object. The rc.3 6 h short soak
  passed 15 of 16 criteria but **failed `soak.ring_drops`** (329 startup events
  lost with the 256 KiB ring); the rc.2 24 h soak **FAILED** the pre-registered
  `soak.cpu` bound (mean 18.45 %, p95 20.18 %, bound 15 %). Both failures are
  retained for their own objects.
- Armed-enforcement qualification: `NOT_RUN` on this candidate's object.
  Historical FINAL-02 armed proofs belong to a prior object and do not qualify
  this one. Host containment and deep remote actions are `NOT_RUN` on a live VM.
- Real SENTINEL/cloud delivery is not qualified. `contain_host` can lock out an
  operator whose management path is outside the configured lifeline; validate
  on a disposable VM with console access before enabling remote commands.
- Private vulnerability reporting: enabled (API-verified); notification delivery
  and one harmless end-to-end report remain `NOT_TESTED`.
- Not a complete EDR, host firewall, or intrusion-prevention system.

Read the [authoritative Release Candidate 5 limitations](WARDEN_FINAL_KNOWN_LIMITATIONS.md)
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

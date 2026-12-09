# Changelog

All notable changes to WARDEN are documented here. The project is currently in
public Beta; this changelog records the Beta release line and subsequent
unreleased changes. The format is based on [Keep a Changelog](https://keepachangelog.com/)
and the project follows Semantic Versioning.

## [Unreleased]

### Fixed

- `AtomicWriteError::UnsafeParentPermissions` now reports the parent
  directory's real mode instead of a hardcoded `0o777`, and its message no
  longer implies that a sticky bit would exempt a world-writable parent (it
  does not) or that group write alone is refused (it is not, when the parent is
  owned by the agent).

## [0.1.0-rc.1] — 2026-12-09

Release Candidate 1 (`v0.1.0-rc.1`) is a source candidate rebuilt over
`serde_json` 1.0.157. One portable artifact was requalified on five kernels.
This is release-candidate evidence only: no soak was run, and production
remains `NOT QUALIFIED`.

### Fixed

- **D1 (agent):** a signed node revocation is now persisted even when a rotation envelope is co-served; a rotation failure after a verified revocation is non-fatal. A revoked identity stops re-pinning a key and stops polling `fleet-security`, so it no longer floods `no_trusted_verification_key_available` every interval.
- **D2 (agent/server):** the server keeps at-least-once rotation delivery, the agent treats `old_key_id_mismatch` (already on the new key) as a benign no-op, and the server withholds rotation from revoked nodes.
- **D3 (agent):** the audit chain head (`next_seq`, `last_hash`) is persisted to `/var/lib/warden/audit_chain_head.json` (atomic temp+rename, `0600`, `O_NOFOLLOW`) and resumed on restart, so a routine restart no longer resets the chain and latches `TAMPER_SUSPECTED`.
- **D4 (agent):** the daemon's own uplink IPs and its own state-dir writes are excluded from network and file-tamper findings (not a blanket PID blind), removing the self-noise that dominated the fleet.
- **D5 (server):** command creation for a `REVOKED` node returns `409` instead of a signed command that can never be polled.
- **D6 (agent):** `--check` now reports the heartbeat uplink as `MUTUAL TLS` when it is mTLS, instead of claiming cleartext.
- **eBPF, kernel 7.0:** null-check the nullable `file` argument of `lsm/mmap_file` before `BPF_CORE_READ`.

### Changed

- Rebuilt over `serde_json` 1.0.157 after the dependency security refresh merged as PR #45, and bumped the package, both lockfiles and the configuration banner to `0.1.0-rc.1`.
- Requalified one portable artifact (`d2dde3fd…`, object `253dc6f1…`, 1,534,688 bytes, FNV-1a `2ee7d3726011fb4f`) on five kernels: Debian 12 `6.1.0-57`, Rocky Linux 9.9 `5.14.0-741` (2 `io_uring` SKIPs), Ubuntu 22.04 `5.15.0-208`, Debian 13 `6.12.118`, Ubuntu 26.04 `7.0.0-15-generic`. Status remains release candidate; no soak was run.

### Added

- `tp/io_uring/io_uring_create` — the 48th embedded program — reports unexpected
  `io_uring` ring creation as `endpoint:bpf_load`
  (`io_uring_evasion_ring_create`, `T1014`/`T1106`). The runtime allowlist is
  decided from a verified, non-deleted executable whose path is under a standard
  system/runtime prefix (with explicit staging-prefix rejection), never from the
  spoofable `comm`. The directory test is a path prefix, not an ownership check.
  The tracepoint is attached best-effort; a kernel without it is reported, not
  fatal.
- Guarded-file binary-inode pinning: `[[enforce.guarded_files]].authorized_exe`
  resolves a single binary to `(dev, ino)` and the BPF-LSM check compares it
  against `task->mm->exe_file` (`WARDEN_GUARD_REQUIRE_EXE`), so a compromised
  shell under the same authorized uid is still denied. The per-inode policy is
  now 32 bytes (four `u32` + `dev`/`ino`); `--check` rejects a non-absolute
  `authorized_exe` instead of failing closed silently at runtime.
- Kernel-layer Cloud IMDS detection (`analyze_cloud_imds_connect`) for
  `169.254.169.254`, `100.100.100.200` and `fd00:ec2::254`, independent of
  `cmdline`, so shell-less agents are visible.
- Multi-hop recon-burst correlation (`ReconBurstTracker`) keyed on
  `(uid, immediate parent)`.
- High-risk taint TTL of 24 hours for guarded-key access, RWX staging and ptrace
  injection (baseline remains 15 minutes), with ptrace taint propagation and a
  surfaced eviction counter.

### Changed

- `AlertBudgetController` now applies its global 60-second cap to Low/Medium and
  High/Critical findings in separate windows, so a low-severity flood cannot
  starve critical security findings.
- `README_TECHNICAL_REFERENCE.md`, `DESIGN.md`,
  `docs/ARCHITECTURE_V2_WORLD_CLASS.md` and the coverage matrix now describe 48
  programs, seven LSM guards, the io_uring sensor and the new detection surfaces.

## [0.1.0-beta.2] — 2026-12-02

Second public beta candidate (`v0.1.0-beta.2`). Source-only, observe-first,
and hardening toward production qualification. The eBPF suite now ships
**47 CO-RE programs**: twenty-one observational sensors (adding
`kprobe/security_move_mount`), six volume counters, seven BPF-LSM file guards
(adding `lsm/file_mprotect`), four optional `cgroup/sock_addr` egress hooks,
two `cgroup_skb` packet/wire-tap hooks (`cgroup_skb/egress`,
`cgroup_skb/ingress`), six `set*id` credential-attempt probes, and one optional
line-rate XDP shield (`SEC("xdp")`). The capability boundary is pinned by
`tests/capability_matrix.rs` and described in `README.md` and `DESIGN.md`.

### Added

- Phase 1–3 Network Plane (`src/egress.rs`, `src/wire_tap.rs`, `src/xdp.rs`,
  `src/dpi_meta.rs`): multi-cgroup `LPM_TRIE` CIDR egress policy with kernel TTL
  expiry and `cgroup_skb/egress` packet cutoff, `cgroup_skb/ingress` DNS/TLS/QUIC
  wire-metadata tap with resolver-verified/cgroup-scoped DNS pinning, and
  optional line-rate `xdp` wire shield (`xdp_allow_v4|v6`, `xdp_shun_v4|v6`,
  per-CPU `LRU_PERCPU_HASH` flood rate limiter, kernel-native TCP SYNPROXY).
- Bidirectional signed control plane (`src/cloud_sync.rs`): Ed25519-verified
  policy bundles, mTLS with IP-literal SNI suppression, and replay-bounded
  allowlisted remote defensive actions.
- Hardening (`lsm/file_mprotect`, `kprobe/security_move_mount`, `O_NOFOLLOW` +
  `fstat` + `fgetxattr` in `executable_context()`, strict `uid == 0 && fsuid == 0`
  in `allow_root`, and atomic `umask(0o077)` socket binding in `dpi_meta.rs`).

- Zero-content-read taint tracking (`src/taint.rs`, `src/detect.rs`): processes
  that touch sensitive or guarded inodes, or stage anonymous RWX memory, are
  tainted; taint propagates across `sched_process_fork`, is cleared on
  `sched_process_exit`, and escalates a `Critical`
  `exfiltration_from_tainted_lineage` finding on an external connection without
  reading file contents.
- Anonymous `mmap(PROT_WRITE|PROT_EXEC)` observation through
  `kprobe/security_mmap_file`. The LSM `mmap_file` hook cannot see
  `file == NULL` because the kernel types that argument as trusted, so the
  null-branch design was replaced; the LSM hook remains file-backed and
  deny-capable (`691c098`).
- Six `set*id` LSM entry/return probes (`security_task_fix_setuid`,
  `security_task_fix_setgid`, `security_task_fix_setgroups`) with the
  documented 12-byte `cred_pending` ABI.
- Heartbeat mTLS and signed cloud uplink (`src/heartbeat.rs`, `src/bridge.rs`,
  `src/tls.rs`); the wire and trust contract is documented in
  `docs/CLOUD_INGEST_CONTRACT.md`.

### Security

- **VULN-14** (`src/tls.rs`): removed the `lstat -> File::open` TOCTOU on mTLS
  CA/cert/key files with atomic `O_NOFOLLOW | O_CLOEXEC` + `fstat`
  regular-file/size checks, and refuse group- or world-accessible client
  private keys.
- **VULN-15** (`src/config_engine.rs`): resolve `systemctl` by absolute path
  instead of a relative `PATH` lookup.
- **VULN-16** (`src/config_engine.rs`): bounded, no-follow reads and atomic
  writes for `migrate`, `rollback`, `snapshot`, `drift`, and `backup_file`.
- **VULN-17** (`src/events.rs`, `src/procscan.rs`): bound `/proc/<pid>/cmdline`
  reads to 16 KiB.
- **VULN-18** (`src/detect.rs`, `src/main.rs`): preserve the tamper-evident
  audit chain (`seq` + `prev_hash`) across `SIGHUP` reloads.

### Fixed

- **GAP-1** (`src/loader.rs`): match the kernel-truncated map name
  `net_volume_stat` (15 bytes) instead of the 16-byte source spelling, ending
  spurious `maps DRIFT` / `bpf_map_identity DEGRADED` states.
- **GAP-2** (`src/main.rs`): drop the previous `Detector` before rebuilding on
  `SIGHUP` and return freed glibc arenas with `malloc_trim(0)`.
- **GAP-3**: remove the empty `docs/security/PRQ_FINAL_TEST_WRITE.md` leftover.

### Documentation

- New `docs/CLOUD_INGEST_CONTRACT.md`, `docs/ARCHITECTURE_V2_WORLD_CLASS.md`,
  and `docs/ENTERPRISE_DEPLOYMENT_GUIDE.md`.
- Public README sensor inventory updated to all 42 shipped programs.
- `SECURITY.md` private-channel record updated: GitHub Private Vulnerability
  Reporting is enabled and was verified through the repository API on
  2026-12-02. Notification monitoring and one harmless end-to-end report remain
  `NOT_TESTED` and are still required before a tagged release.

### Known limitations (unchanged, see `docs/release/WARDEN_FINAL_KNOWN_LIMITATIONS.md`)

- Live SENTINEL/cloud delivery is not qualified; cloud uplink is new and
  observe-only.
- One kernel/distribution has representative armed VM proofs; broader
  compatibility is `UNKNOWN`.
- Long-duration soak is `UNKNOWN`; full enforcement matrices are
  `PARTIAL`/`NOT_RUN`.
- Not production-ready. Do not enable response or enforcement on a production
  host.

## Historical pre-Beta preparation (not a release)

The following entries document work completed during pre-Beta public-repository preparation. They are retained for historical traceability and do not describe the current release status.

### Added

- Public repository infrastructure: `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`,
  `SECURITY.md` (public policy), `CHANGELOG.md`, `SUPPORT.md`,
  `THIRD_PARTY_NOTICES.md`, `.gitignore`, `.gitattributes`, a pinned and
  least-privilege GitHub Actions workflow, issue/PR templates, a private
  vulnerability reporting form, Dependabot configuration, and a safe
  `config/warden.example.toml`.
- OSR-FINAL-03 candidate preparation: hardened CI pins, truthful support and
  disclosure gates, and a dated reconciliation of the intentional
  `warden2.zip` deletion. No publication or tag was created.
- Sanitized public evidence summaries and the PRQ-01/02/03/09 reports under
  `docs/release/` and `docs/security/`.
- `scripts/test-privileged.sh`: dedicated privileged qualification runner with an
  explicit `SKIP` (exit 77) convention.

### Changed

- Privileged BPF-LSM runtime test is now `#[ignore]`d in the default Rust suite;
  a skipped qualification can no longer be counted as a passing test.
- `config/warden.toml` sample permission corrected from `0664` to `0640`.
- Makefile build/test targets made lockfile-consistent (`--locked`).
- Public-facing documentation reconciled with M15/M16 evidence: IPv6 UDP volume
  `LIVE_VALIDATED_M15`, denial-axis terminology, and evidence boundaries.

### Fixed

- Misleading-success state where arming file enforcement reported `arm=true`
  while no BPF-LSM program was attached (see `docs/release/PRQ_02_SECURITY_REVIEW.md`).
- Incomplete secret redaction in health output (see same report).

### Known limitations (not fixed — see `docs/release/WARDEN_KNOWN_LIMITATIONS.md`)

- Live SENTINEL delivery: `BLOCKED` (no authorized staging environment).
- Additional kernels/distributions: `UNKNOWN`.
- Long-duration soak: `UNKNOWN`.
- Full armed kill, BPF-LSM and cgroup egress matrices: `NOT_RUN` / `PARTIAL`
  (representative disposable-VM cases passed on one kernel; see
  `docs/release/PRQ_FINAL_ENFORCEMENT_PROOF.md`).
- Not production-ready.

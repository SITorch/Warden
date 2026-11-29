# GitHub Landing Note

This branch ports the completed WARDEN residual-foundation campaign from the
owner's monorepo worktree onto the standalone public repository
`SITorch/Warden`.

## Historical baseline

The campaign itself was performed without commits at monorepo HEAD
`dbad50704cf6d60b571edddec9b616ae60ac8e16`. The baseline snapshots, phase
narratives and `HEAD is unchanged` statements in this evidence bundle remain
accurate for that original campaign. They are not claims about this GitHub
branch.

## GitHub base and port method

- Base: `refs/remotes/gh/main` at `82e3169d585dce196c0c177635eb1f3a5b56a482`.
- Method: three-way patches from the monorepo HEAD version of each file to the
  final campaign worktree version, applied to the standalone repository tree.
  This keeps GitHub-only changes (notably `safe_log` redaction, the spool F04
  rollback tests, the 32-program BPF object and its ABI pins) instead of
  overwriting the repository with the monorepo subtree.

## Commit scope

Core campaign sources:

- `src/persistence.rs`
- `src/secure_fs.rs`
- `src/telemetry.rs`
- `src/bridge.rs`
- `src/detect.rs`
- `src/deliver.rs`
- `src/main.rs`
- `src/loader.rs`
- `src/respond.rs`
- `src/config_engine.rs`

Supporting Warden sources required for those files to compile on this
standalone tree (they were part of the same worktree state but are not residual
findings RIC-001..RIC-010):

- `src/network_intel.rs`
- `src/config.rs`
- `src/events.rs`
- `src/explain.rs`
- `src/guard.rs`
- `src/health.rs`
- `src/net_snap.rs`

Integration tests adapted to the ported source seams:

- `tests/accept_flow_abi.rs`
- `tests/connect_outcome_abi.rs`
- `tests/signal_delivery_abi.rs`
- `tests/uplink_identity_gate.rs`

CI fixture fix:

- `scripts/tests/test_config_engine_cli.sh` now creates its throwaway config
  files under `umask 077`. The campaign's trusted-loader policy correctly
  refuses group/world-writable config files; the fixture had been relying on a
  permissive umask.

The BPF sources, BPF object, `Cargo.toml`, `Cargo.lock`, SBOM, licensing,
systemd unit and config defaults were not changed by this landing.

## Deliberate compatibility decisions

- `src/safe_log::FindingLog` and enqueue-first event ids from GitHub `main` are
  preserved inside the multi-finding `judge_and_drain()` loop; the older
  `finding.summary` journal interpolation was not reintroduced.
- The F04 rewrite fault tests keep their names and rollback assertions, but
  their injected stages now map to the real `secure_fs::atomic_write()` fault
  seams rather than the removed predictable `<spool>.tmp` file.
- GitHub's 32-program BPF object is retained. The credential-snapshot header
  pins required by the monorepo's larger object are therefore not asserted
  here; decoder-side constants remain pinned.
- The `health.rs` BPF object fingerprint test keeps GitHub's shipped-object
  values.
- Program/link reconciliation remains read-only. No kernel qualification,
  reattachment, enforcement authorization or Production Readiness claim is
  added by this port.

## Hashes

`SHA-256SUMS` and `hash_verification.txt` were regenerated in this repository.
Source entries now describe the ported files in this branch, not the original
uncommitted monorepo files.

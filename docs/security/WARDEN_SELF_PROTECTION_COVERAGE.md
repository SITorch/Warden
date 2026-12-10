# WARDEN Self-Protection Coverage

Campaign: `WARDEN-TRUST-ANTI-TAMPERING-DETECTION-EXPANSION-01`
Workstream: `WARDEN-ADVANCED-ANTI-TAMPERING-AND-SELF-PROTECTION-02`

## 1. What self-protection means here

This campaign uses self-protection in the detection sense: Warden can see and report degradation of its own trusted inputs, delivery path and kernel inventory. It does not grant Warden new authority to enforce against an operator, a root actor or a compromised supervisor.

## 2. Covered by current source and tests

| Asset | Coverage | Evidence status |
|---|---|---|
| Embedded eBPF object | Program/link/map reconciliation, no repair | `OBSERVED` for structural checks; kernel/live `NOT_TESTED` |
| Config file mode/owner/link shape | Metadata-only observation, report-only self-tamper finding | `OBSERVED` in deterministic tests |
| Spool and quarantine files | Held parent fds, `O_NOFOLLOW`, opened-inode checks, descriptor append/rename/fsync | `OBSERVED` in deterministic tests |
| Replay archive | `RENAME_NOREPLACE` and directory fsync; no archive on queue failure | `OBSERVED` in deterministic tests |
| Guarded files | Existing LSM hooks for open, mmap, unlink, rename, setattr and permission, when configured and armed | `PARTIALLY_OBSERVED` offline; live enforcement `NOT_TESTED` |
| Delivery degradation | Existing `endpoint:self_degraded`, ring-loss confidence reduction | `OBSERVED` in deterministic tests |
| Health dimensions | Four independent telemetry dimensions on findings and JSON health | `OBSERVED` offline |

## 3. Not covered or only partially covered

- No automatic kill, containment, deletion, repair, rollback or reattachment is authorized.
- Pre-armed writable mappings are not revoked by `file_permission`; page faults through an already-created mapping remain a documented pre-existing gap.
- Config-engine migrate, rollback, snapshot, backup and self-test paths still contain separate path-based operations.
- Heartbeat sequence state uses predictable names and lacks `O_NOFOLLOW`, `O_EXCL` and fsync.
- Guard path resolution follows symlinks at startup/reload to pin `(dev, ino)`; this is existing behavior and is not closed here.
- Startup config-load refusal can occur before the integrity finding call site.
- No live WardenCloud endpoint or kernel enforcement test was executed.

## 4. Claim discipline

A structural test proves source/ABI consistency, not kernel attachment. A config observation proves inode metadata, not file integrity in a cryptographic sense. A clean bounded tracker is not a clean host. Every gap is rendered as `UNKNOWN`, `UNAVAILABLE`, `INCOMPLETE`, `UNSUPPORTED` or `NOT_TESTED` rather than healthy.

## 5. Verdict

Self-protection visibility improved without adding enforcement authority. Coverage remains partial by design and by test boundary.

Phase verdict: `COMPLETE_WITH_LIMITATIONS`.

# WARDEN Advanced Anti-Tampering

Campaign: `WARDEN-TRUST-ANTI-TAMPERING-DETECTION-EXPANSION-01`
Workstream: `WARDEN-ADVANCED-ANTI-TAMPERING-AND-SELF-PROTECTION-02`

## 1. Model

Anti-tampering is report-only. The agent observes degradation of its own trust inputs and reports it through existing finding types. It never repairs a file, reverts policy, reattaches a program, blocks an actor or requests a kill.

## 2. Config integrity observation

`ConfigIntegrityObservation` opens the policy path through a held parent descriptor, stats the opened inode and records only metadata. It never reads config contents, argv or environment. Known refusal classes are final-component symlink, ancestor symlink, missing parent, permission-denied parent, wrong owner, world-writable parent, non-regular file and unknown error. Mode and uid are recorded when measured.

`degraded()` is true on a classified refusal, an `UNKNOWN` observation, wrong owner or group/world-writable mode. No refusal is not proof of integrity; an unmapped error is reported rather than dropped. Ancestor symlinks are named by an explicit no-follow pre-check because `O_DIRECTORY` can return `ENOTDIR`; missing and permission-denied parents are not mislabeled.

## 3. Finding behavior

`Detector::config_integrity_finding()` emits `FindingType::SelfTamper`:

- High for a classified refusal; Medium for measured degradation.
- `wants_kill = false`.
- No cmdline and no kernel process identity correlation; the agent is describing its own policy file.
- Detail explicitly carries `file_contents_read: false`, `process_identity_correlated: false`, `enforcement_requested: false`.

`report_config_integrity()` is called at startup and after a failed SIGHUP reload. It logs and enqueues with `Action::Observed`; it does not reload, repair or imply enforcement.

## 4. Self-degradation and BPF drift

The existing `endpoint:self_degraded` path reports ring loss and delivery degradation without kill intent. BPF reconciliation adds read-only warnings for program, link, link-identity and map drift or unavailability. Neither path changes kernel state.

## 5. Tests

- Config integrity tests passed: loose mode without content copying, final-component symlink refusal, ancestor symlink refusal, missing parent, unclassified parent failure and report-only finding serialization.
- Full all-target and clippy checks passed.
- Logs: `tests/config_integrity_tests.log`, `tests/config_load_tests.log`, `tests/all_targets_test.log`.

## 6. Limitations

- `Config::load()` runs before `run()`; a load-refusing degradation at startup can prevent the integrity finding from being emitted. Failed SIGHUP reload is the reliable report path.
- Parent refusal classification uses an explicit symlink pre-check plus errno; remaining string-based classes are less diagnostic. An unmapped error is reported as `UNKNOWN` degradation, not treated as clean.
- The observation cannot attribute who changed the file.
- No live tamper exercise was performed.

Phase verdict: `COMPLETE_WITH_LIMITATIONS`.

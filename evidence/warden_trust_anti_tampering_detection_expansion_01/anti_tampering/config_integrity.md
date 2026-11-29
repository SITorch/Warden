# Config integrity anti-tampering evidence

Campaign: `WARDEN-TRUST-ANTI-TAMPERING-DETECTION-EXPANSION-01`

## Observation model

`ConfigIntegrityObservation` records only metadata: path, evidence word, refusal class, mode, uid, owner match, group/world-writable bit and `file_contents_read = false`. It opens the file through `TrustPolicy::audit()` using a held parent descriptor and stats the opened inode. It does not read config bytes, argv, environment or any secret.

`degraded()` is true for a classified refusal, an `UNKNOWN` observation, wrong owner or group/world-writable mode. Absence of a refusal is not proof of integrity; an unmapped error is reported as a coverage gap. Ancestor symlinks are named by an explicit `AT_SYMLINK_NOFOLLOW` pre-check, while missing and permission-denied parents are classified from errno without a symlink claim.

## Finding model

`Detector::config_integrity_finding()` emits `FindingType::SelfTamper` with `wants_kill = false`, no cmdline, no process identity correlation and explicit detail flags: `file_contents_read`, `process_identity_correlated`, `enforcement_requested`. Refusals are High; measured degradation is Medium.

`report_config_integrity()` logs the summary and enqueues the finding with `Action::Observed` at startup and after a failed SIGHUP reload. Nothing was asked to kill, so the envelope must not say enforcement was requested but unverifiable. It never repairs, reloads, blocks or rolls back policy.

## Tests

- `integrity_observation_names_a_loose_mode_without_copying_config_content`
- `integrity_observation_refuses_a_final_component_symlink`
- `config_load_refuses_a_symlinked_parent_directory`
- `integrity_observation_names_a_missing_parent_without_guessing_a_symlink`
- `integrity_observation_reports_an_unclassified_parent_failure`
- Secure-walk companion: `a_missing_parent_component_is_not_reported_as_a_symlink`
- Focused logs: `tests/config_integrity_tests.log`, `tests/secure_fs_tests.log`.

## Honest boundary

`Config::load()` runs before `run()`. A config file that refuses to load at startup can prevent the integrity report from being emitted; the meaningful report paths are a degraded-but-loadable config and a failed SIGHUP reload. This is documented as a limitation, not presented as full startup tamper visibility.

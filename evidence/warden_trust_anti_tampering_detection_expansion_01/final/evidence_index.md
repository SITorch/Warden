# Evidence index

Campaign: `WARDEN-TRUST-ANTI-TAMPERING-DETECTION-EXPANSION-01`

This index is the human-readable cross-link layer for the machine-readable manifest at `final/SHA-256SUMS`. Independent verification output is retained at `final/manifest_verification.txt`. The manifest covers the evidence files present when it was generated; the verification log is finalized before manifest generation and is identified in the final report.

Captured transcripts are path-sanitized for publication. `$REPO_ROOT`, `$CARGO_TARGET_DIR`, `$CARGO_HOME`, `<host-disk>` and `<session-cgroup>` replace local absolute paths; commands, exit codes, counts and outputs are otherwise unchanged.

## Baseline and authority

- `baseline/source_identity.txt` — archive path, expected and measured SHA-256, Git HEAD at capture, owner-work status.
- `baseline/source_reconciliation.txt` — 717 archive files reconciled byte-for-byte with the `Warden/` subtree.
- `baseline/source_inventory.tsv` — per-file archive/disk hashes and sizes.
- `baseline/source_counts.txt` — Rust module/LOC, integration-test and BPF inventory counts.
- `baseline/test_target_inventory.tsv` — test target inventory at baseline capture.
- `baseline/toolchain.txt` — offline toolchain snapshot.
- `baseline/baseline_all_targets_test.log` — first all-target run on a stale target; retained, not deleted, with a raw stale/failed banner at the first line.
- `baseline/baseline_all_targets_test_fresh_target.log` — fresh-target all-target run used for the clean baseline result.

## Research and design

- `research/source_grounded_inventory.md` — current-source gap findings and non-observable boundaries.
- `design/change_map.md` — workstream-to-source change map and rejected approaches.
- `design/generate_evidence_manifest.py` — manifest writer and verifier.

## Filesystem and anti-tampering

- `filesystem/trust_boundary_changes.md` — held-parent/descriptor trust model and residual path seams.
- `anti_tampering/config_integrity.md` — metadata-only config observation and report-only self-tamper finding.

## Detection and telemetry

- `detection/cross_domain_chain.md` — write-intent and persistence lifecycle hand-off into existing correlation.
- `telemetry/phase3_source_refs.md` — four independent health dimensions and four BPF inventory claims.
- `telemetry/health_text.txt` — cap-less text health view.
- `telemetry/health_json.json` — cap-less `warden.health.v1` JSON view.
- `telemetry/cli_check.txt`, `cli_doctor.txt`, `cli_validate.txt`, `cli_plan.txt`, `cli_self_test.txt`, `cli_explain_access.txt` — offline CLI checks with exit codes.

## Verification logs

- `tests/fmt_check.log`
- `tests/all_targets_check.log`
- `tests/all_targets_clippy.log`
- `tests/all_targets_test.log`
- `tests/release_build.log`
- `tests/loader_tests.log`
- `tests/secure_fs_tests.log`
- `tests/deliver_tests.log`
- `tests/config_load_tests.log`
- `tests/config_integrity_tests.log`
- `tests/detect_tests.log`
- `tests/network_intel_tests.log`
- `tests/persistence_tests.log`
- `bpf/structural_checks.log` — ten structural BPF/ABI test binaries, zero failures.

## Limitations and handover

- `limitations/limitations.md` — consolidated campaign limitations and gates.
- `final/verification_summary.md` — gate summary.
- `final/source_change_inventory.txt` — source-file change inventory.
- `final/git_actions_attestation.txt` — Git state and action boundary at final capture.
- `final/SHA-256SUMS` — deterministic evidence manifest.
- `final/manifest_verification.txt` — independent verification output.

## Associated documentation outside the evidence tree

- `docs/security/WARDEN_TRUST_ANTI_TAMPERING_DETECTION_BASELINE.md`
- `docs/security/WARDEN_BPF_LINK_MAP_RECONCILIATION.md`
- `docs/security/WARDEN_QUARANTINE_REPLAY_TRUST_MODEL.md`
- `docs/security/WARDEN_INDEPENDENT_SENSOR_HEALTH.md`
- `docs/security/WARDEN_ADVANCED_ANTI_TAMPERING.md`
- `docs/security/WARDEN_SELF_PROTECTION_COVERAGE.md`
- `docs/security/WARDEN_ADVANCED_DETECTION_GAP_MATRIX.md`
- `docs/security/WARDEN_PERSISTENCE_MODIFICATION_INTELLIGENCE.md`
- `docs/security/WARDEN_CROSS_DOMAIN_ATTACK_CHAIN_INTELLIGENCE.md`
- `docs/security/WARDEN_TRUST_ANTI_TAMPERING_DETECTION_FINAL_REPORT.md`

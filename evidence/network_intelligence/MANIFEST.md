# Evidence manifest — advanced network intelligence

This directory is a read-only evidence record for
`docs/security/WARDEN_DEEP_NETWORK_INTELLIGENCE_FINAL_REPORT.md`. Contents are
unprivileged source-validation artifacts collected on 2026-11-28. They are not
live kernel/network validation and do not qualify the change for production.

## Verification logs

- `targeted_network_intel_final.log` — 15 focused tests, exit 0.
- `targeted_detector_wiring_final.log` — 1 detector wiring test, exit 0.
- `telemetry_honesty_final.log` — 13 telemetry tests, exit 0.
- `coverage_matrix_final.log` — 7 structural doc/object tests, exit 0.
- `fmt_check_final.log` — `cargo fmt --all -- --check`, exit 0.
- `clippy_final.log` — `cargo clippy --locked --bin warden --tests`, exit 0.
- `full_suite_final.log` — complete suite, 698 passed / 3 failed / 1 ignored, exit 101.
- `full_suite_final_summary.txt` — extracted full-suite result lines.

## Context and provenance

- `COMMANDS_AND_RESULTS.md` — exact commands, environment and result interpretation.
- `RESEARCH_SOURCE_LEDGER.md` — external sources with date, URL, version, authority and claim boundaries.
- `environment.txt` — host, kernel, capability, branch and HEAD context.
- `source_state_intermediate.txt` — Git state captured before the final report was written.
- `source_state_final.txt` — Git state captured after all report/evidence files were written.
- `SHA256SUMS` — hashes of changed source, canonical docs, report and evidence files. This file is intentionally excluded from its own hash list.

## Retention notes

- Preserve all files together; a log separated from `COMMANDS_AND_RESULTS.md`
  loses its environment and command context.
- The three full-suite failures belong to pre-existing owner WIP executable-path
  staging tests and were not patched.
- No packet capture, credential, payload, command line, secret or endpoint
  contact record is stored in this bundle.

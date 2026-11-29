# Final Test Summary

These are the original campaign runs, executed from the owner's `Warden/`
subtree with `--offline --locked` against the pinned dependency set. Hosted
GitHub Actions results for PR #22 are recorded in `github_ci_gates.txt`.
`cargo test --lib` is not applicable: the package has no library target
(`no library targets found in package warden`). Focused suites use
`cargo test --offline --locked --bin warden <filter>`.

## Focused suites (phase evidence)

| Output file | Filter / scope | Passed | Failed | Ignored |
|-------------|----------------|-------:|-------:|--------:|
| `tests/phase_persistence_focused.txt` | `persistence::` (RIC-001/002/009) | 17 | 0 | 0 |
| `tests/phase_secure_fs_focused.txt` | `secure_fs::` (RIC-003/004/005) | 10 | 0 | 0 |
| `tests/phase_telemetry_focused.txt` | `telemetry::` (RIC-006) | 21 | 0 | 0 |
| `tests/phase4_telemetry.txt` | telemetry claims (RIC-007) | 21 | 0 | 0 |
| `tests/phase4_detect.txt` | detector counters (RIC-007) | 179 | 0 | 0 |
| `tests/phase4_deliver.txt` | delivery counters (RIC-007) | 28 | 0 | 0 |
| `tests/phase4_bridge.txt` | wire health/dimensions (RIC-006/007) | 31 | 0 | 0 |
| `tests/phase5_loader.txt` | BPF reconciliation (RIC-008) | 17 | 0 | 0 |
| `tests/phase6_persistence.txt` | measured anchor (RIC-009) | 19 | 0 | 0 |
| `tests/phase6_detect.txt` | anchor propagation (RIC-009/010) | 181 | 0 | 0 |
| `tests/phase6_bridge.txt` | wire consistency (RIC-010) | 35 | 0 | 0 |
| `tests/phase7_bridge.txt` | injection/DNS/wire (RIC-006/007/010) | 41 | 0 | 0 |
| `tests/phase7_respond.txt` | proof gate (RIC-010) | 27 | 0 | 1 |

Every focused suite exited `0`. The one ignored `respond` test is a pre-existing
live-VM test requiring a `hidepid=2` foreign-uid target; it was not modified.

## Static validation

| Output file | Command | Exit |
|-------------|---------|-----:|
| `tests/phase8_fmt.txt` | `cargo fmt --all -- --check` | 0 |
| `tests/phase8_clippy_first.txt` | `cargo clippy --offline --locked --all-targets -- -D warnings` (first pass, before fixes) | 101 |
| `tests/phase8_clippy.txt` | same command after fixes | 0 |

The only remaining output on the clean runs is the toolchain warning
`unused config key net.timeout in <home>/.cargo/config.toml`, which
originates outside the repository and does not affect the exit status.

## Integrated validation

| Output file | Command | Result |
|-------------|---------|--------|
| `tests/phase8_full_test.txt` | `cargo test --offline --locked --bin warden` | **763 passed, 0 failed, 1 ignored** |

The integrated run includes every focused suite above and covers wire envelopes,
TLS gate behavior, BPF ABI fixtures, capability/resource checks, and the new
identity/durability/visibility/reconciliation/hardening tests in one binary.

## Result

No regression was found. All focused suites, strict formatting, strict clippy
and the full binary suite pass. The first clippy pass failed on 16 findings
(dead-code vocabulary, `matches!` shape, single-pattern matches, identical
branches, default-field reassignment and a complex test type); all were resolved
with targeted, behavior-preserving changes and re-verified.

Overall validation verdict: **COMPLETE**.

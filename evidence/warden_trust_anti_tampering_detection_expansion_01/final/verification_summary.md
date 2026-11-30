# Verification summary

Campaign: `WARDEN-TRUST-ANTI-TAMPERING-DETECTION-EXPANSION-01`

| Check | Result |
|---|---|
| `cargo fmt --all -- --check` | pass |
| `cargo check --offline --locked --all-targets` | pass |
| `cargo clippy --offline --locked --all-targets -- -D warnings` | pass |
| `cargo test --offline --locked --all-targets` | pass; 14 test binaries, 851 passed, 0 failed, 2 ignored |
| `cargo build --offline --locked --release --bin warden` | pass |
| Structural BPF/ABI integration tests | pass; 10 test binaries, 50 passed, 0 failed, 1 ignored |
| CLI `--check`, `--doctor`, `--config-validate`, `--config-plan`, `--self-test`, `--explain access` | pass |
| `--health` text and JSON | pass; cap-less, `/proc`-only, `cannot see` lines preserved |
| Focused loader/fs/deliver/config/detection/network/persistence tests | pass; 34/17/37/92/190/18/31 passed; logs in `tests/` |

Exact commands and output are retained under `tests/`, `bpf/` and `telemetry/`. Local absolute paths in those transcripts are replaced with `$REPO_ROOT`, `$CARGO_TARGET_DIR`, `$CARGO_HOME`, `<host-disk>` and `<session-cgroup>`; exit codes, counts and outputs are otherwise unchanged.

No privileged, kernel-enforcement, live Sentinel or host-modifying test was executed. The release build is a compile check only and does not grant production qualification.

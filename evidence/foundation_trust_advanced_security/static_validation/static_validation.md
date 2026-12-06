# Static validation summary

All commands were run from `/home/anonymous/Desktop/Project/Warden` with `--offline --locked` where applicable.

| Check | Command | Result | Log |
|---|---|---|---|
| Formatting | `cargo fmt --all -- --check` | exit 0 | `tests/fmt_check_final.log` |
| Strict lint | `CARGO_TARGET_DIR=/tmp/opencode/warden-target CARGO_INCREMENTAL=0 cargo clippy --offline --locked --all-targets -- -D warnings` | exit 0 | `tests/clippy_strict_final.log` |
| Full suite | `CARGO_INCREMENTAL=0 cargo test --offline --locked` | exit 0; `783 passed`, `0 failed`, `2 ignored` | `tests/full_suite_final.log`, `tests/full_suite_summary.txt` |

Notes:
- The only stderr line outside test output is Cargo's pre-existing `warning: unused config key net.timeout` from `/home/.cargo/config.toml`; it is not a source warning and does not affect `--locked`.
- Strict clippy ran with a scratch target directory because `/home` was near capacity. Full suite ran in the authoritative target tree so path-derived fixtures remained valid.
- Cargo's generated incremental cache was relocated to `/tmp` and symlinked back, without deleting `target/`, evidence, or owner work.

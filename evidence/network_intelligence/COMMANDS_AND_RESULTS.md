# Command and result ledger — advanced network intelligence

All commands below were run from `/home/anonymous/Desktop/Project/Warden` on
2026-11-28. The only environment overrides were a roomy Cargo target and temp
directory because `/home` was near full:

```sh
CARGO_TARGET_DIR=/var/tmp/opencode/warden-target
CARGO_INCREMENTAL=0
TMPDIR=/var/tmp
```

Raw stdout/stderr is in the same directory. The recurring warning

```text
warning: unused config key `net.timeout` in /home/anonymous/.cargo/config.toml
```

comes from the user-level Cargo config, not from the WARDEN source; no source
warning or Clippy diagnostic was emitted by this work.

## 1. Formatting

```sh
cargo fmt --all -- --check
```

Result: `exit=0`; log `fmt_check_final.log`. `rustfmt --edition 2021
src/network_intel.rs src/detect.rs src/telemetry.rs` was run before the check.

## 2. Clippy

```sh
CARGO_TARGET_DIR=/var/tmp/opencode/warden-target CARGO_INCREMENTAL=0 TMPDIR=/var/tmp \
  cargo clippy --locked --bin warden --tests
```

Result: `exit=0`; log `clippy_final.log`. No source-code warnings.

## 3. Focused network-intelligence and telemetry tests

```sh
CARGO_TARGET_DIR=/var/tmp/opencode/warden-target CARGO_INCREMENTAL=0 TMPDIR=/var/tmp \
  cargo test --locked --bin warden network_intel
```

Result: `15 passed; 0 failed; 0 ignored`; log `targeted_network_intel_final.log`.
The filter includes the 13 module tests in `src/network_intel.rs`, the detector
drain test in `src/detect.rs`, and the telemetry honesty test in
`src/telemetry.rs`.

```sh
CARGO_TARGET_DIR=/var/tmp/opencode/warden-target CARGO_INCREMENTAL=0 TMPDIR=/var/tmp \
  cargo test --locked --bin warden detect::tests::verdict_and_dial_are_correlated
```

Result: `1 passed; 0 failed; 0 ignored`; log
`targeted_detector_wiring_final.log`. This pins that the existing `Detector`,
not a second correlation engine, joins a verdict to its dial by
`(pid, kernel starttime)`.

```sh
CARGO_TARGET_DIR=/var/tmp/opencode/warden-target CARGO_INCREMENTAL=0 TMPDIR=/var/tmp \
  cargo test --locked --bin warden telemetry::tests
```

Result: `13 passed; 0 failed; 0 ignored`; log `telemetry_honesty_final.log`.
The new test proves both cap-less and live health views name DNS, TLS, payload,
encrypted-content, per-flow-byte, starttime-identity and co-occurrence limits.

## 4. Structural coverage matrix

```sh
CARGO_TARGET_DIR=/var/tmp/opencode/warden-target CARGO_INCREMENTAL=0 TMPDIR=/var/tmp \
  cargo test --locked --test network_coverage_matrix
```

Result: `7 passed; 0 failed; 0 ignored`; log `coverage_matrix_final.log`.
This includes byte-for-byte parity of the canonical and repository mirror
coverage matrices, and confirms no packet-level/TC/XDP/sockops/LSM-socket hook
was added.

## 5. Full suite

```sh
CARGO_TARGET_DIR=/var/tmp/opencode/warden-target CARGO_INCREMENTAL=0 TMPDIR=/var/tmp \
  cargo test --locked
```

Result: `exit=101`; `698 passed; 3 failed; 1 ignored`; logs
`full_suite_final.log` and `full_suite_final_summary.txt`. The three failures
are in pre-existing owner work on executable-path staging in `src/detect.rs`
and are not in network code:

- `detect::tests::a_binary_executed_from_its_installed_path_is_not_staged`
- `detect::tests::a_renamed_copy_from_tmp_is_flagged_by_where_it_came_from`
- `detect::tests::non_shell_exec_in_the_app_cgroup_is_silent`

They were left untouched. No network-intel test failed in the full run.

## 6. What was deliberately not run

No privileged verifier/attach test, controlled connect/accept/listen event,
proxy simulation, payload capture, active scan, external endpoint contact,
soak, performance qualification, production qualification, BPF rebuild, commit,
push, merge, tag, or release was performed. The host reports `CapEff=0x0` in
`environment.txt`; empirical live claims remain **NOT EXECUTED IN THIS PASS**.

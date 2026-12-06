# WARDEN-OSR-HOTFIX-04 — Local gate matrix

Exact final commit: `b7485e3e6271c83aebb59a5fcb59dd59cc397fd3`  
Repository: `/tmp/opencode/osr/hotfix04.Cbcpsv/WARDEN`  
Target directory: `/home/anonymous/.cache/warden-hotfix04-target-1.100`  
Exit ledger: `raw/local-final/OSR_HF04_LOCAL_GATE_EXITS_FINAL.tsv`

## Toolchain

| Tool | Version |
|---|---|
| `rustc` / `cargo` | `1.100.0 (0ef1bc386 2026-11-09)` |
| `cargo-deny` | `0.22.1` (installed with `--locked`) |
| `cargo-audit` | `0.23.0` |
| Gitleaks | `8.24.3` (upstream checksum verified) |
| `bpftool` | `v7.7.0` (libbpf v1.7) |
| `clang` | Ubuntu clang 21.1.8 |

The Rust 1.100.0 toolchain was installed via rustup from the official channel.
The cargo-deny 0.22.1 installation log is preserved in
`raw/OSR_HF04_CARGO_DENY_INSTALL.txt`.

## Gate results on the final commit

| Gate | Command | Exit | Status |
|---|---|---:|---|
| Formatting | `cargo +1.100.0 fmt --all -- --check` | 0 | PASS |
| Compilation | `cargo +1.100.0 check --all-targets --locked --offline` | 0 | PASS |
| Tests | `cargo +1.100.0 test --locked --offline` | 0 | PASS — 723 passed, 0 failed, 2 ignored |
| Clippy | `cargo +1.100.0 clippy --all-targets --all-features --locked --offline -- -D warnings` | 0 | PASS |
| Release build | `cargo +1.100.0 build --release --locked --offline` | 0 | PASS |
| BTF regression tests | `cargo +1.100.0 test --locked --offline btf_compat::tests` | 0 | PASS |
| BPF rebuild | `make bpf` | 0 | PASS — object already current |
| BPF object immutability | `git diff --exit-code -- bpf/warden.bpf.o bpf/.built-from` | 0 | PASS |
| BPF integrity tests | `cargo test --test embedded_object_is_the_shipped_object --test capability_matrix` | 0 | PASS |
| Strict config validation (example) | `warden --config-validate --strict --config config/warden.example.toml` | 0 | PASS |
| Strict config validation (main) | `warden --config-validate --strict --config config/warden.toml` | 0 | PASS |
| Config engine CLI | `make config-check` | 0 | PASS |
| Installation self-test | `make self-test` | 0 | PASS |
| CLI regressions | `make test-cli` | 0 | PASS |
| Privileged runner | `bash scripts/test-privileged.sh` | 77 | `SKIP / NOT_RUN` — not PASS |
| Secret scan (source) | Gitleaks 8.24.3 `--no-git` | 0 | PASS — no findings |
| Secret scan (git history) | Gitleaks 8.24.3 `detect --source .` | 0 | PASS — 10 commits, no leaks |
| Advisory audit | `cargo audit --file Cargo.lock` | 0 | PASS — 0 vulnerabilities |
| License/bans/sources policy | `cargo deny check` | 0 | PASS — advisories, bans, licenses, sources all ok |

## Workflow SKIP-handling check

The second remediation commit changed the hosted workflow to capture the
expected privileged-runner exit 77 instead of aborting the step under `bash -e`.
The exact snippet was replayed locally under `bash -e`:

```text
privileged runtime test: SKIP (NOT_RUN), not PASS
exit 0
```

Evidence: `raw/local-final/privileged_workflow_snippet.log`. The replay also
showed a harmless local `BrokenPipe` message from `grep -q` against a short test
listing; the workflow does not enable `pipefail`, and the hosted final run
showed no such error and no failed step.

## Notes on earlier non-final attempts

- Rust 1.95.0 with the target directory under `/tmp` produced four
  environment-sensitive `detect`/`events` test failures. These were superseded
  by the exact-toolchain run above and are not source defects.
- `make self-test` initially failed only because checkout file modes were
  `0664`; after `chmod 0640 config/warden.toml config/warden.example.toml` it
  passed. The frozen candidate retains mode `0640` for both config files.
- Calling the standalone `cargo-audit` binary directly with `--file` was an
  invocation error. The correct `cargo audit --file Cargo.lock` call passed.
- The privileged runner is deliberately not executed with armed enforcement on
  the developer host or hosted runner. Its `SKIP / NOT_RUN` status is retained.

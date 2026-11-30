# Evidence — WARDEN post-PR24 trust boundary and health hardening

Mission: `WARDEN-POST-PR24-TRUST-BOUNDARY-AND-HEALTH-QUALIFICATION-01`
Baseline: `9635b81b7b550db2be28d3963c96a5c344d35ccf` (PR #24 merge commit)
Branch: `warden/trust-boundary-reconciliation-hardening-02`

## Contents

- `source/baseline_head.txt` — the commit the branch was created from.
- `source/working_tree_status.txt` — files changed in the campaign worktree.
- `source/diff_stat.txt` / `source/campaign.diff` — tracked source diff captured
  before the evidence commit. Untracked docs and this evidence directory are not
  in the patch; they are listed in the final report.
- `tests/all_targets_test.log` — full `cargo test --all-targets` run:
  920 passed, 0 failed, 2 ignored.
- `tests/deliver_tests.log` — 64 deliver tests (quarantine dedupe + replay).
- `tests/loader_tests.log` — 28 loader tests (inventory + map identity).
- `tests/config_tests.log` — 72 config tests, including secret-free parse errors.
- `tests/startup_failure_tests.log` — startup refusal preserves the error.
- `tests/config_failure_class_tests.log` — stage classification without content.
- `tests/check_all_targets.log`, `tests/clippy_all_targets.log`,
  `tests/fmt_check.log`, `tests/release_build.log` — build gates.

## Reproduce

The repository was tested from `/tmp`, but four pre-existing tests inspect the
running test binary or the device encoding of its filesystem; a `/tmp` tmpfs
makes them fail for environment reasons. The recorded full run used:

```sh
CARGO_TARGET_DIR=/home/anonymous/.cache/warden-post-pr24-target cargo test --all-targets
```

All four fail only under the `/tmp` target and pass unchanged under the `/home`
target; this is documented in §5 of the final report.

## Verify

From this directory:

```sh
sha256sum -c SHA256SUMS
```

The manifest is deterministic over the listed files (paths sorted; no timestamp
or host-specific metadata is included).

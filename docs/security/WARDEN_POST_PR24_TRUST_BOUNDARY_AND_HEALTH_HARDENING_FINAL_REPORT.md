# WARDEN Post-PR24 Trust Boundary and Health Hardening — Final Report

Mission: `WARDEN-POST-PR24-TRUST-BOUNDARY-AND-HEALTH-QUALIFICATION-01`

- Baseline: `9635b81b7b550db2be28d3963c96a5c344d35ccf` (PR #24 merge commit,
  verified as the current `main` at mission start).
- Branch: `warden/trust-boundary-reconciliation-hardening-02`
- Mode: implementation-first, report-only, no live host experiments, no
  enforcement, no Sentinel contact.
- Licence and ABI: `GPL-2.0-only` preserved; no BPF program, event layout, map
  ABI, default policy, or report-only path was changed.

## 1. Executive verdict

Four defects were reproduced against the current source and remediated with
bounded, fail-closed behavior and deterministic tests: quarantine deduplication,
dead-letter replay, BPF map attribution, and startup config-failure reporting.

Independent *healthy* health delivery could not be implemented honestly against
the existing Sentinel host-ingest contract. It is recorded as `BLOCKED` on an
external protocol gap; no event type was invented and `endpoint:self_degraded`
was not misused as a healthy heartbeat.

Status words for this handover:

| Claim | Status |
|---|---|
| Production Readiness | `NOT GRANTED` |
| Automatic Enforcement | `NOT AUTHORIZED` |
| Kernel / Live Qualification | `NOT_TESTED` |
| Live Sentinel Contact | `NOT_TESTED` / `BLOCKED` |
| Independent healthy health snapshot | `BLOCKED` (Sentinel contract) |
| Quarantine dedupe / replay integrity | `COMPLETE_WITH_LIMITATIONS` |
| BPF map attribution | `COMPLETE_WITH_LIMITATIONS` |
| Startup config-failure diagnostics | `COMPLETE` |

The previous `COMPLETE` words in older campaign reports are not upgraded by this
document; production readiness remains ungranted.

## 2. Reproduced defects

| # | Defect in the post-PR24 source | Consequence |
|---|---|---|
| A1 | Quarantine dedupe used path-based `std::fs::read(...).unwrap_or_default()` | A symlink/read failure made the existing file look empty, so a duplicate could be appended and a source row could be dropped from accounting. |
| A2 | Malformed/oversized/torn dead-letter files were not an integrity input | Dedupe could append to an untrusted file; the caller's rows lost their "still exists only here" meaning. |
| B1 | Replay used an unbounded `read_to_string` | A large file could allocate without bound before validation. |
| B2 | Replay skipped malformed rows, then archived the file | A malformed row could be silently discarded by the archive rename. |
| B3 | Replay substituted a synthetic `"quarantine-replay"` id | Multiple records shared a fabricated id; Sentinel idempotency could collapse distinct findings. |
| D1 | Expected map ids were synthetic ordinals and the report still said `MATCHED` | A same-named map with a different kernel id, or an unreadable identity walk, could be presented as a clean ownership comparison. |
| F1 | Startup `Config::load` failure happened before diagnostics and before the Deliverer | The journal had only the final error, and a TOML `Display`/`Debug` could quote the rejected source line (including a credential). |
| E1 | Health was stamped only on later findings plus ring-loss/delivery `self_degraded` | A healthy quiet host sends nothing; Sentinel cannot distinguish it from a dead sensor. |

## 3. Remediation

### 3.1 Bounded, descriptor-relative reads — `src/secure_fs.rs`

Added `read_bounded_in()` / `read_bounded_text_in()`:

- cap checked from the opened inode's metadata before allocation;
- reader bounds itself to `cap + 1` bytes;
- growth or truncation between read and re-stat is an error;
- invalid UTF-8 is an error, never a lossy replacement.

Test seams (`set_test_read_fault`, `set_test_read_growth`) inject read errors and
growth without touching production behavior.

### 3.2 Quarantine dedupe — `src/deliver.rs`

`Quarantine` now retains the validated directory descriptor. Dedupe reads the
existing file through it with the bounded helper and returns:

```text
QuarantineOutcome { resolved, lost, dedupe_unavailable }
```

`quarantine_event_ids()` requires a terminating newline, rejects blank lines,
malformed JSON, a missing/empty `event_id`, and a record without a finding. Any
read or validation failure returns `dedupe_unavailable` with no append, no
`dropped` increment, and no caller row removed. `isolate_batch()` and both
Live/Draining `Outcome::Permanent` paths preserve the source rows in that case.
Write failure and cap exhaustion still use explicit `LOST` accounting.

### 3.3 Replay — `src/deliver.rs`, `src/main.rs`

`replay_quarantine()` now:

1. bounded-reads the source;
2. validates the complete file before the first spool append;
3. rejects malformed, torn, missing-id, duplicate-id and non-object findings;
4. never synthesises an id;
5. preserves the source on spool-open/append/sync/rename failure;
6. returns `ReplayOutcome { replayed, pending, archive_durable }`.

The CLI was updated for the new outcome. An existing archive target is never
overwritten.

### 3.4 BPF map attribution — `src/loader.rs`

Before the first `take_map`, `capture_map_identity(&ebpf)` reads the kernel id,
name and shape of every map from this agent's own `MapData::info()`. The result
is stored in `MapIdentitySnapshot { maps, complete }`.

Reconciliation now has five claims:

```text
bpf_program_inventory
bpf_link_inventory
bpf_link_identity
bpf_map_inventory
bpf_map_identity
```

Identity rules:

- missing id on a complete observed walk = drift;
- same id, different name or shape = drift;
- duplicate contradictory entries for one id = drift;
- truncated/failed walk cannot prove absence (`INCOMPLETE`/`UNAVAILABLE`);
- no complete capture = `UNKNOWN`, `map_ownership_limited = true`, overall
  verdict cannot be `MATCHED`.

The summary now prints `LIMITED (no fd-derived identity)` or `fd-attributed`
instead of a constant "limited" label.

### 3.5 Startup config-failure diagnostics — `src/main.rs`, `src/config.rs`

`Config::load` now reports a TOML parse/type failure as

```text
parsing config <path>: invalid TOML at line L, column C; the rejected content is not quoted
```

The parser's own `Display`/`Debug` (which embeds the offending source line) is
never propagated. `load_startup_config()` logs one descriptor-derived diagnostic
— stage, path, mode, owner/refusal evidence — and then returns the original
error with the usual `loading config <path>` context, preserving the non-zero
exit. SIGHUP reload failure logs the stage only and keeps the previous runtime.

### 3.6 Independent health delivery — documented blocker only

The measured Sentinel contract (`Backend/sentinel/api.py`,
`tests/test_host_ingest.py`) allows only endpoint finding types and accepts
`sensor_health` as metadata on a finding. `endpoint:self_degraded` is explicitly
a degradation signal and is excluded from attack staging. There is no healthy
heartbeat event type.

No protocol was invented. The existing degradation paths (ring loss, delivery
loss/quarantine pressure) remain, and the gap is stated as `BLOCKED` in
`docs/security/WARDEN_INDEPENDENT_SENSOR_HEALTH.md`.

## 4. Verification

Run with the repository and tests built in a non-`/tmp` target directory (see
§5):

| Check | Result |
|---|---|
| `cargo fmt -- --check` | clean |
| `cargo check --all-targets` | clean (only pre-existing `net.timeout` config-key warning) |
| `cargo clippy --all-targets -- -D warnings` | clean |
| `cargo test --all-targets` | **920 passed, 0 failed, 2 ignored** across binaries/integration tests |
| `cargo build --release` | succeeded |

Focused test counts include 28 loader tests, including the new map-identity
cases; `deliver` tests include the dedupe/replay matrix; `config` and `main`
tests include secret-free failure reporting.

Evidence and the SHA-256 manifest are under
`evidence/warden_post_pr24_trust_boundary_reconciliation_hardening_02/`.
Verify from that directory with:

```sh
sha256sum -c SHA256SUMS
```

## 5. Test-environment artifact (not a source regression)

When the test binary is built under `/tmp`, four pre-existing tests fail for
environmental reasons:

- `detect::tests::a_binary_executed_from_its_installed_path_is_not_staged`
- `detect::tests::a_renamed_copy_from_tmp_is_flagged_by_where_it_came_from`
- `detect::tests::non_shell_exec_in_the_app_cgroup_is_silent`
- `events::tests::of_path_hands_back_the_kernels_dev_encoding_at_its_own_call_site`

The detect tests stat the running test binary, and a `/tmp/...` executable is
itself a staging-area path; the events test needs a device whose glibc and
kernel `dev_t` encodings differ, which a `/tmp` tmpfs does not provide. All four
pass unchanged with `CARGO_TARGET_DIR` on `/home`. The full clean run above used
that target directory. This is recorded rather than hidden so the evidence is
reproducible.

## 6. Residual risks and limitations

- No kernel/live attach, map probe, reattachment, kill, containment, quarantine
  action, deletion, repair or policy change was performed. Kernel/live
  qualification is `NOT_TESTED`.
- Sentinel was not contacted. The host-ingest contract was read from source and
  tests only; live Sentinel is `NOT_TESTED` / `BLOCKED`.
- Map ownership is proven against ids this agent captured, not against arbitrary
  host maps that were never part of the loaded object.
- Parent creation remains path-based before the secure walk; `fchmod` cannot
  revoke an already-open fd; the `renameat2` fallback is not atomic; a partial
  replay retry can resubmit rows already synced (stable ids + Sentinel dedupe).
- Health degradation that does not also create a finding may be visible only in
  the local journal until the Sentinel contract gains an independent health
  event.

## 7. Handover

- Draft PR against `main`: <https://github.com/SITorch/Warden/pull/25>
  (branch `warden/trust-boundary-reconciliation-hardening-02`, commit
  `184a17c2c5f98fb9ac58ec9f0987a43b0d4eed53`).
- No merge, tag or release was performed.
- Production Readiness: `NOT GRANTED`.
- Automatic Enforcement: `NOT AUTHORIZED`.

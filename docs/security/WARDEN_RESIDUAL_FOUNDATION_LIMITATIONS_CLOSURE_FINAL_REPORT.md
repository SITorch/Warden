# WARDEN Residual Foundation Limitations Closure — Final Report

Campaign: `WARDEN-RESIDUAL-FOUNDATION-LIMITATIONS-CLOSURE-02`
GitHub repository: `SITorch/Warden`
GitHub base: `82e3169d585dce196c0c177635eb1f3a5b56a482` (`main`)
GitHub landing: commit `391dc46ea767b944ec2d41fe289f5917f9e56c32`, PR #22
(merged as `ed302a0ba68ceb92eed15182f036e93a1bd715ff`)
Original campaign: owner's local monorepo worktree; see
`evidence/residual_foundation_limitations_closure/GITHUB_LANDING_NOTE.md`
Report date: 2026-11-29

---

## 1. Executive outcome and final verdict

All ten residual findings (RIC-001 … RIC-010) were confirmed present in Phase 0
and closed in existing source across Phases 1–7. No duplicate engine and no
second runtime was introduced. Phase 8 formatted the worktree, resolved strict
clippy findings without behavior changes, ran the integrated suite, and produced
the evidence bundle.

**Overall verdict: `COMPLETED_WITH_LIMITATIONS`.**

| Finding class | COMPLETE | LIMITED | BLOCKED |
|---------------|:--------:|:-------:|:-------:|
| Identity / provenance (RIC-001, 002, 009) | 3 | 0 | 0 |
| Durable I/O (RIC-003, 004, 005) | 3 | 0 | 0 |
| Visibility / telemetry (RIC-006, 007) | 2 | 0 | 0 |
| BPF reconciliation (RIC-008) | 0 | 1 | 0 |
| Cross-subsystem / responder (RIC-010) | 0 | 1 | 0 |
| **Total** | **8** | **2** | **0** |

The two `LIMITED` entries are `COMPLETE_WITH_LIMITATIONS` in the phase
vocabulary: RIC-008 depends on an aya API marked `#[doc(hidden)]` and on
perf-event attachments that may have no link id; RIC-010's live pidfd-downgrade
path cannot be forced under the shipped unit. Neither is blocked and neither
grants new authority.

Standing gates are unchanged: Kernel Qualification **DEFERRED**, Live
Qualification **DEFERRED**, Production Readiness **NOT GRANTED**, Automatic
Enforcement **NOT AUTHORIZED**.

## 2. Campaign directive, scope, and non-goals

**In scope.** Strict process identity, per-record evidence provenance, secure
filesystem error/durability semantics, multi-dimensional visibility, measured
pipeline accounting, bounded read-only BPF reconciliation, cross-subsystem
identity consistency, and runtime hardening of the HTTP head and resolver
boundary.

**Explicit non-goals.** No duplicate health/telemetry/config/spool/loader/
detector/identity/correlation engine; no second runtime; no kernel or live
qualification; no production readiness; no automatic enforcement; no change to
LICENSE/SPDX/third-party notices/dependencies/`Cargo.lock`/SENTINEL; no
worktree, clone, branch switch, reset, rebase, stash, clean, commit, push,
merge, tag, release or deploy.

**Preserved owner work.** All pre-existing modifications and untracked files,
including `src/persistence.rs`, `src/secure_fs.rs`, `evidence/persistence/` and
unrelated trees such as `ml_lab/`, remained in place. Campaign edits to untracked
files were made in place only.

**Landing clarification.** The "no commit / push / merge" language above
describes the original campaign in the owner's local worktree. The port to the
public repository was committed and pushed as `391dc46`, merged through PR #22,
and this follow-up only sanitizes the evidence bundle. It changes no source,
dependency, license, config-default or BPF artifact.

## 3. Authority, baseline, and source-state preservation

HEAD and branch were identical before and after the **original campaign**,
which ran in the owner's local monorepo worktree. The historical snapshots are
in `evidence/residual_foundation_limitations_closure/baseline/` and are
explained by `baseline/README.md`; they are not the state of this GitHub branch.
The local disk snapshot was removed from the public bundle. The incremental
symlink `Warden/target/debug/incremental -> <local-incremental-cache>` was
preserved locally; no Cargo cache was deleted. Disk pressure recorded at Phase 0
did not affect validation.

The changed-file inventory is
`evidence/residual_foundation_limitations_closure/changed_file_inventory.md`.
Ten source files were edited; `src/config.rs`, `src/resources.rs`, config TOMLs,
the systemd unit, dependency manifests and licensing files were not.

## 4. Research method and authoritative sources

Nine authoritative URLs were read on 2026-11-29 with URL, title, section and
conclusion recorded in
`evidence/residual_foundation_limitations_closure/research/sources.md`. The
sources cover `/proc/<pid>/stat` field 22 (`starttime`), `pidfd_open(2)` and
task handles, `hidepid=`, `O_NOFOLLOW`/`O_EXCL`, `fsync(2)` directory semantics,
`getaddrinfo(3)`'s lack of a deadline, RFC 9112 message parsing, kernel BPF id
walks, and systemd capability directives. The pinned aya 0.13.1 registry source
was also read directly to confirm `loaded_links()` is `#[doc(hidden)]`.

The mapping rule was strict: only behavior WARDEN can observe from its own
descriptors, `/proc` reads, kernel id walks and socket bytes was adopted. No
source was used to claim behavior of another process, host or untested kernel.

## 5. Residual finding matrix and disposition

The full matrix is `evidence/residual_foundation_limitations_closure/residual_matrix.md`.
Summary:

| ID | Residual defect | Closure | Disposition |
|----|-----------------|---------|-------------|
| RIC-001 | pid-only actor merge | `same_measured_actor()` | `COMPLETE` |
| RIC-002 | no per-record anchor / zero default | `actor_starttime` + confidence | `COMPLETE` |
| RIC-003 | stat errors treated as absence | `stat_in_dir()` typed result | `COMPLETE` |
| RIC-004 | metadata/sync order + blind replay | ordered write + `WriteOutcome` | `COMPLETE` |
| RIC-005 | unsafe temp collision handling | bounded, no unlink | `COMPLETE` |
| RIC-006 | single masking telemetry aggregate | four dimensions | `COMPLETE` |
| RIC-007 | zero-filled / lifetime-total counters | measured stages + deltas | `COMPLETE` |
| RIC-008 | no read-only BPF reconciliation | id-based bounded walks | `COMPLETE_WITH_LIMITATIONS` |
| RIC-009 | finding weaker than its evidence | `measured_actor_anchor()` | `COMPLETE` |
| RIC-010 | no wire identity check / weak kill fallback | consistency word + proof gate | `COMPLETE_WITH_LIMITATIONS` |

No finding was `ALREADY_RESOLVED`, `BLOCKED_BY_SOURCE`, `BLOCKED_BY_ENVIRONMENT`
or `NOT_APPLICABLE_WITH_EVIDENCE`.

## 6. Phase map and verdicts

| Phase | Subject | Verdict | Evidence |
|-------|---------|---------|----------|
| 0 | Baseline and preservation; all ten confirmed | `COMPLETE` | `phases/phase0.md`, `baseline/` |
| 1 | Identity and provenance | `COMPLETE` | `phases/phase1.md`, `tests/phase_persistence_focused.txt` |
| 2 | Durable I/O | `COMPLETE` | `phases/phase2.md`, `tests/phase_secure_fs_focused.txt` |
| 3 | Visibility dimensions | `COMPLETE` | `phases/phase3.md`, `tests/phase_telemetry_focused.txt` |
| 4 | Pipeline accounting | `COMPLETE` | `phases/phase4.md`, `tests/phase4_*.txt` |
| 5 | BPF reconciliation | `COMPLETE_WITH_LIMITATIONS` | `phases/phase5.md`, `tests/phase5_loader.txt` |
| 6 | Cross-subsystem identity | `COMPLETE` | `phases/phase6.md`, `tests/phase6_*.txt` |
| 7 | Runtime hardening | `COMPLETE_WITH_LIMITATIONS` | `phases/phase7.md`, `tests/phase7_*.txt` |
| 8 | Integrated validation and reporting | `COMPLETE` | `phases/phase8.md`, `tests/phase8_*.txt` |

## 7. Process identity merge semantics (RIC-001)

`src/persistence.rs::same_measured_actor()` is now the single authority. Only
`(Some(a), Some(b))` with `a == b` merges. `None → Some`, `Some → None` and
`None → None` all stay unresolved and separate; no cross-event refinement may
turn an unknown anchor into a measured one. This closes PID-reuse correlation
where a recycled number previously inherited the earlier actor's lifecycle.
Existing bounds (`MAX_EVIDENCE`, `MAX_ARTIFACTS`, `MAX_PENDING`, TTL pruning,
loss counters) were preserved.

## 8. Evidence provenance and attribution confidence (RIC-002)

Each `EvidenceRecord` now carries `actor_starttime: Option<u64>` with
`#[serde(default)]`; an old serialized row deserializes to `None`, never `0`.
`source` is an owned `String`, so records round-trip. Emitted lifecycle findings
carry `attribution_confidence` of `measured` or `unresolved`, separate from the
path-shape confidence word. A finding is therefore never stronger than the
evidence it came from, and the on-disk format remains backward compatible.

## 9. Durable filesystem I/O and error semantics (RIC-003..005)

`stat_in_dir()` returns `io::Result<Option<stat>>`: only `ENOENT` is confirmed
absence; `EACCES`, `EPERM`, `EIO`, `ENOTDIR`, `EBADF` and all other failures
propagate with an explicit "target state is UNKNOWN" context. Trusted read and
append use `if let Some(st)` after that check, so no error is silently reduced
to "absent".

`atomic_write()` orders operations as: verify parent → verify destination →
exclusive temp creation → write → `fchmod` through the descriptor → file
`sync_all()` → `renameat()` → parent `fsync`. Metadata is durable before the
sync that claims to make it durable. A parent-fsync failure *after* a successful
rename returns `WriteOutcome::PublishedUnconfirmed` — success with a logged
durability caveat, never a blind replay of already-published bytes. Temp-name
collisions are bounded (`MAX_TEMP_ATTEMPTS = 4`) and an `EEXIST` temp is never
unlinked, because it may belong to another writer. Test-only thread-local fault
injection exercises the real syscall wrappers without destructive host actions.

## 10. Multi-dimensional visibility model (RIC-006)

The legacy aggregate `TelemetryState` remains on the wire for SENTINEL
compatibility, and four independent dimensions were added:
`OperationalHealth`, `CoverageCompleteness`, `MeasurementConfidence` and
`MaintenanceState`, carried by `VisibilityDimensions`. `visibility_dimensions()`
computes all four from one claim set; `state_from_claims()` is the conserved
aggregate with one deliberate change — a measured degradation outranks a
declared blind spot, while declared gaps still outrank `UNKNOWN` so a cap-less
view stays `PARTIALLY_BLIND`. `UNKNOWN` never becomes `HEALTHY`.

`CoverageClaim` gained `required`, `disabled`, `blind` and `recovering` flags;
`MaintenanceWindow::state_at()` is TTL-aware and reports `EXPIRED` rather than
remaining active for the process lifetime. `TelemetryReport` and every finding's
`sensor_health` block carry the new dimensions additively.

## 11. Pipeline telemetry accounting (RIC-007)

The detector exposes `enrichment_counts() -> (fetches, cache_hits,
incomplete_fetches)`, counting an incomplete fetch when either the kernel
start-time anchor or the executable path is missing, in both the `/proc` read
path and the metadata-only path. A cache hit reuses an already-counted result.
Delivery adds `queue_full` (bounded-channel overflow bypassing memory for the
durable spool — pressure, not loss) and `replay_failed` (durable records whose
replay failed), surfaced in `DeliveryStats`, `summary()` and delta
`self_finding()` messages. Replay failure is HIGH, pressure MEDIUM, loss
CRITICAL; no self-finding requests a kill.

`PipelineCounters::measured()` accepts all six measured stages; a stage with no
counter stays `None`/`UNKNOWN`. `main.rs` reports deltas since the last tick
rather than lifetime totals, and logs all four dimensions each period.

## 12. Read-only BPF reconciliation (RIC-008)

`BpfSnapshot` (256 retained entries, 1024-item work cap), `BpfInspection` /
`KernelBpfInspection`, `warden_scoped()`, `capture_expected_bpf()` and pure
`reconcile_bpf()` were added to the existing loader. `Loaded::attach()` captures
the inventory it actually created; `Loaded::reconcile_bpf()` re-reads the kernel
on demand. Identity is the kernel program/link id; names only scope entries to
this agent (`warden_` prefix), so unrelated BPF cannot create false drift.

A failed or truncated walk produces `UNKNOWN` and suppresses *inferred*
absence, while an explicitly seen unexpected Warden id is measured `DRIFT` and
outranks `UNKNOWN`. `Matched` requires both walks complete. The reduction never
reattaches, repairs, unloads or changes kernel state. `main.rs` folds the two
claims (`bpf_program_inventory`, `bpf_link_inventory`) into the telemetry tick
and logs warnings on drift/unknown.

Limitations: `loaded_links()` is public but `#[doc(hidden)]` in aya 0.13.1;
perf-event attachments may have no link id; walks are not atomic; program-name
scoping could miss a future rename. Continuous link verification and automatic
repair are not claimed.

## 13. Cross-subsystem identity consistency (RIC-009/010)

`measured_actor_anchor()` returns `Some(anchor)` only when every retained actor
and every retained evidence record names the same pid and the same measured
start time. `Detector::persistence_finding()` no longer hard-codes
`starttime = None`: a measured chain carries its anchor into the finding's
process block, while unresolved chains keep `None`.

`bridge::identity_consistency()` is a pure read-only cross-check returning
`measured`, `unresolved` or `not_applicable`, included both in
`Finding.detail.identity_consistency` and in the wire envelope. It never mutates
a finding or repairs identity; persistence findings keep `wants_kill = false`.

## 14. Runtime hardening: HTTP request-head boundary

`reject_control_or_space()` and `validate_request_target()` check every
config-derived value before interpolation into the request head: path, `Host:`
value and `X-API-Key`. CR, LF, NUL, DEL and all bytes `<= 0x20` are refused with
bounds of 4096 bytes for paths and 1024 for header values. Errors name only the
field and byte offset — never the value and never the secret. Checks run at
`Target::parse()`, `BridgeClient::new()` and `request_head()`; an unsafe head at
the last seam becomes `Attempt::Refused` (permanent), so replay cannot fix
poisoned bytes.

## 15. Runtime hardening: bounded DNS resolution

std's OS resolver has no deadline, so it is called on a bounded worker through a
`DnsResolver` seam. `resolve_within()` waits only the time left in the attempt's
`timeout_ms` budget and distinguishes `ResolveFailure::{Timeout, Unavailable,
Refused}`. At most two lookups may be outstanding (`MAX_DNS_INFLIGHT = 2`); a
stalled lookup holds its slot until it answers, so later attempts fail closed
instead of spawning unbounded hidden stalls. Timeouts and failures are never
cached as clean addresses; the existing W2K-28 public-address refusal is
unchanged in meaning.

## 16. Responder proof gate and `not-applied`

`Action::NotApplied` / wire word `"not-applied"` is emitted when the operator
opted into unanchored signalling with `require_anchored_identity = false` but
`pidfd_open()` failed with a non-`ESRCH` errno. With no measured anchor and no
task handle, `kill(2)` would signal a bare number, so the fallback is refused.
The finding remains enqueued with the responder's verdict, giving
`enforcement_requested = true` and `action != killed` on the wire. A measured
`Match` keeps the documented compatibility fallback; `Recycled`, `Exited` and
`Unverifiable` still return before any signal. Defaults are unchanged:
`mode = "observe"`, `require_anchored_identity = true`.

## 17. Bounded state, TTL, and concurrency safety

New state is bounded and explicit: BPF snapshots cap retained entries and work
items; DNS slots are atomically reserved with `compare_exchange_weak`; the DNS
answer cache is mutex-protected; delivery counters are atomics; maintenance
windows carry an optional expiry that is evaluated at read time. Every Timeout,
Unavailable, Drift, Unknown, PublishedUnconfirmed and NotApplied value is a
distinct state — none aliases to zero, empty, healthy or applied.

## 18. Privacy, secret safety, and metadata-only invariant

No new field carries a secret, payload, argv or environment. Request-head
errors name only a field and byte offset; the API key is never logged or echoed.
BPF summary output contains counts, ids and the literal `read-only`, never
another process's program name. Cross-subsystem and dimension fields are
enumerated vocabulary only. WARDEN remains metadata-only; no content visibility
was added.

## 19. Verification method and commands

All validation used the pinned offline toolchain:

- `cargo test --offline --locked --bin warden <filter>` for focused suites.
- `cargo fmt --all -- --check` for formatting.
- `cargo clippy --offline --locked --all-targets -- -D warnings` for static
  strictness.
- `cargo test --offline --locked --bin warden` for the integrated suite.
- `sha256sum -c SHA-256SUMS` for evidence integrity.

`cargo test --offline --locked --lib` is not applicable: this package has no
library target.

## 20. Focused validation results

| Suite | Result |
|-------|--------|
| `phase_persistence_focused.txt` | 17 passed, 0 failed |
| `phase_secure_fs_focused.txt` | 10 passed, 0 failed |
| `phase_telemetry_focused.txt` | 21 passed, 0 failed |
| `phase4_telemetry.txt` | 21 passed, 0 failed |
| `phase4_detect.txt` | 179 passed, 0 failed |
| `phase4_deliver.txt` | 28 passed, 0 failed |
| `phase4_bridge.txt` | 31 passed, 0 failed |
| `phase5_loader.txt` | 17 passed, 0 failed |
| `phase6_persistence.txt` | 19 passed, 0 failed |
| `phase6_detect.txt` | 181 passed, 0 failed |
| `phase6_bridge.txt` | 35 passed, 0 failed |
| `phase7_bridge.txt` | 41 passed, 0 failed |
| `phase7_respond.txt` | 27 passed, 0 failed, 1 ignored |

Every focused command exited 0. The ignored test is a pre-existing live-VM
`hidepid=2` foreign-uid case; it was not modified.

## 21. Static validation and fault-injection results

The first strict clippy pass (`tests/phase8_clippy_first.txt`) exited 101 with
16 findings. All were resolved with targeted, behavior-preserving edits:
`#[cfg(test)]` on a test-only wrapper, narrow `#[allow(dead_code)]` on
wire-vocabulary items, `matches!` conversion, `if let` conversion preserving the
confirmed-absence comment, merged identical `Unknown` branches, struct-literal
initialization and a local test type alias. The final clippy run
(`tests/phase8_clippy.txt`) exits **0** with `-D warnings`, and
`tests/phase8_fmt.txt` exits **0**. Fault injection for filesystem failures is
compile-time-only and thread-local, as recorded in `phases/phase2.md`.

## 22. Integrated validation and regression attribution

`tests/phase8_full_test.txt`: **763 passed, 0 failed, 1 ignored**. The run
includes every focused suite plus wire envelopes, TLS gates, BPF ABI fixtures,
capability/resource checks and all new identity/durability/visibility/
reconciliation/hardening tests. No regression was attributed to the campaign.
The only warning on clean runs is an unrelated global cargo config key
(`net.timeout`) outside the repository.

## 23. Security review and authority boundary

Abuse cases considered: CR/LF header injection via path, host or API key;
secret leakage through error strings; unbounded resolver stalls during a DNS
incident; false clean results from `EACCES`/`EIO` or truncated kernel walks;
false drift from another agent's BPF; PID reuse turning a stale number into a
kill target; blind replay duplicating published evidence; UNKNOWN being read as
HEALTHY. Each is refused or explicitly labelled by the mechanisms in sections
7–17.

Authority boundary: no capability, syscall family, systemd setting, resource
ceiling, config default or dependency changed. Observe mode and anchored
identity remain the defaults. `not-applied` reports a withheld action; it does
not authorize one. No enforcement, deployment or qualification authority was
granted.

## 24. Limitations, deferred gates, and evidence bundle

**Limitations.** BPF link enumeration relies on a hidden aya API and may miss
perf-event links; kernel walks are non-atomic and no automatic reattachment or
repair is performed. The OS resolver can hold one of two slots indefinitely;
Warden does not cancel `getaddrinfo`. The live unanchored pidfd-downgrade path
cannot be forced under the shipped unit and is proven by a pure table. The
maintenance TTL vocabulary has no production caller. Fault injection does not
simulate real power loss. Full details are in
`evidence/residual_foundation_limitations_closure/limitations.md`.

**Deferred gates.** Kernel Qualification `DEFERRED`; Live Qualification
`DEFERRED`; Production Readiness `NOT GRANTED`; Automatic Enforcement `NOT
AUTHORIZED`; licensing audit `DEFERRED`.

**Evidence bundle.** Root:
`evidence/residual_foundation_limitations_closure/`. It contains `baseline/`
(historical monorepo snapshots plus `README.md`), `phases/phase0.md … phase8.md`,
`tests/` (focused, fault, static and integrated outputs), `residual_matrix.md`,
`changed_file_inventory.md`, `architecture_decisions.md`, `source_refs.md`,
`limitations.md`, `final_test_summary.md`, `research/sources.md`,
`github_ci_gates.txt` (local rehearsal and hosted PR #22 results), and
`GITHUB_LANDING_NOTE.md`. Raw logs were path-sanitized: local home/workspace
directories are shown as `<home>` / `<workspace>`. The hash manifest covers all
evidence files, the two security docs and the touched source files, and was
verified from the evidence root with the literal command
`sha256sum -c SHA-256SUMS`: **59 of 59 lines `OK`**, recorded in
`hash_verification.txt`.

**Final verdict.** `COMPLETED_WITH_LIMITATIONS` — every residual finding is
closed in source, all focused/static/integrated checks pass, and the two
documented limitations do not block the closure while all standing gates remain
unchanged.

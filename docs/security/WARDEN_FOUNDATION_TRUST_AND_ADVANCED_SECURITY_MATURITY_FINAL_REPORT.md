# WARDEN Foundation Trust and Advanced Security Maturity — Final Report

**Campaign:** `WARDEN-FOUNDATION-TRUST-AND-ADVANCED-SECURITY-MATURITY-01`
**Overall verdict:** `COMPLETED_WITH_LIMITATIONS`
**Report date:** 2026-11-29

## 1. Executive outcome and final verdict

The nine-phase campaign is complete within the userspace/source-level authority
granted for it. WARDEN now binds policy reads and durable spool writes to the
same opened inode, records per-hook attachment state with honest degradation,
reports measured telemetry separately from UNKNOWN stages, exposes tamper-shaped
observations even when a judge returns a benign verdict, consolidates detector
output through one seam, binds cross-domain actor identity to `(pid, starttime)`
where measured, and hardens runtime/config fixtures to the trust policy the
loader actually enforces.

The overall verdict is **`COMPLETED_WITH_LIMITATIONS`**. It is not `COMPLETED`:
kernel qualification, live production testing, production readiness, and
automatic enforcement expansion were explicitly out of scope or deferred. No
licensing change was made.

The final full offline locked suite is green: **783 passed, 0 failed, 2 ignored**
(720 unit passes plus 63 integration passes). Strict clippy and formatting
checks exit 0.

## 2. Campaign directive, scope, and non-goals

### In scope

- Trust, telemetry assurance, anti-tamper visibility, detection consolidation,
  cross-domain correlation, and runtime hardening in Rust userspace.
- Reuse of the existing detector, persistence tracker, network-intelligence
  tracker, health/doctor model, delivery loop, and shipped BPF object.
- Source-level, process-level, and test-level verification.
- Authoritative research with URL, title, section, access date, and conclusion.

### Out of scope / stopped gates

- Kernel Qualification: `DEFERRED`.
- Live Production Testing: `DEFERRED`.
- Production Readiness: `NOT GRANTED`.
- Automatic Enforcement Expansion: `NOT AUTHORIZED`.
- Licensing changes: none.
- Rebuild or replacement of the shipped BPF object: none.
- New detector, correlation engine, or parallel runtime: none.

The project remains `PUBLIC ALPHA — EXPERIMENTAL — NOT PRODUCTION QUALIFIED`.

## 3. Authority, baseline, and source-state preservation

Authoritative repository: `<repo-root>`.
WARDEN source root: `<repo-root>/Warden`.
Branch: `feature/warden-deep-network-intelligence-01`.
Base commit: `dbad50704cf6d60b571edddec9b616ae60ac8e16`.

The historical worktree under `<historical-worktree>/security-audit-skill/...` was not
treated as authoritative and was not overwritten. No worktree, clone, branch
switch, reset, stash, clean, commit, push, merge, tag, release, or deployment
action was performed. All campaign changes remain uncommitted and unstaged.
Owner work present at baseline was preserved, including modified BPF, docs, and
ML-lab files unrelated to this campaign.

Baseline evidence:

- `evidence/foundation_trust_advanced_security/baseline/repository_baseline.txt`
- `evidence/foundation_trust_advanced_security/phase0/full_suite_baseline.log`
- `evidence/foundation_trust_advanced_security/phase0/named_failure_baseline.log`

The baseline suite was green: 701 unit passes, 63 integration passes, 2 ignored,
0 failed. Three historically named failures are classified `UNCONFIRMED`: they
pass in isolation and in the baseline full suite.

## 4. Research method and source authority

Research pages were fetched and saved under
`evidence/foundation_trust_advanced_security/research/`. The ledger at
`research/source_ledger.md` records URL, title, section used, access date, and a
conclusion limited to behavior WARDEN can observe.

Primary authorities included `openat2(2)`, `open(2)`, `rename(2)`,
`capabilities(7)`, `pidfd_open(2)`, `pidfd_send_signal(2)`, Linux BPF/ring-buffer
and perf-security documentation, fs-verity and IMA documentation, systemd.service
documentation, libbpf upstream, MITRE T1685, and MITRE DET0497.

`https://docs.kernel.org/admin-guide/capabilities.html` returned HTTP 404. The
man7 `capabilities(7)` page was used as the fallback and is recorded as such. Two
additional 404 artifacts are retained for chain-of-custody only and contribute
no conclusion.

No source was used to claim kernel, live, production, or enforcement
qualification. Research conclusions were mapped only to descriptor-relative I/O,
per-hook state, PID identity, telemetry honesty, service gating, and
self-visibility semantics.

## 5. Phase map and verdicts

| Phase | Area | Verdict |
|---|---|---|
| 0 | Baseline and authority boundary | COMPLETE |
| 1 | Trusted file I/O and policy file integrity | COMPLETE |
| 2 | Hook attachment state and rollback | LIMITED |
| 3 | Telemetry measurement and loss accounting | LIMITED |
| 4 | Anti-tamper visibility ledger | COMPLETE |
| 5 | Detection consolidation | COMPLETE |
| 6 | Cross-domain correlation and PID reuse | LIMITED |
| 7 | Runtime hardening and audit-path integrity | LIMITED |
| 8 | Validation, evidence, and owner handover | COMPLETE |

`LIMITED` verdicts reflect deferred kernel/live qualification, unmeasured
pipeline stages, or identity that remains unresolved when the kernel did not
supply a start time. They do not indicate a failing test.

Per-phase evidence is in
`evidence/foundation_trust_advanced_security/phases/phase_0_summary.md` through
`phase_8_summary.md`.

## 6. Trusted file I/O design

Phase 1 added `src/secure_fs.rs`. It resolves a parent directory once, holds its
descriptor, opens the final component with `O_NOFOLLOW`, prefers `openat2()` with
`RESOLVE_NO_MAGICLINKS`, and falls back to descriptor-relative `openat()` when
the kernel does not support the newer call. Metadata is read from the opened
file, not from a second path lookup.

Policies:

- `config()` — strict owner, regular-file, and mode checks for policy.
- `spool()` — strict checks with descriptor repair to `0600`.
- `audit()` — same inode validation, reports loose mode as a diagnostic.
- `evidence()` — test-only strict policy.

`Config::load`, validator reads, config migration/rollback writes, and spool
open/rewrite now use these descriptors.

## 7. Descriptor semantics and TOCTOU boundary

The design bounds, but does not eliminate, every trust decision to one opened
inode. A final-component symlink is refused by `O_NOFOLLOW`. An attacker cannot
swap the validated inode between validation and read because both happen on the
same descriptor. Publication uses an exclusive unpredictable temporary inode,
descriptor `fchmod`, `renameat` against the held directory descriptor, and
file/directory `fsync`.

This is not fs-verity, IMA, EVM, or boot-chain verification. Symlinked parent
directories remain permitted where distribution layouts require them; the
no-symlinks guarantee applies to the final component.

## 8. Hook attachment lifecycle

Phase 2 replaced the single LSM boolean with per-program `LsmHookState` and a
four-slot `NetworkHookCoverage`. Each LSM program records `Attaching`,
`Attached`, `Failed`, or `Unknown`. The four optional probe halves record their
own state:

- `connect_start` / `connect_result` on `__inet_stream_connect`;
- `accept_start` / `accept_flow` on `inet_accept`.

`main.rs` prints each state at DEBUG and publishes real claims into telemetry.
Load-time attachment is a fact about the loaded object; it is not continuous
attestation.

## 9. Partial attachment rollback and degradation

If the BPF-LSM set is incomplete, confirmed links are rolled back so WARDEN does
not present partial in-kernel enforcement as complete. If an optional network
probe cannot attach, only that half or pair degrades; core process and
credential sensors keep running. A warning names the program and target.

The ABI tests were reconciled with this design. They now assert both halves in
the optional table and require the `attach_one_kprobe` degradation seam. The
two-half invariant is preserved: neither a dial verdict nor an accepted flow can
be produced by one half alone.

## 10. Telemetry measurement vocabulary

`MeasurementStatus` distinguishes `Verified`, `Unknown`, and `Unsupported`.
`UNKNOWN` is never converted to `HEALTHY`. A missing counter is `None`, not zero.
A measured positive loss value degrades the state.

`TelemetryReport::live` accepts measured counters, ring-loss state, delivery
loss, declared blind spots, and additional real coverage claims. Loader
attachment facts and `live_hook_reattach_check = UNKNOWN` join the same state
reduction. A quiet ring alone cannot produce a clean bill of health.

## 11. Pipeline counters and delta semantics

`PipelineCounters::measured` fills only counters that exist: decode rejection,
spool failure, and quarantine. Enrichment, queue-full, and replay failure remain
`None`. The main loop reports window deltas for those counters and ring drops,
with lifetime totals kept separately. A past failure is not re-reported as a
current failure every tick.

`DeliveryStats::spool_failed` makes durable-storage failure distinct from remote
delivery failure. A finding accepted by userspace but not written to disk is a
different claim from one never accepted by Sentinel.

## 12. Sensor claims and UNKNOWN reduction

The state reduction now receives:

- `lsm_hook_attachment` — verified load-time fact;
- `network_hook_attachment` — verified pair completeness;
- `tamper_shaped_observation` — verified observation fact;
- `live_hook_reattach_check` — UNKNOWN by design;
- ring and pipeline counters with their own statuses.

No claim is inferred from silence. No UNKNOWN claim is dropped to make the
rendered state look cleaner.

## 13. Anti-tamper visibility ledger

`Detector::VisibilityLedger` counts tamper-shaped events at the single judge
dispatch point, before exemptions. It separately counts findings emitted from
those events. The periodic telemetry line reports both counts and states that
an exemption is a verdict, never an erased observation.

This closes the gap between "no finding" and "no event". It does not add a rule,
change severity, or claim live kernel tripwire completeness.

## 14. Consolidated detection seam

`Detector::judge_and_drain` is the only event-to-finding seam. Its fixed order is
primary judge, persistence lifecycle drain, network-intelligence drain. The
event loop uses this one call, eliminating early-continue and duplicate-response
paths. The equivalence test compares the seam against the three previous call
sites and requires identical findings.

## 15. Cross-domain correlation and PID reuse

Persistence `ActorRecord` and `Observation` carry `starttime: Option<u64>`.
Where the kernel supplied a start time, identity is `(pid, starttime)`. Two
measured but different start times for the same pid create separate actors, so
a recycled pid cannot inherit earlier lifecycle evidence. Missing start time is
reported as unresolved, not guessed or normalized to zero.

No cross-event claim is strengthened by this change; it only removes a known
false join.

## 16. Bounded state, TTL, and concurrency safety

No unbounded structure was added. Campaign state consists of two saturating
counters, fixed per-hook enums, and one optional `u64` field per actor or
observation. Existing TTL/deadline tracking, artifact caps, and eviction
accounting remain authoritative.

`Cell` counters are used only in the single-threaded event loop. Descriptor-held
operations avoid parent re-resolution races. No new shared engine or runtime was
introduced. All new state is process-local and recreated at startup; nothing
persists across a reboot, so stale correlation cannot be inherited across boots.

## 17. Runtime hardening and config boundary

Phase 7 hardened the audit path and fixture boundaries. The validator reads the
same descriptor the daemon would trust and reports unsafe modes instead of
silently accepting them. Migration and rollback clamp inherited loose modes to
`0600` and refuse to republish unsafe modes. Process-level `--check` fixtures now
create a private `0700` directory and `0600` config.

Service/capability declarations were reviewed but not re-qualified. No reload
race, privileged transition, or production rollout was performed.

## 18. Sensor capability matrix summary

See `WARDEN_SENSOR_CAPABILITY_MATRIX.md`. It records core sensors, per-hook
state, the two network pairs, visibility reconciliation, and declared gaps. The
matrix explicitly separates loaded, attached, collected, detected, durable, and
verified states.

## 19. Telemetry pipeline accounting summary

See `WARDEN_TELEMETRY_PIPELINE_ACCOUNTING.md`. It defines each stage counter,
window semantics, loss meaning, delta discipline, and the reduction rules that
prevent UNKNOWN from becoming HEALTHY.

## 20. Detection coverage reconciliation summary

See `WARDEN_DETECTION_COVERAGE_RECONCILIATION.md`. It confirms one judge, one
finding stream, reuse of existing bounded trackers, tamper observation
reconciliation, PID-reuse-safe identity, and the relevance-only MITRE mapping.
No new detector or correlation engine exists.

## 21. Privacy and metadata-only invariant

Telemetry and findings remain metadata-only. No full payload, credential,
environment block, file content, or config body is logged by the new paths.
Tests assert that serialized wire forms do not contain `api_key`, `X-API-Key`,
`secret`, or `token`. Redaction behavior in health/doctor output is preserved.

## 22. Verification method

Verification used offline locked Cargo commands from the authoritative source
tree. Focused filters exercised each phase; strict clippy and formatting were
run over all targets; the full suite was run last. Because `/home` reached 100%
capacity, only Cargo's generated incremental cache was moved to `/tmp` and
symlinked back. The full suite ran in the normal target tree so path-derived
fixtures stayed valid. No source, evidence, or target directory was deleted.

## 23. Focused validation results

| Phase | Filter / area | Result |
|---|---|---|
| 1 | `secure_fs::tests config::tests config_load deliver::tests` | 97 passed, 0 failed |
| 1 | `secure_fs::tests` | 5 passed, 0 failed |
| 2 | `loader::tests` | 9 passed, 0 failed |
| 3 | `telemetry::tests` | 15 passed, 0 failed |
| 3 | `telemetry::tests loader::tests secure_fs::tests` | 29 passed, 0 failed |
| 4 | silent-but-observed tamper test | 1 passed, 0 failed |
| 5 | consolidated drain equivalence test | 1 passed, 0 failed |
| 6 | `persistence::tests` | 10 passed, 0 failed |
| 7 | `secure_fs::tests config_engine::tests persistence::tests detect::tests` | 202 passed, 0 failed |

Logs are in `evidence/foundation_trust_advanced_security/phase*/`.

## 24. Static validation and full-suite results

| Check | Result | Evidence |
|---|---|---|
| `cargo fmt --all -- --check` | exit 0 | `tests/fmt_check_final.log` |
| `cargo clippy --offline --locked --all-targets -- -D warnings` | exit 0 | `tests/clippy_strict_final.log` |
| `cargo test --offline --locked` | exit 0; 783 passed, 0 failed, 2 ignored | `tests/full_suite_final.log`, `tests/full_suite_summary.txt` |

The only non-source stderr line is Cargo's pre-existing `unused config key
net.timeout` notice from the user's Cargo configuration.

## 25. Failure attribution and reconciliation

Four test groups required reconciliation during final validation:

1. `accept_flow_abi.rs` expected literal `prog.attach("inet_accept", 0)?;` calls
   that Phase 2 replaced with the optional attach table. The assertion now pins
   both table entries and the degrading seam.
2. `connect_outcome_abi.rs` had the same issue for `__inet_stream_connect`. The
   assertion now pins both pairs with whitespace-normalized matching and keeps
   the two-half invariant.
3. `uplink_identity_gate.rs` wrote configs directly into world-writable `/tmp`,
   which the new trusted loader correctly refused. The fixture now uses a
   private directory and owner-only config.
4. A scratch `/tmp` Cargo target made path-derived detector tests fail because
   the test binary's own path was under `/tmp`. The authoritative suite was
   rerun in the normal target tree and passed.

No failure was resolved by weakening a security assertion, disabling a test, or
changing a product default.

## 26. Security review and abuse cases

See `reviews/security_review.md`. Reviewed cases include symlink swap, unsafe
legacy config, hidden optional probe symbol, partial LSM attach, benign tamper
exemption, PID recycling, silent pipeline loss, secret leakage, unbounded state,
and duplicate engines. No new high-risk abuse path was introduced; several known
silent-failure paths were closed.

## 27. Limitations, deferred gates, and unsupported claims

See `limitations/limitations_and_deferred_gates.md`.

Standing status:

- Kernel Qualification: `DEFERRED`.
- Live Production Testing: `DEFERRED`.
- Production Readiness: `NOT GRANTED`.
- Automatic Enforcement Expansion: `NOT AUTHORIZED`.

Unsupported claims explicitly avoided: kernel-qualified, live-validated,
production-ready, content-inspecting, IMA/fs-verity-authenticated, and
continuously re-attested. Several telemetry stages remain UNKNOWN. Start time is
not invented when missing. A journal-only signal is not called a platform
finding.

## 28. Evidence bundle, file ledger, and owner handover

Evidence root: `Warden/evidence/foundation_trust_advanced_security/`.

Contents:

- `baseline/repository_baseline.txt` and `baseline/changed_file_inventory.md`;
- `phase0/` through `phase8/` summaries and targeted logs;
- `tests/` focused, static-validation, and final full-suite logs;
- `static_validation/static_validation.md`;
- `reviews/security_review.md`;
- `limitations/limitations_and_deferred_gates.md`;
- `research/` fetched pages and `research/source_ledger.md`;
- final `SHA-256SUMS` and `tests/hash_verification.log`.

The final `sha256sum -c SHA-256SUMS` run verified **51 files**, with **0 FAILED**
and **0 WARNING** lines; `tests/hash_verification.log` records the successful
verification output.

Supporting documents:

- `WARDEN_TRUST_AND_VISIBILITY_ARCHITECTURE.md`
- `WARDEN_SENSOR_CAPABILITY_MATRIX.md`
- `WARDEN_TELEMETRY_PIPELINE_ACCOUNTING.md`
- `WARDEN_RUNTIME_HARDENING_ASSESSMENT.md`
- `WARDEN_DETECTION_COVERAGE_RECONCILIATION.md`

Owner review boundary: all changes are uncommitted in the authoritative tree.
The next owner action is review and an explicit decision on the deferred gates.
This campaign does not authorize enforcement expansion, production rollout,
licensing changes, or a change to the alpha status.

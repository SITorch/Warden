# WARDEN Advanced Persistence Detection — Final Owner Report

- Mission: Advanced Persistence Detection for the WARDEN Linux host security agent.
- Report timestamp: `2026-11-28` (verification window `15:41:19+03:30` →
  `15:50:02+03:30`).
- Canonical root: `<repo-root>`.
- Baseline HEAD: `dbad50704cf6d60b571edddec9b616ae60ac8e16`.
- Work branch created for this mission:
  `feature/warden-persistence-detection` (same HEAD). At verification time the
  working tree was checked out on `warden/privilege-credential-detection-01`
  (same HEAD) because of concurrent owner activity. No branch switch was forced
  by this work.
- Evidence bundle: `Warden/evidence/persistence/`.
- Verification log: `Warden/evidence/persistence/verification_log.txt`.

## 1. Executive summary and verdict

WARDEN now distinguishes an **artifact change** from **activation** and
**execution**. The previous persistence rule answered only "a file appeared in
a boot/login-survival directory". The new bounded tracker can additionally say
that a second artifact wired the first into activation, that an activation
daemon ran inside a correlation window, and that the tracked artifact path was
executed. Each statement is emitted as its own lifecycle stage with the full
chain retained.

The implementation is detection-only. It adds no cleanup, blocking, process
termination, service/account/config repair, PAM/SSH/systemd/bootloader change,
or kernel-module loading. It never reads file contents, `/etc/shadow`,
`/etc/gshadow`, private keys, raw `authorized_keys` lines, PAM input, full
environments, argv, or raw config/script bodies.

The persistence-owned gates are green: format, compile, targeted lifecycle
tests, and non-strict clippy. The full `cargo test` suite is **not green** in
this working tree because concurrent owner work added new credential event
kinds without completing their ABI counters and fixtures. Those five failures
are elsewhere (`events.rs`, `health.rs`, `loader.rs`) and are documented rather
than silently patched.

**Feature verdict: `IMPLEMENTED_AND_TARGETED_TESTED`.**
**Mission verdict: `COMPLETED_WITH_LIMITATIONS`.**
**Release classification: `OWNER_REVIEW_REQUIRED` / `NOT_RELEASED`.**
**Coverage classification: `PARTIALLY_BLIND` by declared design, not
`PRODUCTION_READY` and not `FULL_LINUX_PERSISTENCE_COVERAGE`.**

## 2. Mission scope and non-goals

In scope:

- a small, bounded lifecycle correlation engine inside the existing WARDEN
  Rust process;
- a new finding family that reuses the existing `Finding`, judge, enrich,
  bridge and enqueue path;
- classification of normalized kernel-supplied paths and event shapes only;
- source-grounded statements about what each mechanism actually supports;
- tests, evidence and an owner-facing report.

Out of scope by explicit owner constraint:

- remediation of any kind;
- a second telemetry engine, second detection runtime, second config parser,
  graph DB, event store, unbounded cache or large database;
- new BPF programs, polling loops, file walkers, or content parsers;
- symlink-target extraction, rename-into-path attribution, config/script body
  parsing, arbitrary loader/user-site hooks, in-memory-only persistence,
  Windows/macOS mechanisms, or exhaustive Linux persistence coverage.

## 3. Preservation, branch and baseline

- The canonical root stayed `<repo-root>`.
- Starting HEAD was and remains `dbad50704cf6d60b571edddec9b616ae60ac8e16`.
- `feature/warden-persistence-detection` was created at that HEAD; it was not
  committed, pushed, merged, deleted or rewritten.
- No `git reset --hard`, `git clean -fd`, destructive checkout, rebase, tag,
  release or publish was used.
- Owner work was preserved, including concurrent changes to
  `Warden/bpf/warden.bpf.c`, `Warden/bpf/warden.bpf.o`, `Warden/bpf/warden.h`,
  `Warden/bpf/.built-from`, `Warden/src/events.rs`,
  `Warden/src/net_snap.rs`, and many `ml_lab/experiments/snie_*` paths.
- The verification log captured identical SHA-256 hashes of the five
  persistence-owned source files before and after verification, so no test run
  or tool altered the implementation.

## 4. Source and authority method

External doctrine was used only to justify **why a path shape matters**. Local
code and tests are the authority for **what Warden actually detects**.

- External: MITRE ATT&CK, upstream systemd manual, CPython docs, cronie manual,
  Linux kernel BPF-LSM docs.
- Internal: `bpf/warden.bpf.c`, `bpf/warden.h`, `src/events.rs`,
  `src/config.rs`, existing security docs.
- Full ledger with date, version and authority:
  `evidence/persistence/source_ledger.txt`.

No source was treated as proof of Warden coverage. For example, MITRE describes
systemd generators and symlink enablement; Warden classifies generator paths
but does **not** resolve symlink targets. That boundary is stated explicitly in
the coverage matrix and in telemetry.

## 5. Existing architecture reused

The new logic is a correlation module inside the existing detector, not a
parallel agent.

```text
kernel ring buffer
   │  existing WARDEN_EXEC / WARDEN_SERVICE / WARDEN_FILE records
   ▼
existing Event decode + Detector::enrich
   │
   ├── existing judge() ────────────────► existing endpoint:* findings
   │
   └── observe_persistence() ──────────► bounded PersistenceTracker
                                             │
                                             ▼
                                      drain_persistence()
                                             │
                                             ▼
                                      endpoint:persistence_chain
```

Relevant existing sensors (current line numbers in the owner-modified tree):

- `bpf/warden.bpf.c:1688` — `kprobe/security_inode_create`, emits
  `WARDEN_SERVICE`.
- `bpf/warden.bpf.c:1608` — `kprobe/security_inode_rename`.
- `bpf/warden.bpf.c:1639` — `kprobe/security_inode_unlink`.
- `src/events.rs:968` — `service_path` rebuilds leaf + up to three ancestors.
- `src/config.rs:832` and `:2107` — `ServiceRules.persistence_dirs` and
  `default_persistence_dirs()`.

No new hook was added. The tracker consumes the decoded events that already
cross this boundary.

## 6. New module boundary

`Warden/src/persistence.rs` is the single new module. It contains:

- `Mechanism` and `ArtifactRole` classifiers (`:64-133`);
- `LifecycleStage` (`:137-168`);
- `EvidenceRecord`, `ActorRecord`, `PersistenceEvent`, `Observation`
  (`:192-254`);
- `classify_artifact` (`:315`);
- package provenance helpers (`:555-590`);
- `PersistenceTracker` and its bounded maps/queues (`:592-978`).

It deliberately does not know about severity enums, response policy, bridge
serialization, config files, or kernel loading. `Detector` performs that
translation.

## 7. Inputs and event-to-stage flow

```text
service inode_create                     exec of activation daemon
(WARDEN_SERVICE)                         (WARDEN_EXEC)
        │                                       │
        ▼                                       ▼
classify_artifact(path)                  activation_daemon(target/exe)
        │                                       │
        ▼                                       ▼
Created ─── enablement link/drop-in ───► ActivationObserved
   │              │                              │
   │              ▼                              ▼
   │      ActivationConfigured           exec target ends with /
   │                                     contains tracked artifact path
   │                                              │
   ▼                                              ▼
Registered                                  ExecutionObserved

file rename/unlink with a unique tracked leaf
        │
        ├── rename/modify ──► Modified
        └── unlink ─────────► Disabled
```

The precise input selection is `Detector::observe_persistence`
(`src/detect.rs:911-955`):

- `Kind::Service` → `"service"`, operation from `ServiceOp`, path from
  `e.filename`;
- `Kind::File` → `"file"` only when `has_leaf_candidate(basename(...))` matches;
  otherwise it returns before enrichment;
- `Kind::Exec` → `"exec"`, target in `peer_path`;
- every other kind returns immediately.

## 8. Path classification

`classify_artifact` (`src/persistence.rs:315-510`) normalizes the path, lowers
it, and matches path shape in specificity order:

- systemd `.wants/` / `.requires/` enablement links;
- systemd `.service.d/` drop-ins;
- systemd unit directories;
- systemd generator paths;
- cron directories;
- `init.d` and `rc.local`;
- XDG autostart;
- shell profiles;
- sudoers;
- `ld.so.conf.d` / `ld.so.preload`;
- PAM stacks;
- `sshd_config` / `sshd_config.d`;
- `authorized_keys`;
- `.git/hooks/`;
- Python `.pth`, `sitecustomize.py`, `usercustomize.py`.

The classifier returns `matched_rule` and a static `rationale`; both become
metadata in the finding. It never returns file content or a raw line.

## 9. Lifecycle state machine

```text
Created < Modified < Registered < ActivationConfigured
        < ActivationObserved < ExecutionObserved < Disabled
```

The enum derives `Ord`, so "reached at least this stage" is one comparison
(`src/persistence.rs:135-154`). Repeated observations are still recorded as
evidence, but the same stage is emitted once per artifact
(`reported_stages`, `:726-771`). This prevents a noisy host from turning the
finding into a flood.

## 10. Create and registration semantics

`upsert` (`:802-836`) creates or reuses an artifact keyed by
`mechanism|normalized_path`. It always emits `Created`. It emits `Registered`
only when the path itself is consulted by a loader/login process
(`registered_on_create = true`).

A plain unit definition in `systemd/system` is intentionally **not**
`Registered`: a file in a load directory is an artifact, not proof that the
unit was enabled. By contrast, a cron file, `.wants/` link, drop-in, generator,
`authorized_keys` path, or `ld.so.preload` is treated as registered on create
because presence alone changes later boot/login behaviour.

## 11. Enablement wiring

`observe_create` (`:838-866`) handles `EnablementLink` and `DropIn` roles. It
finds previously tracked artifacts of the same mechanism whose leaf matches
the link/drop-in target using `enablement_targets` (`:512-531`).

For `foo.service.d/override.conf`, the parent directory suffix `.d` is
stripped and compared with `foo.service`. No symlink is opened and no target
string is extracted from a link body. The evidence field records
`wired_by:<leaf>` only.

The chain test proves the full sequence:

1. `/etc/systemd/system/evil.service` → `Created`;
2. `.../multi-user.target.wants/evil.service` → `ActivationConfigured`;
3. `/usr/lib/systemd/systemd` exec → `ActivationObserved`;
4. `/etc/systemd/system/evil.service` exec → `ExecutionObserved`.

## 12. Activation-daemon correlation

`activation_daemon` (`:536-553`) names executed paths, not `comm`, because
`comm` is attacker-rewritable. Recognized basenames are `systemd`, `cron`,
`crond`, `anacron`, `sshd` and `login`, restricted to system prefixes
(`/usr/`, `/sbin/`, `/lib/`, `/etc/`).

`observe_exec` (`:904-965`) advances artifacts that were already `Registered`
and still inside the activation deadline. This is a correlation hint, not an
allowlist and not a denial decision. It does not claim that the daemon read the
artifact; it claims only that a plausible activator ran in the window.

## 13. Execution correlation

An exec target is matched against a tracked artifact when the normalized target
ends with, or contains, the normalized artifact path (`:908-922`). The match is
advanced to `ExecutionObserved` when either the execution deadline is active or
the artifact already reached `Registered`.

This is deliberately conservative about identity but not exhaustive: a payload
launched by cron through a shell command line is not attributed unless its
`execve` target itself matches the tracked artifact path. The finding says
`exec_target_match` as evidence detail.

## 14. Modification and disable correlation

`observe_file` (`:868-902`) uses only the leaf supplied by the existing rename
and unlink sensors. It collects candidate artifacts whose basename matches.

- zero or more than one candidate ⇒ no claim;
- exactly one candidate and operation `unlink` ⇒ `Disabled`;
- exactly one candidate otherwise ⇒ `Modified`.

A stage is emitted only when the artifact already reached at least
`Registered`; otherwise the observation is retained as evidence but not
promoted. `detail` is `leaf_only`, so the operator can see the limitation.

This is not content-modification detection. Overwriting an existing
`~/.bashrc`, unit, or `authorized_keys` without a rename/unlink event remains
outside the sensor set.

## 15. Severity, confidence and chain retention

`emit` (`:726-771`) derives severity from path sensitivity and stage:

- High-sensitivity paths emit Critical at every stage.
- Medium paths emit Medium for creation/wiring, High for activation, Critical
  for execution.
- Low paths emit Low, except Critical is not assigned; execution is High.

`confidence` is a static word carried per transition: `high` for create and
execution-target match, `medium` for registration, wiring, activation and
leaf-only operations. The `chain` array preserves earlier stages so a later
finding never loses the create → wire → activate history.

## 16. Package provenance

`is_package_manager` (`:565-582`) matches executable basenames for common
package tools. `low_sensitivity_package_path` (`:557-563`) matches low-risk
system package locations such as `/usr/lib/systemd/system/` and
`/lib/systemd/system/`.

`package_write_is_low_risk` (`:588-590`) is the only provenance-aware
adjustment. In `judge_service` (`src/detect.rs:2176-2209`), it reduces a
Critical finding to Medium **only** for that narrow combination. It never
silences a path, never trust a forgeable filename fragment, and gives no
reduction for `/etc` writes or non-package actors. `severity_reason` records
`system_package_manager_provenance` versus `configured_severity`.

## 17. Bounded state and loss semantics

Constants (`src/persistence.rs:40-58`):

| Limit | Value |
| --- | --- |
| `MAX_ARTIFACTS` | 512 |
| `MAX_EVIDENCE` | 16 per artifact |
| `MAX_ACTORS` | 8 per artifact |
| `MAX_PENDING` | 32 findings |
| `ARTIFACT_TTL_NS` | 24 h |
| `ACTIVATION_WINDOW_NS` | 300 s |
| `EXECUTION_WINDOW_NS` | 900 s |

`prune` (`:656-659`) removes stale artifacts before new observations. The
monotonic `clock_ns` clamp (`:648-654`) prevents replayed old records from
extending a window. `evict_if_full` (`:661-675`) removes the least recently
updated artifact and increments `evicted_artifacts`. `push_event` (`:677-687`)
drops the oldest pending finding on overflow and increments
`dropped_findings`; counters are stamped after the drop so the emitted finding
reports the exact queue state that carries it.

## 18. Privacy design

The module never opens a file. `normalize_path` only cuts at NUL, replaces
control characters with `?`, and collapses `//`. Stored fields are normalized
path, timestamps, source label, operation label, pid/uid/comm/exe/cgroup,
stage, mechanism, role, confidence, rule name and rationale.

`Detector::persistence_finding` (`src/detect.rs:969-1017`) sets
`process.cmdline = None`, `target_pid = None`, and `wants_kill = false`.
The serialization test (`src/persistence.rs:1204-1220`) asserts that an
`authorized_keys` finding contains the mechanism/role/path metadata but does
not contain `ssh-rsa`, `cmdline`, or `PASSWORD`.

Full invariant list: `evidence/persistence/privacy_invariants.txt`.

## 19. Detection-only response semantics

There is no remediation path from this work:

- `FindingType::PersistenceChain` is a report-only family.
- `wants_kill` is always false.
- No cleanup, quarantine, file repair, service disable, account change, PAM or
  SSH edit, systemd/bootloader modification, or module load is present.
- Package provenance changes severity only; it does not arm a responder.

Killing the writer cannot un-plant an artifact. Removal remains an operator's
off-box decision.

## 20. Detector and event-loop integration

```text
src/main.rs:1732-1740
  let mut findings = Vec::with_capacity(2);
  if let Some(f) = detector.judge(&event) { findings.push(f); }
  findings.extend(detector.drain_persistence());
  for finding in findings { stats.findings += 1; responder.act(...); ... }
```

Important integration facts:

- `mod persistence;` — `src/main.rs:34`.
- `Detector.persistence: RefCell<PersistenceTracker>` — `src/detect.rs:299`,
  initialized at `:562`.
- `judge()` always calls `observe_persistence(e)` — `:895-900` — including for
  events the ordinary judges intentionally ignore.
- New kind compatibility: explicit no-op `Kind::CredState | Kind::CredAttempt`
  arm at `:889-893` preserves concurrent owner ABI work without silently
  misclassifying it.
- `FindingType::PersistenceChain` and its stable string
  `endpoint:persistence_chain` — `:80-83`, `:102`.
- `drain_persistence` is unconditional in the event loop, so an early
  `continue` cannot strand a chain advance.
- `persistence_match` and `has_path_prefix` were made `pub(crate)` for reuse;
  no duplicate matcher was introduced.

## 21. Telemetry honesty

`src/telemetry.rs:373-390` adds the unsupported claim
`full_linux_persistence_coverage` and a declared blind spot naming:

- bounded path-shape lifecycle only;
- no content parsing;
- no symlink enablement;
- no rename-into-path installs;
- no exhaustive boot/login coverage.

This keeps the live state `PARTIALLY_BLIND`. A quiet tracker is not a clean
host. The finding detail also carries `truncated_path_ladder` when the
four-cell kernel ladder cannot be assumed to be a full absolute path.

## 22. Verification

Commands were run from `<repo-root>/Warden` and captured in
`evidence/persistence/verification_log.txt`.

| Command | Exit | Result |
| --- | --- | --- |
| `cargo fmt --check` | 0 | Clean; only the pre-existing unused `net.timeout` config warning |
| `cargo check --bin warden` | 0 | Compiles; 25 warnings from concurrent owner `events.rs` work |
| `cargo test --bin warden -- persistence::tests detect::tests::the_lifecycle_finding detect::tests::executing_a_registered detect::tests::a_non_persistence` | 0 | `12 passed; 0 failed; 0 ignored; 659 filtered out` |
| `cargo test` | 101 | `665 passed; 5 failed; 1 ignored` — failures listed in §23 |
| `cargo clippy --all-targets` | 0 | Compiles with 25 owner-work warnings |
| `cargo clippy --all-targets -- -D warnings` | 101 | 25 errors, all in concurrent owner `events.rs` fields/constants |

Persistence-owned tests passing:

- `persistence::tests::classifier_recognizes_specific_load_paths_but_not_ordinary_files`
- `persistence::tests::a_unit_is_created_then_wired_then_activated_then_executed`
- `persistence::tests::an_unrelated_exec_does_not_advance_the_chain`
- `persistence::tests::an_ambiguous_leaf_is_not_attributed`
- `persistence::tests::package_provenance_downgrades_only_low_sensitivity_packaged_paths`
- `persistence::tests::artifacts_and_pending_findings_are_bounded_and_loss_is_reported`
- `persistence::tests::expired_artifacts_are_pruned_before_new_observations`
- `persistence::tests::serialized_findings_carry_metadata_only`
- `persistence::tests::a_path_ladder_suffix_is_marked_as_truncated`
- `detect::tests::the_lifecycle_finding_is_distinct_from_the_artifact_create_finding`
- `detect::tests::executing_a_registered_artifact_advances_the_chain`
- `detect::tests::a_non_persistence_create_produces_no_lifecycle_finding`

## 23. Full-suite failures and attribution

The five `cargo test` failures are not caused by the persistence module:

1. `events::tests::a_decodable_record_keeps_every_scalar_and_folds_exactly_as_documented`
   — fixture expects 14 kinds; owner work made `Kind::ALL` report 16 entries
   including `CredState` and `CredAttempt`.
2. `health::tests::the_build_line_names_the_digest_it_actually_has_and_its_limit`
   — expected digest still names the older 1,243,776-byte eBPF object while
   the owner-modified object is larger.
3. `loader::tests::every_decodable_kind_has_a_counter_slot`
   — `CredAttempt (16)` has no counter slot; `KIND_SLOTS = 16`.
4. `loader::tests::the_unused_slot_is_never_reported_as_a_sensor`
   — index out of bounds `len 16`, `index 16`.
5. `loader::tests::the_worst_dropping_sensor_is_named`
   — same index out of bounds.

Strict clippy failures are likewise all from the new credential telemetry
fields/constants in `events.rs` (dead code and one unnecessary `mut`). None of
the strict errors points to `persistence.rs`, the persistence integration in
`detect.rs`, the main drain, or the telemetry claim.

These failures were left for the owner to finish rather than patched here,
because patching them would alter concurrent owner work outside this mission.

## 24. Research findings and source ledger

Key sources fetched and checked on 2026-11-28:

| Source | Version / date | Supports |
| --- | --- | --- |
| MITRE T1543.002 Systemd Service | v1.6, modified 12 May 2026 | systemd units, generators, symlinks, drop-ins |
| MITRE T1053.003 Cron | v1.3, modified 24 Oct 2025 | cron schedule files and later execution |
| MITRE T1098.004 SSH Authorized Keys | v1.4, modified 12 May 2026 | `authorized_keys` persistence without reading keys |
| MITRE T1556.003 PAM | v3.0, modified 12 May 2026 | PAM config/module persistence without reading PAM input |
| MITRE T1574.006 Dynamic Linker Hijacking | v3.0, modified 03 Nov 2026 | `ld.so.preload` / linker persistence |
| MITRE T1546.018 Python Startup Hooks | v1.0, modified 21 Oct 2025 | `.pth`, `sitecustomize.py`, `usercustomize.py` |
| `systemd.unit(5)` | systemd 262, latest docs | load paths, `.wants/`, `.requires/`, `.d/`, precedence |
| Python `site` docs | Python 3.15.2, updated 28 Nov 2026 | `.pth`, customize hooks, new `.start` hooks |
| `crontab(5)` | cronie, page obtained 3 Aug 2026 | `/etc/crontab`, `/etc/cron.d`, `@reboot` |
| Linux `LSM BPF Programs` | kernel docs 7.4.0-rc4 | privileged eBPF attachment to LSM hooks |

The Python 3.15 `name.start` entry-point mechanism is documented but not
classified by this build; that gap is explicit. Full ledger:
`evidence/persistence/source_ledger.txt`.

## 25. Coverage matrix and gaps

Full matrix: `evidence/persistence/coverage_matrix.txt`. Summary:

- **Observed:** creation of known artifact paths; leaf-only wiring/drop-in
  correlation; activation-daemon exec; execution target match; bounded
  modification/disable correlation for unique leaves.
- **Partial:** systemd units, generators, cron, init scripts, XDG autostart,
  git hooks, Python site hooks, package provenance, truncated ladders.
- **Not observed:** file-content changes, symlink-target extraction,
  rename-into-path installs, arbitrary loader/user-site hooks, `.start` hooks,
  in-memory-only persistence, Windows/macOS mechanisms, exhaustive Linux
  boot/login coverage.

Documentation was updated to avoid overclaiming:

- `Warden/README.md` now calls the feature "creation / bounded lifecycle"
  partial and keeps content modification explicitly unsupported.
- `Warden/docs/security/warden_coverage_matrix.md` gained §11 with the same
  boundary and a pointer to this report.

## 26. Security review and abuse cases

- **Leaf ambiguity:** two tracked artifacts with the same basename produce no
  file-op attribution (`an_ambiguous_leaf_is_not_attributed`).
- **Unrelated exec:** a non-matching exec produces no chain advance.
- **Replayed timestamps:** the monotonic clock clamp shortens, never extends,
  correlation windows.
- **Queue flooding:** the oldest pending finding is dropped and counted; the
  next emitted finding names the loss.
- **Map flooding:** least-recently-updated artifacts are evicted and counted.
- **Spoofed actor names:** activation correlation uses executable path, not
  `comm`; package provenance uses executable path, not filename fragments.
- **Content exfiltration:** no content field exists in any serialized event.
- **Response abuse:** `wants_kill` is false, so the existing responder cannot
  turn a persistence finding into a kill.

## 27. 25-point owner report

| # | Check | State |
| --- | --- | --- |
| 1 | Detection-only, no remediation | PASS |
| 2 | No termination or responder arming | PASS — `wants_kill: false` |
| 3 | No cleanup, blocking, or config repair | PASS |
| 4 | No PAM/SSH/systemd/bootloader modification | PASS |
| 5 | No kernel module loading | PASS |
| 6 | No `/etc/shadow` / `/etc/gshadow` read | PASS |
| 7 | No private key or raw `authorized_keys` line read | PASS |
| 8 | No PAM input or environment block read | PASS |
| 9 | No argv or command-line persistence in serialized finding | PASS — `cmdline: None` |
| 10 | No file/script/config content read | PASS |
| 11 | Normalized path metadata only | PASS |
| 12 | Reuses existing decoded events | PASS |
| 13 | No second telemetry engine | PASS |
| 14 | No second detection runtime | PASS |
| 15 | No second config parser | PASS |
| 16 | No new BPF program or poller | PASS |
| 17 | Reuses `Finding` / judge / enrich / bridge path | PASS |
| 18 | Stable new family `endpoint:persistence_chain` | PASS |
| 19 | Artifact vs activation vs execution distinguished | PASS |
| 20 | Bounded state and reported loss | PASS |
| 21 | Narrow provenance downgrade, no global allowlist | PASS |
| 22 | Unsupported full-coverage telemetry claim | PASS |
| 23 | Targeted lifecycle tests green | PASS — 12 tests |
| 24 | Full suite and strict clippy | LIMITATION — unrelated owner failures remain |
| 25 | Owner work preserved; no commit/push/merge/release | PASS |

## 28. Final verdict, handover and stop condition

The advanced persistence work is complete within its declared boundary. It
adds a bounded, privacy-safe lifecycle claim to the existing WARDEN detector
without introducing a competing runtime or any remediation. The evidence
bundle is reproducible and records both the green persistence gates and the
unrelated owner-work failures.

The owner should review:

1. `Warden/src/persistence.rs` as the authoritative implementation;
2. `Warden/evidence/persistence/verification_log.txt` for exact gate output;
3. `Warden/evidence/persistence/coverage_matrix.txt` for claim boundaries;
4. `Warden/evidence/persistence/source_ledger.txt` for research authority;
5. the concurrent `events.rs` / `loader.rs` / `health.rs` failures before any
   release gate is declared green.

Final classification:

- **Feature:** `IMPLEMENTED_AND_TARGETED_TESTED`
- **Mission:** `COMPLETED_WITH_LIMITATIONS`
- **Release:** `OWNER_REVIEW_REQUIRED` / `NOT_RELEASED`
- **Coverage:** `PARTIALLY_BLIND` by declared design

No commit, push, merge, release, tag, remediation, or host change was made.
Work stops here for owner review.

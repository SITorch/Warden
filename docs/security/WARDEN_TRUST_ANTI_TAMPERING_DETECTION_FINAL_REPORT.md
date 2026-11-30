# WARDEN Trust, Anti-Tampering and Detection Expansion — Final Report

Campaign: `WARDEN-TRUST-ANTI-TAMPERING-DETECTION-EXPANSION-01`

This report closes the campaign from the verified ZIP baseline. It consolidates the three mandated workstreams, their phase verdicts, source changes, deterministic verification, evidence identity, limitations and owner gates. It is a source-level and unprivileged-verification report only.

## 1. Executive outcome and final verdict

The campaign completed the authorized source work and offline verification. Trust boundaries were tightened for daemon config loading and integrity observation, spool/quarantine/replay file handling was moved to held parent descriptors, BPF reconciliation gained program, link, link-identity and map dimensions with explicit incomplete/unavailable states, and detection intelligence gained write-intent and persistence-lifecycle cross-domain markers without adding a second subsystem.

No enforcement authority was added. Every new or extended reporting path remains detection-first and report-only; new findings keep `wants_kill = false`. No privileged BPF attach, kernel enforcement test, live Sentinel call, host modification, firewall change, service restart, policy rollback or BPF reattachment was performed.

Final gates remain deliberately closed:

| Gate | Status |
|---|---|
| Production readiness | `NOT GRANTED` |
| Automatic enforcement | `NOT AUTHORIZED` |
| Kernel/live qualification | `NOT_TESTED` |
| Live Sentinel end-to-end validation | `NOT_TESTED` |
| Campaign outcome | `COMPLETED_WITH_LIMITATIONS` |

The limitations are substantive, not administrative: pre-armed writable mappings remain a pre-existing kernel gap, full content-level persistence visibility is unsupported by the current event shape, replay idempotence has documented crash windows, config-engine/heartbeat path seams remain separate, and no live host qualification was performed.

## 2. Campaign directive, scope and non-goals

The campaign executed three workstreams in the mandated order:

1. `WARDEN-TRUST-BOUNDARIES-AND-RECONCILIATION-CLOSURE-03`
2. `WARDEN-ADVANCED-ANTI-TAMPERING-AND-SELF-PROTECTION-02`
3. `WARDEN-DETECTION-COVERAGE-AND-INTELLIGENCE-EXPANSION-03`

In scope: current-source verification, source changes to existing components, deterministic tests, synthetic events, temp directories, fault injection, structural BPF/ABI checks and offline CLI checks.

Explicitly out of scope: killing, containment, process quarantine, deletion, file repair, config rollback, BPF reattachment, policy change, egress expansion, active scanning, packet inspection, TLS/DNS inspection, service restart, privileged runtime experiments, firewall or host modification, and live Sentinel endpoint calls.

No new event kind, BPF program, BPF map, telemetry subsystem, event loop, persistence tracker, network-intelligence tracker, identity store, config engine, finding type or delivery path was introduced. The work reuses existing surfaces and names new meaning only where the existing vocabulary already carried it.

## 3. Baseline authority and source preservation

The authoritative baseline was `Warden/warden.zip`, identified as `warden(20261129-172154).zip`.

| Property | Value |
|---|---|
| Expected SHA-256 | `01ffa05017b3739c0ad654ef036f3fe8e26cd754cf0232108a7ea41e6799c424` |
| Measured SHA-256 | `01ffa05017b3739c0ad654ef036f3fe8e26cd754cf0232108a7ea41e6799c424` |
| Archive hash result | `MATCH` |
| Archive entries reconciled | `717 / 717` |
| Content-different working-tree files | `0` |
| Baseline HEAD at capture | `f8c5eda64546866996cb4a75fd62898d842979f4` |
| Final-capture HEAD | `f74bccef073c77439fd9a19381a4702f9eaf99d8` |
| Branch at final capture | `feature/warden-deep-network-intelligence-01` |

GitHub `main`, older ZIPs, historical reports, worktrees and external copies were treated as non-authoritative context. No historical claim was copied into this campaign without current-source verification.

Baseline inventory measured from the verified source: `29` Rust modules, `54,535` Rust source lines, `13` integration test sources, `4,330` integration test lines, `38` BPF programs, `17` event-kind slots and `13` BPF maps. Evidence is in `evidence/warden_trust_anti_tampering_detection_expansion_01/baseline/`.

Owner work outside the `Warden/` subtree was observed in Git status and left untouched. A HEAD transition relative to baseline capture was observed; this campaign did not attribute or perform that transition. No commit, push, merge, pull, tag, release, publish, PR action, worktree action or destructive cleanup was performed by this campaign.

## 4. Research method, evidence vocabulary and claim discipline

Research was source-grounded: every implemented change was traced to a current-source gap, and every claim was tied to a test log, source reference or offline command output. Historical reports were used only as leads.

Evidence words are used literally:

- `OBSERVED`: measured directly in the current source/test/command output.
- `CORRELATED`: a bounded temporal join with a measured identity anchor.
- `INFERRED`: a guarded inference explicitly labelled as such.
- `ATTEMPTED`: an action was tried; success is not implied.
- `SUCCESS_CONFIRMED`: completion was confirmed by output.
- `UNKNOWN`: state could not be established.
- `UNSUPPORTED`: the current sensor/source cannot make the claim.
- `NOT_TESTED`: no test was performed for this campaign.

MITRE mappings are limited to `DIRECTLY_OBSERVED`, `CORRELATED`, `PARTIALLY_OBSERVED`, `UNSUPPORTED`, `UNKNOWN` and `NOT_TESTED`. They are retrieval aids, never attestations.

Claim discipline applied throughout:

- A write intent is not a confirmed modification.
- A temporal correlation is not payload inspection or exfiltration proof.
- A clean bounded tracker is not a clean host.
- A cap-less health view is not detection coverage.
- A bare PID is not a process identity; `(pid, kernel starttime)` is required when available.
- `UNKNOWN`, `INCOMPLETE`, `UNAVAILABLE` and unresolved identity are never rendered as healthy.

The source-grounded gap inventory is in `evidence/.../research/source_grounded_inventory.md`; the change map is in `evidence/.../design/change_map.md`.

## 5. Workstream results table and phase verdicts

| Workstream / phase | Required outcome | Implemented result | Key evidence | Verdict |
|---|---|---|---|---|
| Phase 0 — baseline authority | Verify ZIP, reconcile 717 files, preserve owner work | Hash matched; 717/717 byte-identical; no destructive action | `baseline/*` | `COMPLETE` |
| A1 — BPF inventory reconciliation | Program, link, link-identity and map dimensions; no repair | `MapShape`, `ObservedMap`, `Incomplete`, `Unavailable`, link-program drift and read-only `summary()` added | `tests/loader_tests.log`, `bpf/structural_checks.log` | `COMPLETE_WITH_LIMITATIONS` |
| A2 — spool/quarantine/replay trust | Held parent fds, final-component `O_NOFOLLOW`, descriptor rename/fsync | Path chmod/rename removed from hardened paths; `RENAME_NOREPLACE`; no archive on queue failure | `tests/secure_fs_tests.log`, `tests/deliver_tests.log` | `COMPLETE_WITH_LIMITATIONS` |
| A3 — independent sensor health | Separate operational/coverage/confidence dimensions; unknown not healthy | Existing four dimensions documented and stamped; four read-only BPF inventory claims wired | `telemetry/phase3_source_refs.md`, `tests/loader_tests.log` | `COMPLETE_WITH_LIMITATIONS` |
| B1 — config integrity observation | Metadata-only observation, no content reads | `ConfigIntegrityObservation` and `Config::inspect_integrity` added; ancestor symlinks refused | `tests/config_integrity_tests.log` | `COMPLETE_WITH_LIMITATIONS` |
| B2 — report-only self-tamper finding | Existing finding type, no kill, no process correlation | `Detector::config_integrity_finding` and `report_config_integrity` wired at startup/failed reload | `tests/detect_tests.log`, `telemetry/*` | `COMPLETE_WITH_LIMITATIONS` |
| C1 — sensitive-file write intent | Separate observed intent from confirmed modification | ACCESS detail labels write intent; marker fed to existing prep queue | `tests/detect_tests.log`, `tests/network_intel_tests.log` | `COMPLETE_WITH_LIMITATIONS` |
| C2 — persistence lifecycle hand-off | Feed stages into existing correlation with measured identity | `judge_and_drain()` advances activation/execution markers; unresolved chains counted | `tests/persistence_tests.log`, `tests/detect_tests.log` | `COMPLETE_WITH_LIMITATIONS` |
| C3 — cross-domain chain finding | Same identity/time window, explicit non-claims | Existing `PreparationToEgress` finding enriched with domain, identity key and non-claims | `tests/network_intel_tests.log`, `detection/cross_domain_chain.md` | `COMPLETE_WITH_LIMITATIONS` |

Workstream-level verdicts:

| Workstream | Verdict |
|---|---|
| `WARDEN-TRUST-BOUNDARIES-AND-RECONCILIATION-CLOSURE-03` | `COMPLETE_WITH_LIMITATIONS` |
| `WARDEN-ADVANCED-ANTI-TAMPERING-AND-SELF-PROTECTION-02` | `COMPLETE_WITH_LIMITATIONS` |
| `WARDEN-DETECTION-COVERAGE-AND-INTELLIGENCE-EXPANSION-03` | `COMPLETE_WITH_LIMITATIONS` |

No phase was `BLOCKED`. No phase was recorded as `NOT_REQUIRED_AFTER_VERIFICATION`; all three workstreams performed source work.

## 6. Architecture and reuse boundary

The campaign extended existing components only:

- `src/loader.rs` — BPF inventory reconciliation.
- `src/secure_fs.rs` — trusted descriptor helpers and fault seams.
- `src/deliver.rs` — spool, quarantine and replay path hardening.
- `src/config.rs` — config integrity observation and held-parent config load.
- `src/detect.rs` — integrity finding, write-intent semantics, lifecycle hand-off.
- `src/network_intel.rs` — new markers and explicit correlation detail.
- `src/main.rs` — reconciliation tick and integrity report wiring.

No second telemetry loop, event decoder, persistence store, identity resolver, config parser, finding model or delivery queue was added. `telemetry.rs`, `health.rs`, `persistence.rs`, `events.rs`, `c2.rs`, `guard.rs` and `bridge.rs` were not replaced. New behavior rides on existing `Finding`, `Event`, `TelemetryReport`, `NetworkIntelTracker` and `PersistenceTracker` surfaces.

This reuse boundary is the primary reason the campaign did not create duplicate state, duplicate findings or divergent trust decisions.

## 7. Trust boundary implementation

`src/secure_fs.rs` now separates parent resolution from final-component opening:

- `open_secure_parent()` opens an existing parent component by component with `O_NOFOLLOW`, refusing ancestor symlinks without creating directories.
- `ensure_secure_parent_dir()` creates a `0700` parent when needed, then performs the same secure component walk.
- `open_trusted_read_in()` and `read_trusted_text_in()` validate the final component relative to an already-held directory descriptor.
- `open_trusted_append_in()` uses `O_RDWR|O_APPEND|O_CREAT|O_NOFOLLOW`, validates the opened inode and repairs loose spool/quarantine modes through `fchmod` on that inode.
- `rename_no_replace_in_dir()` uses `renameat2(RENAME_NOREPLACE)` with a documented non-atomic fallback.
- `sync_directory()` reports directory-durability failure instead of silently declaring success.

`src/deliver.rs` now holds the parent descriptor for spool open, quarantine open, replay source read and replay archive rename. Path-based chmod and rename were removed from those hardened paths. `src/config.rs` uses the held parent descriptor for both daemon config load and integrity observation, closing the ancestor-symlink gap that the earlier path-based read left open.

Residual trust seams are documented in `docs/security/WARDEN_QUARANTINE_REPLAY_TRUST_MODEL.md` and `evidence/.../filesystem/trust_boundary_changes.md`.

## 8. BPF program, link and map reconciliation

`Loaded::reconcile_bpf()` compares the current kernel inventory with the inventory captured at attach. It is strictly read-only.

Four independent claims are emitted:

| Claim | Compares |
|---|---|
| `bpf_program_inventory` | Observed program IDs with expected/loaded program IDs. |
| `bpf_link_inventory` | Observed link IDs with expected/loaded link IDs. |
| `bpf_link_identity` | Link-to-program relationships with the captured relationship. |
| `bpf_map_inventory` | Observed map names/shapes with the embedded ELF manifest. |

`aya_obj` parses the embedded object into an expected map manifest. Synthetic object-local map IDs are never compared to kernel-assigned IDs. Map ownership is labelled `LIMITED` because the kernel API does not expose a reliable owner field.

Verdicts are `Matched`, `Drift`, `Incomplete`, `Unavailable` and `Unknown`. Conservative ranking ensures a partial walk is not read as absence and an unreadable walk is not read as clean. `INCOMPLETE`, `UNAVAILABLE` and `UNKNOWN` become `required_unknown` claims in telemetry.

Every `PROTECT_REFRESH` tick emits a non-match summary and stamps findings with the resulting telemetry dimensions. No reattachment, unload, map mutation or policy change occurs. Evidence: `docs/security/WARDEN_BPF_LINK_MAP_RECONCILIATION.md`, `tests/loader_tests.log`.

## 9. Spool, quarantine and replay trust model

Spool and dead-letter files are treated as evidence, not as executable policy. The hardened model is:

1. Create or open the parent with `0700` and a component-by-component `O_NOFOLLOW` walk.
2. Open only the final component relative to the held descriptor.
3. Validate type, owner and mode on the opened inode, not merely the path.
4. Repair loose inherited spool/quarantine modes with descriptor `fchmod`; never chmod by path.
5. Append and sync through the descriptor.
6. Replay the source once, queue rows to the spool, and archive only after successful queueing.
7. Publish the archive with `RENAME_NOREPLACE` and fsync the directory.
8. If queueing fails, leave the dead-letter source in place and report the failure.

No service is stopped, started or restarted. No process is killed. No new duplicate evidence store is created.

Residual limitations remain: parent creation is path-based before the secure walk; agent-owned group-writable parents are accepted by shared policy; `fchmod` cannot revoke an already-open fd; the `renameat2` fallback is not atomic; and partial replay can duplicate rows on retry. These are documented rather than claimed closed.

## 10. Independent sensor health

Sensor health is intentionally separate from coverage and detection efficacy. `src/telemetry.rs::VisibilityDimensions` keeps four independent dimensions:

| Dimension | Question |
|---|---|
| `operational_health` | Is the agent operationally healthy? |
| `coverage_completeness` | Is coverage complete? |
| `measurement_confidence` | How confident is the measurement? |
| `maintenance_state` | Is a declared maintenance window active? |

An empty or unknown claim set is never healthy. A required unknown reduces coverage to `BLIND`; unreadable or truncated inventory reduces operational health and confidence to `UNKNOWN`.

`health --json` emits `warden.health.v1` from the same redacted claims as the text view. It reads `/proc`, the config path from the agent's own argv, task state, exe link and `fd/2`. It makes no `bpf()` call, opens no map, attaches nothing, takes no capability, sends no signal, writes no file and spawns no subprocess. Its `cannot see/` lines remain in both views.

The captured health snapshot is a local, cap-less observation. It is not kernel/live qualification and does not measure detection. Evidence: `telemetry/health_text.txt`, `telemetry/health_json.json`, `docs/security/WARDEN_INDEPENDENT_SENSOR_HEALTH.md`.

## 11. Config integrity anti-tampering

`ConfigIntegrityObservation` records only metadata: path, evidence word, refusal class, mode, uid, owner match, group/world-writable bit and `file_contents_read = false`. It opens the policy path through `open_secure_parent()` and `open_trusted_read_in()`, then stats the opened inode. It never reads config bytes, argv, environment or secrets.

`degraded()` is true on a classified refusal, an `UNKNOWN` observation, wrong owner or group/world-writable mode. Absence of a refusal is not proof of integrity; an unmapped error is reported as a coverage gap, never silently clean. Ancestor symlinks are named by an explicit `AT_SYMLINK_NOFOLLOW` pre-check because `O_DIRECTORY` can report `ENOTDIR`; missing and permission-denied parents are classified without claiming a symlink.

`Detector::config_integrity_finding()` emits `FindingType::SelfTamper`:

- High severity for a classified refusal; Medium for measured degradation or `UNKNOWN` evidence.
- `wants_kill = false`.
- No cmdline and no kernel process-identity correlation.
- Explicit detail flags: `file_contents_read`, `process_identity_correlated` and `enforcement_requested`, all false where claimed.

`report_config_integrity()` is called at startup and after a failed SIGHUP reload. It logs and enqueues with `Action::Observed`; the envelope does not claim that enforcement was requested but unverifiable, and the function does not reload, repair, block or roll back. Evidence: `evidence/.../anti_tampering/config_integrity.md`, `tests/config_integrity_tests.log`.

## 12. Self-protection coverage and response boundary

Self-protection in this campaign means visibility into degradation of Warden's own trusted inputs, not new authority against an operator or root actor.

| Asset | Coverage | Evidence status |
|---|---|---|
| Embedded eBPF object | Read-only program/link/map reconciliation | Structural `OBSERVED`; kernel/live `NOT_TESTED` |
| Config file mode, owner, link shape | Metadata-only observation and report-only `SelfTamper` | `OBSERVED` in deterministic tests |
| Spool and quarantine | Held parent fds, `O_NOFOLLOW`, opened-inode checks, descriptor append/rename/fsync | `OBSERVED` in deterministic tests |
| Replay archive | `RENAME_NOREPLACE`, directory fsync, no archive on queue failure | `OBSERVED` in deterministic tests |
| Guarded files | Existing LSM hooks when configured and armed | `PARTIALLY_OBSERVED` offline; live `NOT_TESTED` |
| Delivery degradation | Existing `endpoint:self_degraded` and ring-loss confidence reduction | `OBSERVED` in deterministic tests |
| Health dimensions | Four independent dimensions on findings and JSON health | `OBSERVED` offline |

No automatic kill, containment, deletion, repair, rollback or reattachment is authorized. Every new or extended finding path keeps `wants_kill = false`. Evidence: `docs/security/WARDEN_SELF_PROTECTION_COVERAGE.md`.

## 13. Detection coverage and gap matrix

Coverage was assessed from current event shapes, not from technique names alone.

| Behavior class | Current evidence | Status | Non-claim |
|---|---|---|---|
| systemd unit definition in load path | `security_inode_create` path ladder, lifecycle `created` | `DIRECTLY_OBSERVED` for path shape; `PARTIALLY_OBSERVED` for lifecycle | Unit contents unread. |
| `.wants`/`.requires` link or `.service.d` drop-in | Path classification, `activation_configured` | `DIRECTLY_OBSERVED` for wiring shape | No proof the unit ran. |
| cron/at and autostart artifacts | Path classification | `DIRECTLY_OBSERVED` for placement | Execution must be separately observed. |
| profile/sudoers/preload/PAM/authorized_keys | Path classification and registered-on-create stage | `PARTIALLY_OBSERVED` | Appending a line to an existing file is not generally visible. |
| Sensitive-file access | ACCESS `(dev, ino)`, intent, observed/denied | `DIRECTLY_OBSERVED` | No path, contents, key material or cmdline in the observation finding. |
| Sensitive-file write intent | ACCESS write-intent bit | `DIRECTLY_OBSERVED` for intent | `confirmed_modification = false`. |
| Artifact execution | EXEC target compared with tracked artifact | `CORRELATED` | Requires measured identity anchor. |
| Activation-daemon execution | Known daemon exec in activation window | `CORRELATED` | No daemon config-content proof. |
| Preparation-to-egress | Same `(pid, starttime)` within window | `CORRELATED` | No proof the observed file was transmitted. |
| Horizontal/vertical discovery | Bounded dial history by endpoint/port | `CORRELATED` | No active scan; allowlisted/common client ports excluded. |
| Rename-into installs, symlink enablement, in-memory persistence | Insufficient current event shape | `UNSUPPORTED` | Requires different evidence. |
| Content-level line append | No content reads by design | `UNSUPPORTED` | Must not be inferred from write intent. |
| Windows/macOS persistence | No sensor | `UNSUPPORTED` | Out of platform scope. |
| Live efficacy and false-positive rate | No live exercise | `NOT_TESTED` | Production qualification closed. |

Full matrix: `docs/security/WARDEN_ADVANCED_DETECTION_GAP_MATRIX.md`.

## 14. Sensitive-file write-intent intelligence

ACCESS events carry `(dev, ino)`, hook, intent bits and observed/denied bits, but not a path or file content. `src/detect.rs` now distinguishes the kernel's write intent from a confirmed modification:

| Detail field | Meaning |
|---|---|
| `modification_intent_observed` | True only when the kernel stamped `WARDEN_INTENT_WRITE`. |
| `confirmed_modification` | Always false in this observation. |
| `modification_claim` | `OBSERVED_INTENT_NOT_CONFIRMED_WRITE` or `NO_WRITE_INTENT_OBSERVED`. |
| `file_contents_read` | Always false. |
| `denied` | False for the observation branch; denial remains a separate guarded-inode finding. |

The finding summary says “write intent” when the bit is present and “access” otherwise. A write-intent marker is also passed to the existing network-intelligence prep queue as `sensitive_file_write_intent`. No secret value, private key, config body, shell history, environment block or argv is read to produce the finding.

## 15. Persistence lifecycle modification intelligence

`src/persistence.rs` remains the single bounded lifecycle tracker. Inputs are decoded events and the identity `Detector::enrich()` already supplies; no file walk, polling loop, config parser or BPF program was added.

The tracker stages are `created`, `modified`, `registered`, `activation_configured`, `activation_observed`, `execution_observed` and `disabled`. Each stage is emitted at most once per artifact. Evidence records, actors and pending findings are hard-capped; eviction and drops are counted.

FILE events carry only a leaf name. A leaf shared by multiple tracked artifacts is ambiguous and does not advance a stage. A unique leaf can advance a registered artifact to `modified` or `disabled`, with `leaf_only` detail and medium confidence; it does not claim full-path identity from the leaf alone.

Activation and execution stages are handed to the existing prep queue as `persistence_activation` and `persistence_execution` markers. A chain with no measured `(pid, starttime)` anchor is still fed in so the tracker counts an unresolved identity gap rather than silently losing the chain.

Full detail: `docs/security/WARDEN_PERSISTENCE_MODIFICATION_INTELLIGENCE.md`; logs: `tests/persistence_tests.log`, `tests/detect_tests.log`.

## 16. Cross-domain attack-chain intelligence

`NetworkIntelTracker` already had bounded actors, connect/accept/listen histories, prep markers, TTLs, cooldowns and a `PreparationToEgress` finding. This campaign extended the markers it accepts; it did not create a second correlation subsystem.

New chain links:

- `sensitive_file_write_intent` from ACCESS write-intent observation.
- `persistence_activation` from activation configuration or activation-daemon execution.
- `persistence_execution` from observed artifact execution inside its lifecycle window.

Every cross-event join requires `(pid, kernel starttime)`. A bare PID is a reusable number, not an identity. Missing start time increments `unresolved_identity_events`; it is never joined to a known actor, defaulted to zero, or refined by exe/comm/uid/cgroup similarity.

The resulting finding says the same measured identity performed the preparation-shaped event and the dial within a bounded window. Explicit non-claims are: no file contents read, no network payload inspected, no data exfiltration confirmed, no enforcement requested. `wants_kill` remains false.

Evidence: `docs/security/WARDEN_CROSS_DOMAIN_ATTACK_CHAIN_INTELLIGENCE.md`, `tests/network_intel_tests.log`, `tests/detect_tests.log`.

## 17. Identity, correlation and bounded-state semantics

Correlation state is bounded with TTL expiry, hard caps, eviction counters, deduplication, cooldowns and pending-drop counters. No raw content is retained in correlation state.

Applied rules:

- Process joins require `(pid, kernel starttime)` when available.
- Missing start time lowers confidence and is reported as unresolved; it is never a wildcard identity.
- Ring loss weakens confidence; it does not silently produce a clean result.
- PID recycling is separated by start time.
- Basename reuse is kept out of identity claims.
- Expired or evicted state is counted and shipped with findings.
- `INCOMPLETE`, `UNAVAILABLE` and `UNKNOWN` are never reduced to `MATCHED`.
- Operational health, coverage completeness and measurement confidence remain separate dimensions.

No new state store was created for this campaign. The existing persistence and network-intel bounders were extended with new marker values and explicit relationship detail.

## 18. Privacy and metadata-only invariant

The campaign preserves the metadata-only invariant:

- Config integrity observations never copy config bytes.
- Sensitive-file findings never read content or argv.
- Persistence findings never read profile, sudoers, authorized_keys, script or config bodies.
- Cross-domain findings never store payloads, packet bytes, DNS answers, TLS material or raw file content.
- Health JSON is redacted and keeps explicit `cannot see/` lines.
- Findings carry `process.cmdline = None` on the extended paths.

No finding detail contains a credential, key, token, password, shell history line, environment block or file body. The secret-free assertion is covered by deterministic tests, including config integrity serialization tests.

## 19. Filesystem fault model and failure semantics

Fault injection and descriptor-level tests cover the failure paths that matter most:

- Final-component symlink refusal for reads, appends and archive source opens.
- Ancestor symlink refusal for config load and integrity observation.
- Wrong-owner, non-regular and group/world-writable inode refusal or repair through the opened inode.
- Exclusive unpredictable temp names with no unlink of another actor's inode.
- Pre-write failure leaves no published file and no orphan temp.
- Directory sync failure after rename returns `PublishedUnconfirmed`; the write is not replayed blindly.
- Archive rename never overwrites an existing inode.
- Replay refuses a symlinked source and refuses an existing archive.
- If any replay row cannot be queued, the dead-letter source is not archived.
- `stat` errors are not confused with confirmed absence.

These tests are deterministic and use temp directories and injected faults only. They are not live host enforcement tests.

## 20. Dependency, config and compatibility boundary

`Cargo.toml` moved `aya-obj` from dev-dependencies to runtime dependencies solely so the daemon can parse the embedded eBPF ELF into the expected map manifest. `Cargo.lock` was unchanged. No other dependency was added.

Compatibility boundary:

- No BPF object, header, ABI layout or event kind changed.
- No config schema field was added.
- No shipped config default was changed.
- No existing finding type was removed or renamed.
- New marker values extend existing enums and are serialized as strings in finding detail.
- Existing config-engine CLI behavior remains separate; its path-based migrate/rollback/snapshot seams are documented as limitations.

Evidence: `final/source_change_inventory.txt`, `design/change_map.md`.

## 21. Verification method

All verification was offline, deterministic and unprivileged.

Commands used with `CARGO_TARGET_DIR=$CARGO_TARGET_DIR`:

- `cargo fmt --all -- --check`
- `cargo check --offline --locked --all-targets`
- `cargo clippy --offline --locked --all-targets -- -D warnings`
- `cargo test --offline --locked --all-targets`
- `cargo build --offline --locked --release --bin warden`
- Focused `cargo test --offline --locked --bin warden <module filter>` runs.
- Ten structural BPF/ABI integration test binaries.
- Offline CLI invocations with exit codes captured.

A stale-target baseline test failure for `the_embedded_object_is_byte_for_byte_the_object_on_disk` was retained as evidence and attributed to cache state; a fresh-target run passed. No stale cache was deleted. The retained raw log now carries an explicit stale/failed banner at its first line.

Captured transcripts are path-sanitized for publication: local repository roots, target directories, cargo home, host disks and session cgroups are shown as `$REPO_ROOT`, `$CARGO_TARGET_DIR`, `$CARGO_HOME`, `<host-disk>` and `<session-cgroup>`. Commands, exit codes, counts and outputs are otherwise unchanged.

No privileged BPF attach, kernel enforcement test, root experiment, host modification, firewall change, service restart or live Sentinel call was executed. The release build is a compile check only.

## 22. Focused deterministic test results

| Filter / suite | Result |
|---|---|
| `loader::tests` | 34 passed, 0 failed |
| `secure_fs::tests` | 17 passed, 0 failed |
| `deliver::tests` | 37 passed, 0 failed |
| config load / integrity | 92 passed, 0 failed |
| `detect::tests` | 190 passed, 0 failed |
| `network_intel::tests` | 18 passed, 0 failed |
| `persistence::tests` | 31 passed, 0 failed |

Focused logs are in `evidence/warden_trust_anti_tampering_detection_expansion_01/tests/`. Each log records the exact command and `test result:` line.

The tests cover the new write-intent labels, lifecycle hand-off with measured start time, ancestor and final-component symlink refusal, missing and unclassified parent reporting, descriptor-relative append/rename/fsync, replay failure behavior, config secret non-disclosure and reconciliation reducers.

## 23. Full static, BPF/ABI, CLI and release checks

| Check | Result | Evidence |
|---|---|---|
| Format check | pass | `tests/fmt_check.log` |
| All-target check | pass | `tests/all_targets_check.log` |
| Clippy with `-D warnings` | pass | `tests/all_targets_clippy.log` |
| All-target tests | 14 test binaries, 851 passed, 0 failed, 2 ignored | `tests/all_targets_test.log` |
| Release build | pass in 4m 38s | `tests/release_build.log` |
| Structural BPF/ABI tests | 10 test binaries, 50 passed, 0 failed, 1 ignored | `bpf/structural_checks.log` |
| `--config ... --check` | exit 0 | `telemetry/cli_check.txt` |
| `--doctor` | exit 0 | `telemetry/cli_doctor.txt` |
| `--config-validate` | exit 0 | `telemetry/cli_validate.txt` |
| `--config-plan` | exit 0 | `telemetry/cli_plan.txt` |
| `--self-test` | exit 0 | `telemetry/cli_self_test.txt` |
| `--explain access` | exit 0 | `telemetry/cli_explain_access.txt` |
| `--health` text | exit 0 | `telemetry/health_text.txt` |
| `--health --json` | exit 0 | `telemetry/health_json.json` |

The two ignored tests in the all-target run are `respond::tests::the_hidepid_enoent_is_not_an_exit`, which needs a `hidepid=2` lab host, and the privileged pre-opened-fd runtime test. The structural set contains only the latter. Both were intentionally excluded and were not run.

## 24. Security review and abuse cases

Reviewed abuse cases and dispositions:

| Abuse case | Boundary |
|---|---|
| Attacker swaps config final component for a symlink | Refused by held-parent `O_NOFOLLOW` read; report-only integrity finding where reachable. |
| Attacker places symlink in a config ancestor | Named by an explicit no-follow pre-check and refused by `open_secure_parent()`; missing or unreadable parents are not mislabeled as symlinks. |
| Attacker loosens spool/quarantine mode | Repaired through opened inode; no path chmod; already-open fds are not revoked. |
| Attacker races temp publication | Exclusive unpredictable temp names; no unlink of foreign inodes; rename with no-replace. |
| Attacker reuses a PID | `(pid, starttime)` prevents wildcard joining; missing start time becomes a gap. |
| Attacker causes ring loss | Confidence is reduced; quiet state is never rendered clean. |
| Attacker writes a sensitive file | Write intent is reported; content modification is not claimed or enforced. |
| Attacker plants persistence then dials | Correlation requires measured identity and window; no content or payload claim. |
| Operator uses findings to request kill | Not supported; all new/extended paths keep `wants_kill = false`. |
| Drift or unavailable inventory read as healthy | Prevented by explicit `Drift`, `Incomplete`, `Unavailable` and `Unknown` states. |

No new privileged capability was introduced. No source path was changed to accept external input for enforcement decisions.

## 25. Limitations, unsupported claims and gates

The following remain open by design or test boundary:

- Kernel/live qualification is `NOT_TESTED`.
- No live Sentinel endpoint validation was performed.
- Production readiness is `NOT GRANTED`; automatic enforcement is `NOT AUTHORIZED`.
- Live detection efficacy, true-positive/false-positive rates and host-specific coverage are `UNKNOWN`.
- FILE events carry only a leaf name; ambiguous leaves are not attributed.
- ACCESS events carry `(dev, ino)` and intent, not a path or contents.
- Content-level persistence, line appends, rename-into installs, symlink enablement and in-memory-only persistence are unsupported by the current sensor shape.
- A writable mapping created before arming is not revoked by the existing LSM hook; this pre-existing gap remains open.
- Parent creation is path-based before the secure walk.
- Group-writable agent-owned parent directories are accepted by shared policy.
- `fchmod` cannot revoke an already-open fd.
- The `renameat2` fallback is non-atomic.
- Partial replay can duplicate already-synced rows on retry.
- Config-engine migrate/rollback/snapshot/backup and heartbeat sequence paths retain separate path-based seams.
- Startup `Config::load()` precedes `run()`; a load-refusing degradation can prevent the integrity finding at startup. Failed SIGHUP reload remains the reliable report path.
- Parent refusal classification uses an explicit symlink pre-check plus errno; remaining string-based classes are less diagnostic. An unmapped error is still reported as `UNKNOWN` degradation rather than treated as clean.
- Config integrity observation cannot attribute who changed the file.
- A clean tracker is not a clean host; expiry, eviction and identity gaps are reported.
- The release build and structural tests are not production qualification.

Full limitations: `evidence/.../limitations/limitations.md`.

## 26. Evidence inventory, file ledger and owner handover

The evidence tree is `evidence/warden_trust_anti_tampering_detection_expansion_01/`.

Key artifacts:

| Artifact | Purpose |
|---|---|
| `baseline/` | Baseline hash, inventory, reconciliation, counts, toolchain and retained stale/fresh test logs. |
| `research/` | Current-source gap inventory. |
| `design/` | Change map and manifest generator. |
| `filesystem/` | Trust-boundary change evidence. |
| `anti_tampering/` | Config-integrity evidence. |
| `detection/` | Cross-domain chain evidence. |
| `telemetry/` | Health views and offline CLI outputs. |
| `tests/` | Full, focused, format, check, clippy and release logs. |
| `bpf/` | Structural BPF/ABI checks. |
| `limitations/` | Consolidated limitations. |
| `final/evidence_index.md` | Human-readable cross-link index. |
| `final/source_change_inventory.txt` | Tracked source diff and generated artifact inventory. |
| `final/git_actions_attestation.txt` | Git state and action boundary. |
| `final/SHA-256SUMS` | 43-entry SHA-256 evidence manifest. |
| `final/manifest_verification.txt` | Independent verification result: 43 OK, 0 FAILED. |

The manifest was generated with `design/generate_evidence_manifest.py` and independently checked with `sha256sum -c` from the evidence root. Both checks reported 43 OK and 0 failures.

Source changes were uncommitted at verification capture in `Cargo.toml`, `src/config.rs`, `src/deliver.rs`, `src/detect.rs`, `src/loader.rs`, `src/main.rs`, `src/network_intel.rs` and `src/secure_fs.rs`. The intended Warden campaign source, documentation and evidence files were staged together for review; commit and push were authorized only after that capture and are recorded in git history. Owner work outside `Warden/` was neither staged nor modified by this campaign.

Associated documentation:

- `docs/security/WARDEN_TRUST_ANTI_TAMPERING_DETECTION_BASELINE.md`
- `docs/security/WARDEN_BPF_LINK_MAP_RECONCILIATION.md`
- `docs/security/WARDEN_QUARANTINE_REPLAY_TRUST_MODEL.md`
- `docs/security/WARDEN_INDEPENDENT_SENSOR_HEALTH.md`
- `docs/security/WARDEN_ADVANCED_ANTI_TAMPERING.md`
- `docs/security/WARDEN_SELF_PROTECTION_COVERAGE.md`
- `docs/security/WARDEN_ADVANCED_DETECTION_GAP_MATRIX.md`
- `docs/security/WARDEN_PERSISTENCE_MODIFICATION_INTELLIGENCE.md`
- `docs/security/WARDEN_CROSS_DOMAIN_ATTACK_CHAIN_INTELLIGENCE.md`

Final owner stop condition: review the uncommitted source and evidence, do not treat this report as an enforcement or production qualification, and authorize any kernel/live, rollout or Sentinel work separately.

COMPLETED_WITH_LIMITATIONS

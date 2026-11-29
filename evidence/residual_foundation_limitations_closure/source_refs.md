# Source References

Symbol names are the authority. Line numbers below were recorded in the
original campaign's final monorepo worktree after `cargo fmt --all`; the GitHub
port (commit `391dc46`) applied the same changes through three-way patches, so
line numbers in this branch may differ slightly.

## Identity and provenance

| Symbol | Location |
|--------|----------|
| `same_measured_actor()` | `src/persistence.rs:214` |
| `EvidenceRecord.actor_starttime` (`#[serde(default)]`) | `src/persistence.rs:206` |
| `attribution_confidence` | `src/persistence.rs:255` |
| `measured_actor_anchor()` | `src/persistence.rs:275` |
| lifecycle event emission with per-record anchor | `src/persistence.rs:760–832` |
| `Detector::persistence_finding()` anchor propagation | `src/detect.rs:1386` |
| `identity_consistency()` | `src/bridge.rs:588` |
| `identity_consistency` wire/detail field | `src/bridge.rs:686`, `src/detect.rs:1443` |

## Durable I/O

| Symbol | Location |
|--------|----------|
| `WriteOutcome::{PublishedDurable, PublishedUnconfirmed}` | `src/secure_fs.rs:48–63` |
| `open_trusted_read()` | `src/secure_fs.rs:299` |
| `open_trusted_append()` | `src/secure_fs.rs:338` |
| `stat_in_dir() -> io::Result<Option<stat>>` | `src/secure_fs.rs:404` |
| `atomic_write()` | `src/secure_fs.rs:502` |
| post-rename `PublishedUnconfirmed` return | `src/secure_fs.rs:639` |
| `MAX_TEMP_ATTEMPTS` collision handling | `src/secure_fs.rs:522–560` |
| test-only fault injection (`with_faults`, `FaultGuard`) | `src/secure_fs.rs` test module |

## Visibility and telemetry

| Symbol | Location |
|--------|----------|
| `OperationalHealth`, `CoverageCompleteness`, `MeasurementConfidence` | `src/telemetry.rs:149, 162, 174` |
| `MaintenanceState`, `MaintenanceWindow::state_at()` | `src/telemetry.rs:185, 210–217` |
| `VisibilityDimensions` | `src/telemetry.rs:224` |
| `visibility_dimensions()` | `src/telemetry.rs:388` |
| `state_from_claims()` (conserved aggregate) | `src/telemetry.rs:493` |
| `PipelineCounters::measured()` | `src/telemetry.rs` |
| detector `enrichment_counts()`, `enrich_failed` | `src/detect.rs:754, 419, 767` |
| delivery `queue_full` / `replay_failed` | `src/deliver.rs:137, 140` |
| `DeliveryStats::self_finding()` | `src/deliver.rs:184` |
| delta wiring and four-dimension log | `src/main.rs:1548, 1616–1619` |

## BPF reconciliation

| Symbol | Location |
|--------|----------|
| `Loaded::expected_bpf` | `src/loader.rs:350, 1716` |
| `BpfSnapshot` | `src/loader.rs:836` |
| `BpfInspection` / `KernelBpfInspection` | `src/loader.rs:863, 867` |
| `warden_scoped()` / `capture_expected_bpf()` | `src/loader.rs:942, 973` |
| `BpfReconciliationVerdict` / `ReconciliationReport` | `src/loader.rs:978, 1006` |
| `reconcile_bpf()` | `src/loader.rs:1064` |
| `Loaded::reconcile_bpf()` | `src/loader.rs:1725` |
| telemetry claims in the periodic tick | `src/main.rs:1584` |
| aya 0.13.1 `loaded_links()` (`#[doc(hidden)]`) | `$CARGO_HOME/registry/src/.../aya-0.13.1/src/programs/mod.rs` (local registry, read-only) |

## Runtime hardening

| Symbol | Location |
|--------|----------|
| `MAX_DNS_INFLIGHT = 2` | `src/bridge.rs:52` |
| `reject_control_or_space()` / `validate_request_target()` | `src/bridge.rs:57, 74` |
| `Target::parse()` validation | `src/bridge.rs:387–388` |
| `DnsResolver`, `SystemDnsResolver`, `ResolveFailure` | `src/bridge.rs:699, 703, 719` |
| `BridgeClient::reserve_dns_slot()` | `src/bridge.rs:829` |
| `BridgeClient::check_uplink()` | `src/bridge.rs:854` |
| `BridgeClient::resolve_within()` | `src/bridge.rs:878` |
| `BridgeClient::request_head() -> Result<String>` | `src/bridge.rs:1025` |
| DNS budget inside `post_body()` | `src/bridge.rs:1059` |
| unsafe head → `Attempt::Refused` | `src/bridge.rs:1103` |
| `Action::NotApplied` / `"not-applied"` | `src/respond.rs:66, 79` |
| unanchored fallback refusal | `src/respond.rs:288–299` |
| `fallback_proof_sufficient()` | `src/respond.rs:478` |

## Evidence refs

All phase narratives live in `evidence/residual_foundation_limitations_closure/phases/`;
all captured command outputs in `.../tests/`; baseline preservation in `.../baseline/`.

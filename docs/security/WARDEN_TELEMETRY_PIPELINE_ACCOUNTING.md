# WARDEN Telemetry Pipeline Accounting

This document defines what each telemetry number means and what it must never
be used to imply.

## 1. Accounting rule

A value exists only if a measuring source spoke. `None` means **not measured**,
not zero. `MeasurementStatus::Unknown` is not a pass. Any positive measured loss
counter degrades the state. Missing stages are declared, not averaged away.

## 2. Stage ledger

| Stage | Counter | Source in current path | Window semantics | Loss meaning |
|---|---|---|---|---|
| Kernel ring | `RingLoss` drops/submitted | Kernel ring counters when readable | Delta over the report window; lifetime total separately | Ring submission lost before userspace could read it |
| Decode | `PipelineCounters::decode_rejected` | `stats.undecodable` delta | Delta over report window | Record reached userspace but could not be decoded |
| Enrichment | `enrichment_failed` | Not measured | `None` | Unknown; never zero |
| Queue | `queue_full` | Not measured | `None` | Unknown; never zero |
| Durable spool | `spool_failed` | `DeliveryStats::spool_failed` delta | Delta over report window | Finding accepted by the agent but not written to disk |
| Quarantine | `quarantined` | `DeliveryStats::quarantined` delta | Delta over report window | Finding withheld from normal delivery by policy/safety gate |
| Replay | `replay_failed` | Not measured | `None` | Unknown; never zero |
| Remote delivery | `dropped`, `delivered`, `replayed`, `pending_on_disk` | Existing delivery stats | Deltas plus lifetime where meaningful | Finding never accepted by WardenCloud and not durable |
| Hook state | LSM/network claims | Loader-confirmed states | Per-hook at load time | Missing/degraded sensor; not an event loss count |
| Live re-attachment | `live_hook_reattach_check` | No source | UNKNOWN claim | Continuous attestation unavailable |

## 3. Reduction rules

`TelemetryReport::live` accepts counter state, delivery-loss state, declared
blind spots, and additional real coverage claims. All claims join the same
state reduction:

- degraded critical claim escalates;
- degraded non-critical claim prevents a clean pass;
- UNKNOWN remains visible and cannot become HEALTHY;
- declared blind spots remain PartiallyBlind or worse;
- sensor attachment facts are verified load-time claims, not inferences from a quiet ring.

## 4. Delta discipline

A cumulative total reported every tick would say "this happened again" when it
only means "it happened once before". The live loop therefore keeps previous
snapshots for delivery and decode counters and reports window deltas. Lifetime
totals are retained separately for shutdown and forensic context.

## 5. Visibility accounting

The detector-level `VisibilityLedger` is deliberately separate from pipeline
loss counters:

- `observed_tamper_shaped` — kernel raised a self-protection-shaped event;
- `findings_from_tamper_shaped` — the judge emitted a finding from one.

The difference is not loss. It can be a legitimate contextual verdict. The
point is that the observation remains visible.

## 6. Durability and verification

| Word | Meaning here |
|---|---|
| collected | Agent read a record from the ring/map |
| detected | Judge emitted a finding |
| durable | Finding was written to the local spool |
| verified | An external authoritative source confirmed delivery/state |

WARDEN does not mark a finding verified from a successful local enqueue alone.
`--doctor` and `--health` remain UNVERIFIED where they cannot read kernel maps
or external state.

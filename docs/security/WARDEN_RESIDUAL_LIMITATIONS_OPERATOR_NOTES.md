# WARDEN Residual Limitations — Operator Notes

Companion to
`WARDEN_RESIDUAL_FOUNDATION_LIMITATIONS_CLOSURE_FINAL_REPORT.md`. These notes
explain what the new fields mean in an alert; they grant no new authority and
do not change the shipped defaults.

## 1. Read the dimensions, not only the aggregate

Every finding's `sensor_health` block now carries `dimensions` next to the
legacy `state` word:

| Dimension | Words | Meaning |
|-----------|-------|---------|
| `operational_health` | `HEALTHY`, `RECOVERING`, `DEGRADED`, `CRITICAL`, `UNKNOWN` | Is a sensor currently working? `UNKNOWN` is never `HEALTHY`. |
| `coverage_completeness` | `COMPLETE`, `PARTIALLY_DISABLED`, `PARTIALLY_UNSUPPORTED`, `PARTIALLY_BLIND`, `BLIND`, `UNKNOWN` | How much of the intended visibility is actually available. |
| `measurement_confidence` | `VERIFIED`, `UNVERIFIED`, `UNSUPPORTED`, `UNKNOWN` | Whether the number was measured, declared, or not available. |
| `maintenance_state` | `INACTIVE`, `ACTIVE`, `EXPIRED` | Authorization window; expired is not active. No shipped caller opens one today. |

Aggregate priority is `critical` → measured `degraded` → declared gap →
`unknown` → `healthy`. A cap-less view stays `PARTIALLY_BLIND`; two simultaneous
limitations are both visible rather than averaged into one.

## 2. Pipeline counters are deltas

Periodic telemetry reports counts **since the last tick**, not lifetime totals.
A stage with no counter stays `None` / `UNKNOWN`; it is never summed as zero.
`queue_full` means the bounded channel bypassed memory for the durable spool —
it is pressure, not evidence loss. `replay_failed` means a durable record failed
to replay; it stays on disk or is dead-lettered. Loss remains the only CRITICAL
delivery self-finding.

## 3. BPF reconciliation is read-only

`bpf_program_inventory` and `bpf_link_inventory` report `VERIFIED` (match),
`DRIFT` (a seen unexpected Warden id) or `UNKNOWN` (walk error/truncation).
Identity is the kernel program/link id; names only scope entries to this agent.
WARDEN does **not** reattach, repair or unload anything on drift. Perf-event
attachments may have no link id, so an empty link dimension is not proof of a
missing hook. Continuous link verification is not claimed.

## 4. Identity on the wire

- `actor_starttime` is a per-evidence measured anchor. Missing means `null`,
  never `0`.
- `attribution_confidence` is `measured` only when the whole chain agrees.
- `identity_consistency` is `measured`, `unresolved` or `not_applicable`. It is
  a read-only cross-check; it never repairs an identity and never requests a
  kill.
- A finding may not claim more identity than its own evidence supports.

## 5. Delivery and enforcement words

- Unsafe config in a request head is refused permanently (`Attempt::Refused`);
  the record stays local. The error names only the field and byte offset, never
  the API key.
- A slow or failed DNS lookup produces a transient retry with an explicit
  reason; at most two lookups may be outstanding, and a timeout is never cached
  as a resolved address.
- `action = "not-applied"` means enforcement was requested but the unanchored
  `kill(2)` fallback had no pidfd proof. No signal was sent; the finding is
  still shipped with `enforcement_requested = true`. It is a visibility word,
  not remediation.

## 6. Standing gates

Kernel Qualification and Live Qualification are **DEFERRED**. Production
Readiness is **NOT GRANTED**. Automatic Enforcement is **NOT AUTHORIZED**.
Shipped mode remains `observe`, `respond.require_anchored_identity` remains
`true`, and no capability, dependency, lockfile, license or SENTINEL setting
was changed by this closure campaign.

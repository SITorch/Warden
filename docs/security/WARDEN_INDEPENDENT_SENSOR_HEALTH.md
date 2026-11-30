# WARDEN Independent Sensor Health

Campaign: `WARDEN-POST-PR24-TRUST-BOUNDARY-AND-HEALTH-QUALIFICATION-01`
Workstream: `independent health delivery` (Phase E)

## 1. Question answered

Sensor health answers four separate questions. It never answers "is the host
clean" and it never measures detection efficacy.

1. Is the agent operationally healthy?
2. Is coverage complete?
3. How confident is the measurement?
4. Is the system in a declared maintenance window?

## 2. Four independent dimensions

`src/telemetry.rs::VisibilityDimensions` keeps these as separate fields:
`operational_health`, `coverage_completeness`, `measurement_confidence`,
`maintenance_state`. A required unknown claim reduces coverage to `BLIND`; an
unreadable or truncated inventory reduces operational health and confidence to
`UNKNOWN`. An empty or unknown claim set is never `HEALTHY`.

## 3. Five BPF inventory/identity claims

`src/loader.rs` emits `bpf_program_inventory`, `bpf_link_inventory`,
`bpf_link_identity`, `bpf_map_inventory` and `bpf_map_identity`. `INCOMPLETE`,
`UNAVAILABLE` and `UNKNOWN` become `required_unknown`; they do not reduce to
`MATCHED`. Map inventory is a name/shape compatibility check; map identity is a
separate claim captured from this agent's own map descriptors before the first
`take_map`. An incomplete identity capture keeps `map_ownership_limited = true`
and cannot yield an overall `MATCHED`.

## 4. Cap-less health view

`health.rs` renders text lines in the form
`warden: health: <claim>: <STATUS> — <detail>`, then builds `warden.health.v1`
JSON from the same redacted lines. The schema contains `claims`, `telemetry` and
`totals`. Explicit `cannot see/` lines survive into both views.

It reads `/proc`, the config path named by the agent's own argv, task state, exe
link and fd/2. It makes no `bpf()` call, opens no map, attaches nothing, takes no
capability, sends no signal, writes no file and spawns no subprocess. It does not
measure detection.

`--health` also must not repeat a rejected policy file. A config parse error now
reports only the path, stage and line/column; the source line is never quoted.
Combined with the startup refusal diagnostic in `src/main.rs`, a malformed file
containing an `api_key` cannot copy that value into the journal or the health
JSON.

## 5. Runtime wiring

Each reconciliation tick builds one `TelemetryReport` from the live ring,
pipeline, delivery and five reconciliation claims. That report is stamped onto
every subsequent finding through the shared bridge envelope. Ring-loss
degradation emits `endpoint:self_degraded` with `wants_kill = false`; delivery
loss/quarantine pressure emits the same first-party finding type on a change.
Unreadable counter paths log `UNKNOWN, not zero` and replace the last snapshot
with `set_sensor_health_unknown()`, so a stale `HEALTHY` cannot ride on later
findings.

## 6. Delivery independence: measured contract, external blocker

The question "can Warden deliver a health snapshot independently of a finding?"
was checked against the actual Sentinel host-ingest contract in
`Backend/sentinel/api.py` and its tests, not assumed.

Measured facts:

- `SUBMITTABLE_HOST_EVENT_TYPES` accepts only endpoint finding types. There is no
  standalone health event type, and the ingest route validates `event_type`
  before doing anything else.
- `sensor_health` is metadata on a finding. `_clean_sensor_health()` bounds and
  sanitises that metadata but cannot create a row by itself.
- `endpoint:self_degraded` is the existing first-party operational signal. Its
  comments and tests define it as a *degraded* uplink/ring-loss signal and keep
  it out of the kill-chain `stages.MAPPING`. It is not a healthy heartbeat.
- A healthy agent that produces no findings therefore sends nothing, and
  Sentinel cannot distinguish "healthy and quiet" from "dead". A healthy
  snapshot would require a new event type or ingest contract.

Decision: no new event type was invented and `endpoint:self_degraded` was not
misused as a healthy heartbeat. Degradation detection remains on the existing
contract (ring loss and delivery pressure); an independent *healthy* snapshot is
an external protocol dependency.

## 7. Tests and evidence

- `telemetry.rs` pins the dimensions, required-unknown reduction, secret-free
  wire shape and the absence of a healthy claim from an unmeasured pipeline.
- `bridge.rs` pins the versioned envelope and its secret-free `sensor_health`.
- `main.rs` pins the safe startup config-failure category and the non-zero
  preserved error.
- `config.rs` pins parse/type-error location reporting without quoting a
  secret-bearing source line.

Evidence: `evidence/warden_post_pr24_trust_boundary_reconciliation_hardening_02/`
(`tests/all_targets_test.log`, `tests/config_tests.log`).

## 8. Limitations

- The captured health snapshot is local and `/proc`-only. Kernel/live
  qualification is `NOT_TESTED`; detection coverage is not inferred from health;
  ring and map counters were not read in the cap-less health command.
- Independent healthy delivery is `BLOCKED` on the Sentinel contract. Adding a
  receiver-side event type and an ingest test is a separate change outside this
  repository.
- Until that exists, Sentinel still relies on findings and the two existing
  `endpoint:self_degraded` paths to notice a sensor that went deaf. Health
  degradation that does not also create a finding may remain visible only in the
  local journal.

Phase verdict: `BLOCKED` on independent healthy delivery; existing degradation
paths remain `COMPLETE_WITH_LIMITATIONS`.

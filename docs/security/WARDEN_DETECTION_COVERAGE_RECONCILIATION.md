# WARDEN Detection Coverage Reconciliation

This document reconciles existing detection/correlation behavior with the
campaign changes. It does not introduce a new taxonomy of detectors or claim
coverage that WARDEN cannot observe.

## 1. One judge, one finding stream

`Detector::judge` remains the single primary judgment point. Existing judges
for exec, signal, ptrace, connect, credentials, module, file, service, listen,
BPF, mount, and access are unchanged in policy. Phase 5 added
`judge_and_drain` as the sole output seam:

1. primary judge result, if any;
2. persistence lifecycle findings;
3. focused network-intelligence findings.

No rule was duplicated and no second correlation engine was created.

## 2. Supplemental trackers reconciled

| Tracker | Role | Campaign interaction |
|---|---|---|
| Persistence lifecycle | Bounded artifact/evidence state machine | Now carries `(pid, starttime)` identity; drained through the one seam |
| Network intelligence | Bounded lifecycle/discovery/exposure/cross-domain tracker | Drained through the one seam; no new scanner or socket reader |
| C2 / cred-attempt / file-burst trackers | Existing bounded state | Reused without change |
| Visibility ledger | New observation counter at judge dispatch | Counts tamper-shaped observations and emitted findings separately |

## 3. Tamper-shaped observation reconciliation

The ledger counts events whose kind is self-protection-shaped: `Signal`,
`Ptrace`, `BpfLoad`, `Access`, and `Service`. Counting happens before any
judge exemption. A benign contextual verdict therefore produces:

- observation count +1;
- finding count +0.

An ATTACH-mode ptrace produces both +1 and +1. This closes the "quiet means
nothing happened" ambiguity without changing severity or response policy.

## 4. Cross-domain identity reconciliation

Persistence actors now distinguish measured identities:

- `(pid, Some(starttime))` — bound to the task actually observed;
- `(pid, None)` — unresolved; may be refined by a later measured event;
- different measured start times for the same pid — separate actors.

This prevents a recycled pid from inheriting earlier artifact evidence. Missing
identity is never converted to pid 0 or to a confident attribution.

## 5. Bounded state and TTL accounting

Existing bounded trackers and TTL/deadline logic are reused. Campaign additions
are bounded by design:

- two saturating counters in `VisibilityLedger`;
- fixed per-hook state enums;
- a single optional `u64` start-time field per actor/observation.

No unbounded map, queue, or retained payload was added. Eviction and drop
accounting in existing trackers remain authoritative. All new state is
process-local and recreated at startup, so no correlation survives a reboot.

## 6. Coverage matrix

| Domain | Directly observed | Correlated | Declared gap |
|---|---|---|---|
| Process | exec path, comm, cgroup, exe identity | shell-in-app, staging location | content and command intent |
| Signal/ptrace | delivery class, target, mode | self-tamper shaped observation | intent; live kernel qualification |
| Credential | commit_creds-derived state/attempt | shell/flow/exec joining | no credential contents |
| Network | connect, result, listen, flow | lifecycle, exposure, relay ambiguity | optional probe degradation; no payload |
| Persistence | service/file/exec artifacts | create→register→activate→execute chain | start time may be missing |
| BPF/mount/access | event kind and target metadata | guarded-file access observations | LSM attachment may be partial/degraded |
| Self-visibility | hook state, loss counters, ledger | telemetry state reduction | live re-attachment UNKNOWN |

## 7. MITRE relevance boundary

Patterns correspond to defense-impairment visibility (T1685 / DET0497),
discovery/egress, credential access, and persistence lifecycle families. These
are relevance mappings only. They do not claim detection completeness,
production efficacy, or adversary coverage.

## 8. Verification

- `phase4/visibility_tests.log` — observation vs finding reconciliation.
- `phase5/consolidated_drain_tests.log` — one-seam equivalence with the three prior branches.
- `phase6/pid_reuse_tests.log` — actor identity reconciliation.
- `tests/full_suite_final.log` — no regressions across the full suite.

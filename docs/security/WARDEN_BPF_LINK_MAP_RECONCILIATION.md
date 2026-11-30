# WARDEN BPF Program, Link and Map Reconciliation

Campaign: `WARDEN-TRUST-ANTI-TAMPERING-DETECTION-EXPANSION-01`
Workstream: `WARDEN-TRUST-BOUNDARIES-AND-RECONCILIATION-CLOSURE-03`, Phase 1

## 1. Scope

This report describes read-only reconciliation of the current kernel inventory against the inventory captured when the embedded object was attached. It does not attach, detach, reattach, unload, repair or alter any BPF object, link, map or policy.

## 2. Dimensions

`src/loader.rs` now reports four independent inventory dimensions:

| Dimension | Claim | Meaning |
|---|---|---|
| Programs | `bpf_program_inventory` | Observed program IDs compared with the expected/loaded set. |
| Links | `bpf_link_inventory` | Observed link IDs compared with the expected/loaded set. |
| Link identity | `bpf_link_identity` | Each link's parent program ID compared with the captured relationship. |
| Maps | `bpf_map_inventory` | Observed map names/shapes compared with the embedded object manifest. |

Expected maps are parsed from the embedded eBPF ELF via `aya_obj`; synthetic object IDs are never compared to kernel-assigned IDs. Map ownership is labelled `LIMITED` because the kernel map API does not expose a reliable owner field.

## 3. Verdict model

`BpfReconciliationVerdict` supports:

- `Matched` — both walks complete and the compared facts agree.
- `Drift` — a measured difference exists.
- `Incomplete` — a bounded walk omitted entries; absence cannot be inferred from it.
- `Unavailable` — iteration or manifest parsing failed.
- `Unknown` — state could not be established.

Ranking is deliberately conservative: drift outranks unavailable, which outranks incomplete, which outranks unknown, which outranks matched. `Unknown`, `Incomplete` and `Unavailable` all become `required_unknown` claims in telemetry and are never rendered as clean.

## 4. Runtime behavior

Every `PROTECT_REFRESH` tick, `src/main.rs` calls `Loaded::reconcile_bpf()`. A non-`Matched` verdict is logged with a summary that names the affected dimensions and states that no automatic repair was attempted. The four claims feed `TelemetryReport::live()`, which reduces required unknowns to blind coverage and unknown health/confidence.

## 5. Tests and evidence

Focused loader tests: `34 passed; 0 failed` in `evidence/.../tests/loader_tests.log`. All-target tests and structural BPF/ABI tests passed. No privileged BPF syscall was made by these tests.

## 6. Limitations

- No live host was attached or probed for this campaign; runtime reconciliation behavior is verified by source and deterministic reducers, not kernel qualification.
- Kernel map ownership cannot be proven from the current API; `LIMITED` is the honest verdict.
- `INCOMPLETE` and `UNAVAILABLE` are explicit because a quiet or truncated walk is not evidence of absence.
- Drift remains a report-only finding. It never causes reattachment or policy change.

Phase verdict: `COMPLETE_WITH_LIMITATIONS`.

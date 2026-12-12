# WARDEN BPF Program, Link and Map Reconciliation

Campaign: `WARDEN-POST-PR24-TRUST-BOUNDARY-AND-HEALTH-QUALIFICATION-01`
Workstream: `BPF map attribution` (Phase D)

## 1. Scope

This report describes read-only reconciliation of the current kernel inventory
against the facts captured when the embedded object was attached. It does not
attach, detach, reattach, unload, repair or alter any BPF object, link, map or
policy.

## 2. The attribution defect

The pre-fix report compared the observed kernel map inventory with the embedded
object manifest by name and shape, assigned the expected side synthetic ordinals
(`1..N`), and still labelled the result `MATCHED`. Those ordinals are not kernel
map ids. A same-named map created by another process, a reused id, or an
unreadable identity walk could therefore be presented as a clean comparison.

Name/shape comparison is useful, but it is inventory compatibility, not proof
that the map under that name is the one this agent loaded.

## 3. Implemented model

Before the first `take_map`, `Loaded::attach()` walks `ebpf.maps()`, reads each
map's `MapData::info()`, and records the kernel id, name and shape in
`MapIdentitySnapshot`. Each id therefore came from a descriptor this process
created; it is never inferred from a kernel-wide name match or a synthetic
ordinal. A failure to read any map's info marks the snapshot incomplete.

`src/loader.rs` now reports five independent dimensions:

| Dimension | Claim | Meaning |
|---|---|---|
| Programs | `bpf_program_inventory` | Observed program ids compared with the expected/loaded set. |
| Links | `bpf_link_inventory` | Observed link ids compared with the expected/loaded set. |
| Link identity | `bpf_link_identity` | Each link's parent program id compared with the captured relationship. |
| Map inventory | `bpf_map_inventory` | Observed map names/shapes compared with the embedded object manifest. |
| Map identity | `bpf_map_identity` | Captured fd-derived map ids/names/shapes compared with the current kernel inventory. |

The overall verdict includes all five. `map_ownership_limited` is no longer a
constant: it is `true` whenever no complete fd-derived identity was captured,
and the summary prints `LIMITED (no fd-derived identity)` in that case. A
complete identity walk prints `fd-attributed`.

## 4. Identity reconciliation rules

- An id that is missing from a complete observed walk is drift, even if a map
  with the same name still exists (it has a different id and is not ours).
- An id that now points to a different name or shape is drift, and the report
  names the expected name and observed name.
- Contradictory kernel answers for one id (duplicate entries) are drift.
- A truncated or failed walk cannot prove absence, so it produces `INCOMPLETE`
  or `UNAVAILABLE`, never drift-by-absence and never `MATCHED`.
- Missing identity capture produces `UNKNOWN`; `map_ownership_limited` remains
  true and the overall verdict cannot be `MATCHED`.
- `map_inventory` can still be `MATCHED` on a name/shape basis while
  `map_identity` is `UNKNOWN` or `Drift`; the claim set keeps those facts apart.

## 5. Verdict model

`BpfReconciliationVerdict` supports:

- `Matched` — both walks complete and the compared facts agree.
- `Drift` — a measured difference exists.
- `Incomplete` — a bounded walk omitted entries; absence cannot be inferred.
- `Unavailable` — iteration or manifest parsing failed.
- `Unknown` — state could not be established.

Ranking is deliberately conservative: drift outranks unavailable, which outranks
incomplete, which outranks unknown, which outranks matched. `Unknown`,
`Incomplete` and `Unavailable` all become `required_unknown` claims in telemetry
and are never rendered as clean.

## 6. Runtime behavior

Every `PROTECT_REFRESH` tick, `src/main.rs` calls `Loaded::reconcile_bpf()`. A
non-`Matched` verdict is logged with a summary that names every dimension and
states that no automatic repair was attempted. The five claims feed
`TelemetryReport::live()`, which reduces required unknowns to blind coverage and
unknown health/confidence.

## 7. Tests and evidence

Focused loader tests pass (`28 passed; 0 failed`), including new deterministic
cases for:

- same name with a different id (inventory matched, identity drift);
- a reused id whose name no longer matches;
- unproven identity never producing an overall `MATCHED`;
- a truncated walk not turning a missing id into drift or match;
- existing map shape/missing-map and truncated-walk cases.

The all-target suite passes with the repository and tests built outside `/tmp`
(see §5 of the final report for the `/tmp`-host artifact explanation). Evidence:
`evidence/warden_post_pr24_trust_boundary_reconciliation_hardening_02/tests/`.

## 8. Limitations

- No live host was attached or probed for this campaign; runtime reconciliation
  behavior is verified by source and deterministic reducers, not kernel
  qualification.
- The kernel exposes no reliable map-owner field. Identity is proven against the
  ids this agent captured; it is not proof about arbitrary host maps that were
  never part of the loaded object.
- A map replaced after capture but before capture is impossible to distinguish
  from the original within this design's trust assumptions; capture happens
  immediately after load, before the first `take_map`.
- `INCOMPLETE` and `UNAVAILABLE` are explicit because a quiet or truncated walk
  is not evidence of absence.
- Drift remains a report-only observation. It never causes reattachment or
  policy change.

Phase verdict: `COMPLETE_WITH_LIMITATIONS`.

## `0.1.0-rc.2` (`warden_v9.1`) eBPF Hook & Map Reconciliation Addendum

- **Program Count:** 54 embedded eBPF programs (51 logical hooks + 3 cross-kernel ABI compatibility variants), including `kprobe/wake_up_new_task`, `kprobe/security_inode_link`, `kprobe/security_inode_symlink`, and `lsm/inode_rmdir` (`warden_guard_inode_rmdir`).
- **BPF Map Hardening:** Migrated `accept_pending` and `net_volume` to `BPF_MAP_TYPE_LRU_HASH` (`WARDEN_NET_VOLUME_MAX = 4096`, mirrored in `loader::NET_VOLUME_MAX`) to bound kernel memory under churn without silent denial-of-insertion.
- **Wire Metadata ABI:** Raised `WARDEN_WIRE_MAX_PAYLOAD` to `1024` bytes (`struct warden_wire_meta` = `1088` bytes) with `wire_len` and `WARDEN_WIRE_FLAG_TRUNCATED` telemetry.

# Phase 5 — Bounded, read-only BPF reconciliation (RIC-008)

Source: `src/loader.rs`, wiring in `src/main.rs`.

- Added `BpfSnapshot` (bounded at 256 retained entries, 1024-item work cap),
  `ObservedProgram`, `ObservedLink`, `BpfInspection`/`KernelBpfInspection`,
  `warden_scoped()`, `capture_expected_bpf()`, `reconcile_bpf()`,
  `BpfReconciliationVerdict`, `ReconciliationReport` and per-dimension
  `CoverageClaim` output. `Loaded::attach()` captures the scoped inventory it
  actually created; `Loaded::reconcile_bpf()` re-reads the kernel on demand.
- Identity is the **kernel program/link id**, never a name or a pid. Program
  names are used only to scope entries to this agent (`warden_` prefix); links
  are scoped to those program ids. Unrelated BPF on the host cannot create a
  false drift.
- `aya::programs::loaded_programs()` is the stable program seam. An `Err` item
  (e.g. insufficient privilege) means `UNKNOWN`, never an empty clean
  inventory. `loaded_links()` is public but `#[doc(hidden)]` in aya 0.13
  (upstream issue 645); this is documented as a limitation.
- Truncated/failed walks suppress **inferred** absence (a missing id could have
  been omitted), but an **explicitly seen** unexpected id is measured drift and
  outranks an unreadable dimension. `Matched` requires both walks complete.
- The reduction is pure and read-only: it never reattaches, unloads, repairs or
  changes kernel state. `ReconciliationReport::summary()` prints only counts,
  ids and `read-only`, never another process's program name.
- `main.rs` folds the two claims (`bpf_program_inventory`,
  `bpf_link_inventory`) into the same telemetry tick and logs a warning on
  `DRIFT`/`UNKNOWN`. It replaced the previous blanket
  `CoverageClaim::unknown("live_hook_reattach_check")`.

Tests (17 passed, 0 failed): `tests/phase5_loader.txt`. Covers match, missing
program, unexpected Warden program, irrelevant other-agent program, missing
link, out-of-scope link, unreadable walk, truncated walk, scope preservation of
limits and bounded accounting.

## Limitations

- Perf-event attachments (kprobes/tracepoints) may not expose a BPF link id;
  the program dimension still covers them, the link dimension may legitimately
  be empty. Continuous reattachment is NOT claimed.
- Kernel walks are not atomic with respect to other processes. A transient
  drift can be observed and is reported as a fact of the reading; the next tick
  re-reads. No automatic action follows.
- Program-name scoping misses a future program renamed away from `warden_`.
  That would be reported as an unrelated program, not as Warden drift.

## Verdict

`COMPLETE_WITH_LIMITATIONS` — drift and unreadability are explicit, bounded and
read-only; link enumeration depends on a hidden aya API and perf-event links
may not be enumerable.

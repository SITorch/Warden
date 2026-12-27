# Preparation — E-09 forced `map_full` live insert-refusal diagnostic

status=`NOT_RUN — diagnostic design and authorization request only; no diagnostic build or fault injection performed`

> **Authorization gate.** The frozen rc.11 object must not be changed. A
> diagnostic object, test injector, or altered userspace build requires
> separate written authorization under §5 and must be produced outside the
> frozen artifact, object, SBOM, and qualification evidence paths. Until then
> the live refusal row stays `NOT_RUN`. Diagnostic evidence on a modified
> object cannot qualify the frozen artifact; see §7.

## 1. What is already proven and what is not

E-09 is closed **for code only**. The final security verification records:

- `WARDEN_EGRESS_MAP_FULL` is slot 3 of the six-slot `egress_stats` array
  (`src/egress.rs::STAT_MAP_FULL`, ABI in `bpf/warden.h`/`bpf/warden.bpf.c`).
- A refused userspace egress rule insert now calls `EgressStatsWriter::note_map_full()`
  exactly once, at the refusal itself, before rollback. The writer checks the
  increment and reads slot 3 back; rollback bookkeeping does not increment it.
- Unit tests pass (fake map/stats, plus existing rollback tests):
  `refused_insert_records_a_single_map_full_counter`,
  `refused_insert_during_reload_records_a_single_map_full_counter`,
  `successful_sync_does_not_record_a_map_full_counter`.
- No live armed insert refusal has been produced on the frozen rc.11
  artifact/object. That is the open row.

References: [final security verification](../../security/PRQ_FINAL_SECURITY_VERIFICATION.md),
[egress source](../../../src/egress.rs), [loader wiring](../../../src/loader.rs),
[eBPF header](../../../bpf/warden.h).

## 2. Why a validated config cannot simply fill the map

Under the supported configuration path the refusal is shielded by capacity
management:

| Map | Frozen capacity | Guard before insert |
|---|---|---|
| `egress_policy` (`EGRESS_POLICY_MAX`) | 1024 keys | `EgressPolicy::plan()` deduplicates keys (including companion `port=0` hint keys) and returns an error if the desired set exceeds 1024; `--check` refuses over-capacity static deny rules |
| `egress_lpm_v4` / `egress_lpm_v6` (`EGRESS_LPM_MAX`) | 4096 entries each | `LpmPolicyState::plan()` refuses a desired static set above 4096; during static sync, dynamic TTL rules (`expires_ns != 0`) are evicted to make room rather than letting E2BIG occur |

Consequently, no static configuration using only documented capacity was
identified that reliably reaches a kernel `insert()` failure on the frozen
object. Load-time map replacement/allocation failures and dynamic-rule paths are
not a deterministic, reproducible qualification stimulus.

## 3. Candidate diagnostic approaches

All options require explicit authorization and a separate worktree/output
directory. Never edit `bpf/warden.bpf.c`, `bpf/warden.h`, `src/`, the frozen
binary, object, SBOM or `bpf/.built-from` in place; never run `make bpf`,
rebuild `target/release/warden`, or run `scripts/sync_provenance.py` for the
frozen artifact as part of this work.

| Option | Method | Determinism and trade-offs | Recommendation |
|---|---|---|---|
| A | Diagnostic eBPF object built in a separate worktree with a reduced `egress_policy` (or LPM) `max_entries`, keeping the Rust userspace capacity constants unchanged, plus a diagnostic userspace binary paired with it | Deterministic: the second inserted key fails with kernel map-full/E2BIG; rollback and slot-3 read-back can be checked end-to-end. Object/binary hashes differ from the frozen artifact; requires BPF build toolchain and disposable kernel | Preferred for exercising the kernel/userspace refusal path |
| B | Controlled userspace injector on the frozen binary/object (e.g. an authorized test-only syscall/library shim that returns E2BIG once for the chosen `bpf()` map update, or an externally pre-filled map) | Keeps frozen bytes but adds an external artifact or map-state race; pre-filling by an external tool is racy/unsupported, and a syscall shim tests a different call boundary. Evidence class must be defined by the adjudicator | Optional only if the approver requires the frozen binary specifically and accepts injector evidence |
| C | Unit-test doubles (`FakeMap`/`FakeStats`) | Already exists and is not live | Not a live diagnostic |
| D | Trying to race map capacity with dynamic entries/config reloads | Non-deterministic and can disturb host policy | Do not use |

## 4. Recommended diagnostic design (Option A)

**Objective:** on a disposable Linux host with a kernel supporting the frozen
object's features (same disposable Debian 13 image family as the campaign),
produce one deterministic refused `egress_policy` insert and observe the
rollback plus exactly one increment of `egress_stats[3]`.

**Artifacts (isolated, never overwriting frozen paths):**

1. A diagnostic eBPF object built in an isolated worktree/output directory from
   the rc.11 source with one controlled capacity delta, for example
   `egress_policy` max entries = 1 (with matching userspace test expectation
   only if needed for the harness; product constants remain unchanged). Record
   full compile command, compiler/BPF toolchain versions, source diff, and
   SHA-256 of the diagnostic object.
2. A userspace test harness that loads the diagnostic object and drives the
   existing `sync_with_stats` path: seed one valid deny rule, then trigger a
   two-rule update (or a two-key plan due to the `port=0` hint). Keep the
   diagnostic binary/harness separate from the frozen `target/release/warden`;
   record its hash and diff.
3. A read-only observation script/tool (e.g. `bpftool map dump` or the health/
   stats surface) that captures `egress_stats[3]` before and after, plus the
   live `egress_policy` contents to confirm rollback restored the prior
   generation.

**Expected sequence:**

1. Start a clean baseline with one accepted rule; read `egress_stats[3] == 0`.
2. Attempt the update whose desired key set exceeds the diagnostic cap.
3. The kernel refuses an insert; userspace returns an error, logs the refusal,
   and must not leave a partial policy (`ready` degraded/old policy preserved
   per rollback contract).
4. `egress_stats[3]` increases by exactly 1 for that failed operation.
5. A subsequent successful sync (within capacity) does not increase slot 3.
6. A repeated failed attempt under a fresh baseline increments by exactly 1
   again; rollback operations do not add counts.
7. Clean up the disposable host and transient maps/units; record cleanup.

**Negative/control checks:** successful sync leaves slot 3 at 0; failed remove
or unrelated rollback does not increment slot 3; map contents after failed
update equal the previous accepted generation; no unrelated counters are
corrupted.

## 5. Explicit authorization request (to be completed before any work)

Answer each field; an unanswered field means **no authorization**.

| Field | Required answer |
|---|---|
| Authorizing owner and date (UTC) | |
| Approve Option A diagnostic object build? (`yes`/`no`) | |
| Approve paired diagnostic userspace binary/harness? | |
| Option B frozen-object injector instead? (`yes`/`no`, if A is declined) | |
| Isolation: separate worktree/path for source and outputs, no edits to frozen files | |
| Disposable host identity and kernel (`uname -a`, `/etc/os-release`) | |
| Scope and duration of the run | |
| Data/evidence classification and publication/redaction rules | |
| Cleanup and rollback procedure | |
| Evidence reviewer / qualification authority | |
| Confirmation that this diagnostic does **not** change the frozen artifact/object/SBOM and will not by itself mark the frozen row `PASS` without adjudication | |

Before building anything, record the frozen artifact/object/SBOM hashes from
the [preparation index](./README.md) and verify after the run that they are
unchanged. Do not touch historical soak VM `w-rc10-closeout-deb13`, production systems, or
the public repository's frozen files.

## 6. Evidence to capture and validity rules

Capture in a controlled directory outside the public repo: authorization
record; worktree diff and build toolchain identity; hashes of diagnostic and
frozen artifacts; host kernel/toolchain; full test commands and timestamps;
`egress_stats[3]` before/after values with reads verified; map dump showing
rollback state; failure message text from the insert; successful-sync control;
cleanup and post-run frozen-hash verification. Redact unrelated host data.

- **PASS (diagnostic check):** deterministic refused insert observed on the
  authorized diagnostic build, exactly one slot-3 increment per refusal, no
  increment on success/rollback bookkeeping, rollback state verified, all
  evidence present and frozen hashes unchanged.
- **FAIL:** no refusal, zero or multiple increments for one refusal, corrupted
  rollback/state, counter read-back mismatch, or an unexpected side effect.
- **BLOCKED / NOT_RUN:** authorization or required host/toolchain absent.
- **INVALID:** frozen files changed, unauthorized host/path used, diagnostic
  identity not recorded, or scope changed after start.

## 7. Status boundary

The frozen rc.11 object cannot be requalified by an unapproved edit. Even a
successful Option A diagnostic is evidence about the **mechanism on a modified
object**; only Option B or another approved method that uses the unmodified
frozen artifact could speak directly to the frozen artifact's live behavior,
and its evidence class must be accepted by the qualification authority before
any row changes. As of this package the row **E-09 forced `map_full` live
insert refusal** remains `NOT_RUN` on the frozen object and no diagnostic
object has been built.

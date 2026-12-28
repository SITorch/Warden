# Qualification preparation package — WARDEN `v0.1.0-rc.12`

status=`NOT_RUN — preparation only; no blocked execution authorized or performed; production remains NOT QUALIFIED`

This directory contains **docs-only, status-neutral preparation** for the four
remaining `NOT_RUN` qualification items of the Release Candidate 12 candidate.
It does not execute any test, change any status, promote any harness result, or
modify the frozen candidate artifact, eBPF object, SBOM, or any VM. No rc.12
qualification campaign or soak has been executed. The historical rc.10 24 h
synthetic soak completed `FAIL` (solely on `soak.memory`), rc.10 is frozen, and
its raw evidence remains under
`evidence/rc10-qualification-campaign/rc10-soak-24h/result/`; that historical
result does not transfer to rc.12. The historical rc.11 candidate (`aff6aafa…` /
object `45d1cd2f…`) had every privileged row `NOT_RUN`; its candidate artifact
and statements apply only to rc.11 and do not transfer. The four items below
remain `NOT_RUN` on rc.12.

> Nothing in this package authorizes a run. Each document has an explicit
> authorization gate; a run may start only when every required input in that
> document is supplied and recorded. Merely reading or merging this package
> changes no qualification status. Production remains **`NOT QUALIFIED`**.

## Preparation snapshot (unchanged candidate identity)

| Item | Value |
|---|---|
| Candidate | `0.1.0-rc.12` (unpublished, untagged, unqualified source candidate) |
| Portable candidate binary | 11,535,288 bytes, SHA-256 `c71522d24f83b1ce35b9a5e0c965369655a8f3eb86093a65381994b5053c2e1b` (portable build with Zig 0.14.1 targeting glibc 2.34; highest required symbol `GLIBC_2.34`) |
| eBPF object | 2,239,312 bytes, SHA-256 `45d1cd2f74d73e1903445ea76b2403329e33b627345b0fd6f9127f9865133dda`, FNV-1a `83cad63398ba88b5` |
| Source digest | `1dc5fa9bcb80ae9e8f0b487ea12be942d1446909a524d382d72b0d750281ebd6` |
| SBOM | SHA-256 `4d7b2fc82c83c31671721109d288323c7f63f3837154f77426a7c72ea5732154` |
| Synthetic 24 h soak | **`NOT_RUN`** on rc.12 — no rc.12 soak has been started; `docs/release/RC12_SOAK_PLAN.md` pre-registers the unchanged `RC2_SOAK_PLAN.md` §4 criteria. Historical `RC11_SOAK_PLAN.md` is the rc.11 pre-registration; no rc.11 soak was started. Historical rc.10 soak completed `FAIL` solely on `soak.memory` (+27.4% vs unchanged ≤25% bound; other 14 criteria `PASS`) and does not transfer |
| Production decision | `NOT QUALIFIED` |

These values must match `bpf/.built-from`, the staged files, and the recorded
evidence at execution time. Any mismatch invalidates the run before it starts.

## The four blocked items and their preparation documents

| # | Qualification row (currently `NOT_RUN`) | Preparation document | Required input before any run |
|---|---|---|---|
| 1 | Live production WardenCloud/SENTINEL delivery | [Production WardenCloud/SENTINEL delivery runbook](./production-wardencloud-sentinel-delivery.md) | Written authorization, endpoint/tenant, credentials/CA, test-data permission, egress and a disposable or approved host |
| 2 | E-09 forced `map_full` live insert refusal | [E-09 forced map_full diagnostic design and authorization request](./e09-forced-map-full-diagnostic.md) | Explicit authorization for a separate diagnostic object/injector (or an approved frozen-object fault-injection run), separate worktree/output paths, and a disposable host |
| 3 | Official Phase 4 TP/FN/TN/FP adjudication | [Official Phase 4 adjudication evidence package](./phase4-official-adjudication-package.md) | Independent adjudicator/workflow, pre-registered counting rules, evidence-class authorization and acceptance of the candidate evidence boundary |
| 4 | 24 h real-environment false-positive/availability measurement | [24 h real-environment measurement pre-registration](./real-environment-24h-measurement-preregistration.md) | Authorized real host/access, approved observation window, baseline/traffic declaration, data-handling approval and mandatory pre-start fields completed |

All four runs remain `NOT_RUN` as of this preparation snapshot.

## Shared rules for every run

- **Frozen bytes.** Do not run `make bpf`, rebuild `target/release/warden`, or
  run `scripts/sync_provenance.py` as part of this preparation. The artifact,
  object, SBOM and qualification evidence bytes must not change. A diagnostic
  build (item 2) is allowed only under separate, explicit authorization and
  must never overwrite the frozen files.
- **Do not touch historical soak VM.** The historical rc.10 soak VM
  `w-rc10-closeout-deb13` is preserved with `/var/lib/warden-soak/out` intact
  after the rc.10 24 h soak result was exported and analyzed. Do not
  reconfigure, restart, or delete it; the remaining four items do not authorize
  a soak rerun or any change to that VM. Any rc.12 synthetic soak requires its
  own fresh disposable VM and pre-registration under
  `docs/release/RC12_SOAK_PLAN.md`.
- **No invented access.** Never invent endpoints, tenant identifiers, keys,
  certificates, test data, or credentials. If an input is absent, the item
  stays `NOT_RUN`/blocked. Production WardenCloud/SENTINEL, live customer hosts
  and real-environment tests require explicit authorization first.
- **Safe defaults.** Use `mode = "observe"`, `arm = false`, keep local-only
  integrations disabled unless the specific authorized test enables them, and
  use a disposable or approved non-critical host. Do not enable destructive
  remote commands for qualification tests unless separately authorized and
  explicitly in scope.
- **Honest status.** Record `PASS`, `FAIL`, `BLOCKED`, `SKIP`, `PARTIAL` or
  `NOT_RUN` per check; never upgrade a blocked or skipped check. A harness
  execution is not official Phase 4 TP/FN/TN/FP evidence, and a preparation
  document is not qualification evidence.
- **Evidence hygiene.** Retain structured raw logs, commands, tool hashes and
  timestamps in a controlled location; publish only redacted, reviewed
  summaries. Never commit secrets, private keys, raw customer data, local home
  paths, private hostnames/IPs, or raw generated evidence to the public
  repository. Do not commit `.claude/`, `scratch/`, `__pycache__/`,
  `fuzz/corpus`, or permission-denied/untracked leftovers.
- **No self-adjudication.** The owner of a run cannot declare official Phase 4
  adjudication or upgrade the production decision alone. Changes to status or
  claims require the responsible qualification authority and recorded review.

## Related current records

- [Known limitations](../WARDEN_FINAL_KNOWN_LIMITATIONS.md)
- [Kernel compatibility and qualification matrix](../PRQ_05_KERNEL_COMPATIBILITY_MATRIX.md)
- [Production qualification decision](../WARDEN_FINAL_PRODUCTION_QUALIFICATION.md)
- [SENTINEL integration report](../PRQ_05_SENTINEL_INTEGRATION_REPORT.md)
- [Public live-validation runbook](../WARDEN_PUBLIC_LIVE_RUNBOOK.md)
- [RC.12 24 h soak pre-registration](../RC12_SOAK_PLAN.md)
- [Historical RC.11 24 h soak pre-registration](../RC11_SOAK_PLAN.md)
- [Historical RC.10 24 h soak pre-registration and result](../RC10_SOAK_PLAN.md)
- [Final security verification (E-09 code status)](../../security/PRQ_FINAL_SECURITY_VERIFICATION.md)
- [Cloud ingest contract](../../CLOUD_INGEST_CONTRACT.md)
- [Example configuration](../../../config/warden.toml)

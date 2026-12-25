# Qualification preparation package — WARDEN `v0.1.0-rc.10`

status=`NOT_RUN — preparation only; no blocked execution authorized or performed; production remains NOT QUALIFIED`

This directory contains **docs-only, status-neutral preparation** for the four
remaining `NOT_RUN` qualification items of the Release Candidate 10 candidate.
It does not execute any test, change any status, promote any harness result, or
modify the frozen candidate artifact, eBPF object, SBOM, or soak VM. The
24 h synthetic soak completed `FAIL` (solely on `soak.memory`) and rc.10 is
frozen; raw evidence is under
`evidence/rc10-qualification-campaign/rc10-soak-24h/result/`. The four items
below remain `NOT_RUN`.

> Nothing in this package authorizes a run. Each document has an explicit
> authorization gate; a run may start only when every required input in that
> document is supplied and recorded. Merely reading or merging this package
> changes no qualification status. Production remains **`NOT QUALIFIED`**.

## Preparation snapshot (unchanged candidate identity)

| Item | Value |
|---|---|
| Candidate | `0.1.0-rc.10` (unpublished, untagged, unqualified source candidate) |
| Portable candidate binary | 11,155,672 bytes, SHA-256 `9a08ad491601a9ef9000f371316d7ceef47e1136a985f54b502a8607fe561596` |
| eBPF object | 2,249,120 bytes, SHA-256 `c050b2e61ce9b66f0e5545956398e2cd04d8f245cee4fb4df3adb1da842d4db6`, FNV-1a `c05189a4cf75ef6d` |
| Source digest | `2b64f01cdfd2cd7fd4df3e569d9b9a827b455c0dd144a35455354819714f4be3` |
| SBOM | SHA-256 `dbdea939e37899cebb16cca7c1093d6e2114e01fa2ac475d4eae7610df3d5b1b` |
| Synthetic 24 h soak | **`FAIL`** on frozen rc.10 — solely `soak.memory` (+27.4% vs unchanged ≤25% bound: baseline 56,484 KB → final 71,964 KB, max 73,184 KB, tail slope 478.28 KB/h; other 14 of 15 criteria `PASS`, 1,441 samples, actual 86,499 s; run 2026-12-23T22:43:37Z to planned end 2026-12-24T22:44:14Z; raw evidence under `evidence/rc10-qualification-campaign/rc10-soak-24h/result/`) |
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
- **Do not touch the soak VM.** The synthetic soak VM
  `w-rc10-closeout-deb13` is preserved with `/var/lib/warden-soak/out` intact
  after the 24 h soak result was exported and analyzed. Do not reconfigure,
  restart, or delete it; the remaining four items do not authorize a soak
  rerun or any change to that VM.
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
- [RC.10 24 h soak pre-registration and result](../RC10_SOAK_PLAN.md)
- [Final security verification (E-09 code status)](../../security/PRQ_FINAL_SECURITY_VERIFICATION.md)
- [Cloud ingest contract](../../CLOUD_INGEST_CONTRACT.md)
- [Example configuration](../../../config/warden.toml)

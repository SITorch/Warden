# Qualification preparation package — WARDEN `v0.1.0-rc.14`

status=`NOT_RUN — preparation only; no blocked execution authorized or performed; production remains NOT QUALIFIED`

This directory contains **docs-only, status-neutral preparation** for the four
remaining `NOT_RUN` qualification items of the Release Candidate 14 candidate.
It does not execute any test, change any status, promote any harness result, or
modify the frozen candidate artifact, eBPF object, SBOM, or any VM. No rc.14
qualification campaign or soak has been executed. The historical rc.13 candidate (`3e90970e…` / object `45d1cd2f…`) had every privileged row `NOT_RUN` and no rc.13 soak was started; its artifact and statements apply only to rc.13 and do not transfer. The historical rc.10 24 h
synthetic soak completed `FAIL` (solely on `soak.memory`), rc.10 is frozen, and
its raw evidence remains under
`evidence/rc10-qualification-campaign/rc10-soak-24h/result/`; that historical
result does not transfer to rc.14. The historical rc.12 candidate (`c71522d2…` /
object `45d1cd2f…`) had every privileged row `NOT_RUN` and no rc.12 soak was
started; its candidate artifact and statements apply only to rc.12 and do not
transfer. The historical rc.11 candidate (`aff6aafa…` / object `45d1cd2f…`) had
every privileged row `NOT_RUN`; its candidate artifact and statements apply
only to rc.11 and do not transfer. The four items below remain `NOT_RUN` on
rc.14. Separately, the earlier five-kernel guest matrix was executed on the
since-superseded rc.14 artifact `25208d21…` / object `aa3449fd…` in disposable
VMs and failed overall (3 PASS / 2 FAIL; 1,258 PASS / 2 FAIL / 0 BLOCKED;
Debian 13 and Rocky Linux 9.9 failed solely on `privileged.xdp_cgroup`,
verifier `ENOSPC`/`StorageFull`), as recorded in
[`PRQ_05`](../PRQ_05_KERNEL_COMPATIBILITY_MATRIX.md) §1.2.1; that result does
not transfer to the rebuilt object. On the rebuilt artifact/object, focused
disposable-VM validation passed `xdp_cgroup_privileged` and `preopened_fd_guard`
on Debian 13 and Rocky Linux 9.9 (subsumed by the full matrix), and the full
five-kernel guest matrix PASSed all five rows in five fresh disposable VMs (all
deleted after the run; no protected VM touched): Debian 12, Debian 13, Rocky
Linux 9.9, Ubuntu 22.04 and Ubuntu 24.04, each 252 PASS / 0 FAIL / 0 BLOCKED,
total 1,260 PASS / 0 FAIL / 0 BLOCKED (`evidence/rc14-kernel-matrix-rebuilt/`;
[`PRQ_05`](../PRQ_05_KERNEL_COMPATIBILITY_MATRIX.md) §1.2.2). The four blocked
preparation items below, standalone exhaustive egress, standalone kill-responder
edge matrix, bare-host, clean-host and soak rows remain `NOT_RUN`, and
production remains `NOT QUALIFIED`.

> Nothing in this package authorizes a run. Each document has an explicit
> authorization gate; a run may start only when every required input in that
> document is supplied and recorded. Merely reading or merging this package
> changes no qualification status. Production remains **`NOT QUALIFIED`**.

## Preparation snapshot (recorded candidate identity)

| Item | Value |
|---|---|
| Candidate | `0.1.0-rc.14` (unpublished, untagged, unqualified source candidate) |
| Portable candidate binary | 11,553,136 bytes, SHA-256 `8d7a2ddc0f84d111df3c3dcefa32e29edc93d6a66f41eddb3c66561dfd234a1d` (portable build with Zig 0.14.1 targeting glibc 2.34; highest required symbol `GLIBC_2.34`) |
| eBPF object | 2,190,632 bytes, SHA-256 `78e64fe579828bec8d1f9cd5fbe283073fd2b867591a6361247da8975a8a4f90`, FNV-1a `7cc7028511f5bce3` |
| Source digest | `140beb3c2180e15e2c9e5528fea42fae9d34e85db5efb2ca953b8dd9cc0e5867` |
| SBOM | SHA-256 `8171e7477fb5e1f9b3ea0a8e1b96a351d751597017973a5de77c3cc72c4ba0b7` |
| Synthetic 24 h soak | **`NOT_RUN`** on rc.14 — no rc.14 soak has been started and no rc.14 soak preregistration exists. Historical `RC13_SOAK_PLAN.md` is the rc.13 pre-registration only (no rc.13 soak was started); historical `RC12_SOAK_PLAN.md` and `RC11_SOAK_PLAN.md` are the rc.12/rc.11 pre-registrations (no rc.12/rc.11 soak was started). Historical rc.10 soak completed `FAIL` solely on `soak.memory` (+27.4% vs unchanged ≤25% bound; other 14 criteria `PASS`) and does not transfer |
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
  a soak rerun or any change to that VM. Any rc.14 synthetic soak requires its
  own fresh disposable VM and a new rc.14 pre-registration; no rc.14 soak
  preregistration exists in this tree.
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
- [Historical RC.13 24 h soak pre-registration](../RC13_SOAK_PLAN.md)
- [Historical RC.12 24 h soak pre-registration](../RC12_SOAK_PLAN.md)
- [Historical RC.11 24 h soak pre-registration](../RC11_SOAK_PLAN.md)
- [Historical RC.10 24 h soak pre-registration and result](../RC10_SOAK_PLAN.md)
- [Final security verification (E-09 code status)](../../security/PRQ_FINAL_SECURITY_VERIFICATION.md)
- [Cloud ingest contract](../../CLOUD_INGEST_CONTRACT.md)
- [Example configuration](../../../config/warden.toml)

# WARDEN MISSION 16 — initial work matrix

Timestamp: 2026-11-23T14:24:28Z
Repository: `/home/anonymous/Desktop/Project`
HEAD: `8c813d5910c4c705ea4131baa8aeb922bd1d3e85`, branch `main`
Baseline: 193 pre-existing modified/untracked paths (`M16_00_initial_git_status.txt`).
No destructive git operation, commit, push, reset, clean, or checkout was performed.

Classification legend:
- **verified** — existing evidence/test directly supports the claim
- **insufficient** — implemented but evidence is partial or historical only
- **partial** — some required behavior exists, gaps remain
- **missing** — no implementation found
- **blocked** — concrete external prerequisite unavailable

| Workstream | Existing state | Evidence | Remaining work | Risk | Planned action |
|---|---|---|---|---|---|
| Repository/architecture audit | partial | M15 report, source tree, CI, Makefile, systemd units | final map with 17 components and data flow | low | complete Phase 1 map, preserve M15 |
| M15 reconciliation | verified | M15 report + `evidence/m15/` + source spot checks | none beyond preserving evidence | low | no rewrite; baseline recorded |
| Canonical config model | partial | `src/config.rs` 4249 lines, `Config::load/validate/safe_default` | version field, profiles, engine operations | medium | extend existing `Config`; no second engine |
| Profiles / simple+advanced UX | missing | none found in `src/` or docs | five real profiles, capability-aware, explainable | medium | add `config_engine` module using `Config` |
| Installer wizard / unattended | partial | `Makefile install/uninstall`, systemd units | guided CLI, preview, self-test, backup/rollback | medium | extend existing install tooling with safe script |
| Validator/dry-run/migration/drift/rollback | partial | `--check`, `--strict`, `--explain` dry run; no config migration/drift | dedicated operations, JSON, tests | medium | add CLI operations over same engine |
| Kernel/env capability detection | verified/partial | `doctor.rs`, `btf_compat.rs`, M15 VM evidence | consolidate machine-readable snapshot | low | expose reusable host facts; preserve statuses |
| eBPF/BPF-LSM validation | verified in one VM | M15 live evidence, six hooks | re-run only if VM usable; do not recreate | medium | reproduce safe checks if available |
| Network defense | verified/partial | M15 source + VM traffic, C2 tests, coverage matrix | review attribution/accounting claims | low | audit and document limitations |
| SENTINEL end-to-end | partial/historical | bridge/deliver code, M15 stored-event tests, `live_bridge_check.py` | live platform boundary remains external | medium | controlled fixture tests; mark live BLOCKED |
| Clock lineage | verified | M15 sealed lineage + whole-batch rejection | no redesign | low | preserve and reference |
| Performance/soak | missing | M15 explicitly UNKNOWN | safe measured baseline/soak or precise blocker | medium | attempt isolated VM measurement; no invented numbers |
| Resource/fault tolerance | partial | systemd limits, spool, retry, drop counters | verify bounded behavior and degradation | medium | review + tests where safe |
| Security audit/threat model | partial | `docs/security/warden_threat_model.md` | final findings, privilege/parser/dependency review | medium | append M16 findings, fix small issues |
| Doctor/health/diagnostics | verified/partial | doctor/health code, M15 six-hook reporting | wire config engine facts into diagnostics | low | extend without duplicating |
| Automated regression/CI | verified/partial | 707 tests, CI gates; clippy baseline currently fails on rustc 1.95 | fix 5 clippy findings, add engine tests | medium | preserve failure evidence, rerun |
| Documentation/governance/release | partial | README, DESIGN, coverage matrix, LICENSE, SECURITY.md | operator guide, config reference, release notes | low | append new docs; no license decisions |
| Final gate | missing for M16 | M15 gate only | consolidated M16 gate with exact evidence | medium | run actual repo tooling after changes |

## Dependency-aware execution order

1. Baseline/evidence capture (done) → 2. small pre-existing clippy fixes → 3. schema version + config engine profiles/operations → 4. CLI wiring and tests → 5. installer/self-test script and tests → 6. diagnostics/doc updates → 7. safe VM validation if available → 8. performance/soak attempt or exact blocker → 9. security/release docs → 10. consolidated gate → 11. final report and operator guide.

No step may delete, rewrite, or re-label M15 evidence.

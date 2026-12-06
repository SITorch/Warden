# Security and abuse-case review

## Scope
Source-level and test-level review of campaign changes only. No live exploitation, privileged kernel exercise, or production review was performed.

## Trust boundaries reviewed

| Boundary | Control | Failure behavior |
|---|---|---|
| Config file substitution | Held parent descriptor, `O_NOFOLLOW`, opened-inode owner/type/mode checks | Refuse to load; never read a different inode after validation |
| Config file publication | Exclusive unpredictable temp, descriptor `fchmod`, `renameat`, fsync | Refuse to republish group/world-writable modes; restore original on migration failure |
| Spool integrity | Trusted append, same parent/same inode validation, separate `spool_failed` counter | Report durable-storage failure distinctly from remote delivery failure |
| Hook attachment | Per-hook state, pair completeness, LSM link rollback | Degrade that half/pair; never claim a partial LSM set as fully enforced |
| Telemetry state | Verified/Unknown/Unsupported claims, honest reduction | UNKNOWN remains visible; positive loss counters degrade the state |
| Detection output | One `judge_and_drain` seam in fixed order | No branch can be skipped by an early continue; no signal is judged twice |
| Actor identity | `(pid, starttime)` where measured | Recycled PID cannot inherit prior evidence; missing start time stays unresolved |

## Abuse cases considered

1. **Final-component symlink swap during config load.** Refused by `O_NOFOLLOW` and opened-inode validation; descriptor is held across checks.
2. **Group/world-writable legacy config inherited by migration.** The validator reports it; migration/rollback clamps published mode to `0600` and refuses to republish an unsafe mode.
3. **Optional probe symbol hidden by kernel.** Per-half `Failed` state, warning, degraded telemetry claim; core sensors continue.
4. **Partial LSM attach.** Confirmed links are rolled back; the agent does not present a partially enforced policy as complete.
5. **Benign-context exemption of a tamper-shaped event.** Visibility ledger counts the observation before the verdict, so exemption cannot erase the trace.
6. **PID recycling across persistence stages.** A new start time creates a new actor; cross-event claims are not inherited by the next occupant of a pid.
7. **Silent pipeline loss.** Delivery loss, spool failure, quarantine, ring drops, and missing counters are each distinct claims; quiet output is not a pass.
8. **Secret or payload leakage.** Telemetry and findings remain metadata-only. Tests assert that wire forms do not contain `api_key`, `X-API-Key`, `secret`, or `token`.
9. **Unbounded state.** Existing bounded trackers are reused. New state is a pair of saturating counters, per-hook enums, and bounded start-time fields; no unbounded queue or second engine was added.
10. **Duplicate detection/correlation engines.** No new detector, correlation engine, or runtime was introduced. Phase 5 consolidates existing drains; Phase 4 is a counter at the existing dispatch point.

## Concurrency and ordering
- The event loop remains single-threaded; no new shared mutable engine was added.
- Counters use `Cell` with saturating updates.
- Descriptor-held operations avoid parent re-resolution races.
- Fixed drain order prevents response duplication.

## Residual risk
Kernel qualification, live tamper exercise, production reload races, and deployment sandbox re-verification remain outside this campaign. These are recorded in `limitations/limitations_and_deferred_gates.md`.

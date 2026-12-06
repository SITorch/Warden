# WARDEN Runtime Hardening Assessment

Scope: source-level and unprivileged process-level review of the current tree.
No live service, privileged transition, reload race, or production deployment
was exercised.

## 1. Existing controls reused

| Area | Existing control | Campaign position |
|---|---|---|
| Service boundary | `ExecStartPre = warden --check --config ...` | Preserved; process-level `--check` path verified after fixture hardening |
| Restart policy | `StartLimitIntervalSec`, `StartLimitBurst`, deadman unit | Reviewed only; not re-qualified |
| Capability declarations | Unit file restricts high-risk capabilities | Reviewed only; not expanded |
| Bounded queues/rate limits | Existing detector and network trackers | Reused; no parallel runtime added |
| Detection-only default | No automatic enforcement expansion | Unchanged and explicitly authorized as NOT AUTHORIZED |

## 2. Trusted I/O improvements

- Config reads go through `TrustPolicy::config()`, which refuses final-component symlinks, wrong owners, non-regular files, and group/world-writable modes.
- `--check` / validator reads use `TrustPolicy::audit()` so the same inode is audited, while a loose mode is reported as a diagnostic instead of blocking the validator.
- Migration and rollback clamp inherited loose modes to `0600` before publication and refuse to republish an unsafe mode.
- Spool opens use `TrustPolicy::spool()`; durable-storage failures are counted separately as `spool_failed`.

## 3. Config validation discipline

- `validate_file` obtains text and mode from one opened descriptor, not from a second path lookup.
- Unread keys remain diagnostics; strict mode behavior is unchanged.
- Process-level fixtures create a private `0700` directory and `0600` config, matching real install expectations instead of weakening the loader for `/tmp`.

## 4. Signal/reload/shutdown boundary

No new signal handler, reload path, or shutdown behavior was introduced. The
event loop still drains and flushes delivery before shutdown reporting, so
"0 waiting" cannot be reported while data is still in memory. No live HUP/reload
race was tested.

## 5. Error-path honesty

- Optional probe failures are recorded per hook and do not abort the agent.
- Incomplete LSM attachment rolls back confirmed links.
- Unmeasured telemetry stages stay UNKNOWN.
- Missing identity stays unresolved.
- Delivery loss, spool failure, and quarantine remain distinct.

## 6. Privacy review

Telemetry and findings remain metadata-only. Tests assert that serialized wire
forms do not contain `api_key`, `X-API-Key`, `secret`, or `token`. No full
payload, environment, file content, or config body is logged by the new paths.

## 7. Build-environment note

`/home` reached 100% capacity during validation. To continue without deleting
`target/`, evidence, or owner WIP, only Cargo's generated
`target/debug/incremental` cache was moved to
`/tmp/opencode/warden-home-target-incremental` and replaced with a symlink. The
authoritative full suite then ran in the normal target tree so path-derived
fixtures remained valid.

## 8. Residual gaps

- No kernel qualification.
- No live production testing.
- No production readiness grant.
- No enforcement expansion.
- No systemd sandbox re-verification beyond source review.
- No proof that optional internal-function probes exist on the deployment kernel.

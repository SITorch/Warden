# Campaign limitations

Campaign: `WARDEN-TRUST-ANTI-TAMPERING-DETECTION-EXPANSION-01`

## Not tested or unsupported

- No privileged BPF attach, kernel enforcement, live Sentinel endpoint, firewall, egress expansion, service restart or host modification was performed.
- Kernel/live qualification remains `NOT_TESTED`; production readiness remains `NOT GRANTED`; automatic enforcement remains `NOT AUTHORIZED`.
- Live detection efficacy, true-positive/false-positive rates and host-specific coverage are `UNKNOWN`.

## Visibility limits

- FILE events carry only a leaf name; ambiguous leaves are not attributed to a tracked artifact.
- ACCESS events carry `(dev, ino)` and intent, not a path or contents. Write intent is not a confirmed modification.
- No content-level persistence visibility: lines appended to profiles, sudoers, authorized_keys or scripts are `NOT_TESTED`/`UNSUPPORTED` unless the resulting artifact shape is seen by an existing hook.
- Rename-into installs, symlink enablement, in-memory-only persistence and most loader/user-site hooks remain partial or unsupported.
- Pre-armed writable mappings are not revoked by the existing LSM hook; this pre-existing gap is documented, not closed.
- Ring loss, PID recycling, unreadable `/proc`, missing start time and expired state lower confidence or become explicit gaps.

## Filesystem limits

- Parent creation is path-based before the secure walk.
- Group-writable agent-owned parents are accepted by the shared policy.
- `fchmod` cannot revoke an already-open fd.
- `renameat2` fallback is non-atomic.
- Replay duplication windows remain on retry after partial queueing or archive-sync failure.
- Config-engine migrate/rollback/snapshot/backup and heartbeat sequence paths retain separate path-based seams.
- Startup config load precedes `run()`, so a load-refusing degradation may prevent the integrity finding from being emitted.

## Evidence discipline

A clean tracker is not a clean host. `UNKNOWN`, `INCOMPLETE`, `UNAVAILABLE` and unresolved identity are never rendered as clean or high-confidence. No claim in this campaign is promoted beyond its measured evidence status.

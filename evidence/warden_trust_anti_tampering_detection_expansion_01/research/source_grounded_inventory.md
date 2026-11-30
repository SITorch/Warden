# Source-grounded inventory and gap findings

Campaign: `WARDEN-TRUST-ANTI-TAMPERING-DETECTION-EXPANSION-01`

All findings below were read from the verified `warden(20261129-172154).zip` baseline and re-checked against the working tree before implementation. Historical reports, GitHub `main`, older ZIPs and worktrees were treated as context only.

## Trust boundaries

- `src/secure_fs.rs` already had descriptor-aware final-component opens, opened-inode validation, exclusive temp publication, rename and fsync outcomes.
- Residual gap: path-based parent re-resolution in `parent_and_name()` could let an ancestor symlink redirect a config read or atomic publication.
- `src/deliver.rs` used path-based open/chmod/rename for the spool, dead-letter file and replay archive.

## Anti-tampering and self-protection

- `health --json` was `/proc`-only and explicitly could not see BPF attach state, ring counters or in-memory policy.
- A bounded program/link reconciliation existed, but no map inventory dimension and no explicit `INCOMPLETE`/`UNAVAILABLE` states.
- No report-only config-integrity observation existed.

## Detection intelligence

- `persistence.rs` already tracked bounded lifecycle stages keyed by `(pid, starttime)` when available; missing start time lowered attribution to `unresolved`.
- `network_intel.rs` already correlated sensitive-file/shell/persistence preparation markers with later dials, but lifecycle stage advances were not fed into that correlation.
- Sensitive ACCESS findings reported metadata only, but did not label kernel write intent separately from confirmed modification.
- FILE events carry only a leaf name; ACCESS events carry `(dev, ino)` and intent, not a path or file contents.

## Non-observable by design

- No file content, key material, shell history, environment, argv for sensitive-file findings, packet payload, DNS resolution, TLS inspection, active scanning or live Sentinel call is available to these paths.
- Clean tracker state is not a clean host. TTL expiry, eviction, pending drops and missing identity anchors are reported as gaps.

## Implementation decision

Extend the existing loader, secure-fs, delivery, config, detector, persistence and network-intel components. Do not add a parallel event loop, telemetry store, persistence tracker, delivery path or identity subsystem. No new dependency was added; `aya-obj` was moved from dev-dependency to runtime dependency solely to read the embedded object's expected-map manifest.

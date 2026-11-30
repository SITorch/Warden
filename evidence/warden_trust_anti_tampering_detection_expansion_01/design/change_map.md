# Change map

Campaign: `WARDEN-TRUST-ANTI-TAMPERING-DETECTION-EXPANSION-01`

| Workstream | Source change | Purpose |
|---|---|---|
| A1 | `src/loader.rs` | Add `MapShape`, `ObservedMap`, map snapshot flags, `Incomplete`/`UNAVAILABLE` verdicts, link-program drift, four inventory claims and read-only `summary()`. |
| A2 | `src/secure_fs.rs`, `src/deliver.rs` | Hold parent directory fds for spool/quarantine/replay; use `O_NOFOLLOW`, descriptor-relative append/read/rename/fsync, `RENAME_NOREPLACE`, and fail closed on queue failures. |
| A3 | `src/loader.rs`, `src/main.rs`, `src/telemetry.rs` (existing dimensions) | Reconcile four read-only inventory dimensions per tick and stamp four independent health dimensions on findings. No new telemetry schema was introduced. |
| B1 | `src/config.rs`, `src/detect.rs`, `src/main.rs` | Add metadata-only config integrity observation and report-only `SelfTamper` finding at startup and failed SIGHUP reload. |
| C1 | `src/detect.rs`, `src/network_intel.rs` | Feed persistence activation/execution lifecycle markers into the existing bounded cross-domain prep queue. |
| C2 | `src/detect.rs` | Label sensitive-file ACCESS write intent as observation only, never confirmed modification; feed write-intent markers to network intel. |

## Dependency note

`Cargo.toml` moved `aya-obj` from `[dev-dependencies]` to `[dependencies]` so the daemon can parse the embedded eBPF ELF into an expected map manifest. `Cargo.lock` was not changed.

## Failed or intentionally rejected approaches

- No privileged BPF attachment or live Sentinel validation was attempted; the campaign prohibits it.
- No new `FindingType` was added: `SelfTamper`, `PersistenceChain`, `SensitiveFileObserved` and `NetworkIntel` already express the claims.
- No automatic response was enabled. Every new path keeps `wants_kill = false`.

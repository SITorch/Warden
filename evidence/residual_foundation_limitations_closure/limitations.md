# Limitations, Deferred Gates, and Unsupported Claims

## Standing deployment gates (unchanged by this campaign)

- Kernel Qualification: **DEFERRED**.
- Live Qualification: **DEFERRED**.
- Production Readiness: **NOT GRANTED**.
- Automatic Enforcement: **NOT AUTHORIZED**.
- Licensing audit: **DEFERRED**; no LICENSE/SPDX/third-party notice/dependency/
  `Cargo.lock`/SENTINEL file was touched.

## Finding-specific limitations

### RIC-008 — BPF reconciliation

- `aya::programs::loaded_links()` is public but `#[doc(hidden)]` in aya 0.13.1.
  The implementation works against the pinned dependency but carries no
  upstream stability guarantee. No dependency change was made.
- Perf-event attachments (kprobes/tracepoints) may not expose a BPF link id.
  The program-id dimension covers them; the link dimension may legitimately be
  empty and is not claimed as complete.
- Kernel walks are not atomic with other processes. A transient drift is
  reported as the fact observed at that moment; the next tick re-reads. No
  automatic reattachment, repair or unload follows. Continuous reattachment is
  **not** claimed.
- Program-name scoping misses a future program renamed away from `warden_`;
  such an entry is treated as unrelated, not as Warden drift.
- Bounded snapshots retain 256 entries with a 1024-item work cap; an overflow
  is reported under the existing bounded-accounting semantics, not silently
  truncated into a clean result.

### RIC-010 — Identity and responder proof

- The OS resolver can hold one of the two DNS slots indefinitely if glibc or
  the kernel never answers. The caller is deadline-bounded and records the
  timeout explicitly; Warden does not claim to cancel `getaddrinfo`.
- `not-applied` is a visibility word, not remediation. The operator must fix
  identity capture or capability/seccomp constraints; Warden does not repair
  either.
- The unanchored-without-pidfd downgrade should not occur under the shipped
  systemd unit (`pidfd_open` is allowed). It is proven as a pure table; no live
  enforcement test was granted or performed.
- `respond.require_anchored_identity` still defaults to `true`, and shipped
  `mode` remains `observe`. No new opt-in or kill path was introduced.
- Cross-subsystem `identity_consistency` never mutates identity and grants no
  authority; persistence findings keep `wants_kill = false`.

## Visibility limitations retained by design

- Unavailable pipeline stages remain `None` / `UNKNOWN`; no missing counter is
  summed as zero.
- Cap-less or partially unmeasurable views remain `PARTIALLY_BLIND` /
  `PARTIALLY_UNSUPPORTED`; they are never promoted to `HEALTHY`.
- Maintenance authorization has no production caller today. The TTL vocabulary
  is complete and tested, but no window is opened by the shipped binary.
- The legacy aggregate `TelemetryState` is retained for SENTINEL compatibility;
  consumers that read only the aggregate cannot distinguish all four
  dimensions. The `dimensions` block is additive.

## Evidence limitations

- Fault injection is `#[cfg(test)]` and thread-local: it exercises the real
  syscall wrappers without destructive host operations. It does not prove
  behavior under a real power loss or a real failing disk.
- Focused and full suites ran offline with the pinned lockfile. No privileged
  kernel-qualification or live-traffic test was executed in this campaign.
- The full suite has 1 pre-existing ignored live-VM test (`hidepid=2` foreign-uid
  target) in `respond.rs`; it was not enabled or modified.

## Explicitly not claimed

- Full host or network content visibility; WARDEN remains metadata-only.
- Enforcement authority, prevention guarantees, or automatic response.
- Kernel/live production qualification, hardening certification, or licensing
  clearance.
- Second runtime, duplicate engines, or new telemetry/identity/spool pipelines.

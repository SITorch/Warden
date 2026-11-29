# Phase 7 — Runtime hardening (RIC-006, RIC-007)

Sources changed: `src/bridge.rs`, `src/respond.rs`. No config schema, dependency,
`Cargo.lock`, license, systemd unit or capability declaration was changed.

## Bridge: request-head injection and bounded DNS

- `validate_request_target()` and `reject_control_or_space()` check every
  config-derived value before it is interpolated into the HTTP request head:
  request path, `Host:` value and `X-API-Key`. CR, LF, NUL, DEL and all bytes
  `<= 0x20` are refused, with hard byte bounds (path 4096, header values 1024).
  Errors name only the field and byte offset — never the value and never the
  key. `Target::parse()`, `BridgeClient::new()` and `request_head()` all apply
  the relevant check, so bad config fails at startup and is also refused at the
  last seam.
- `request_head()` now returns `Result`. A head that fails validation is an
  `Attempt::Refused` (permanent, dead-lettered) instead of bytes on the wire;
  replaying an unsafe request cannot repair it.
- OS resolution has no deadline parameter, so it is called on a bounded worker
  through a `DnsResolver` seam. `resolve_within()` waits only the time left in
  the attempt's `timeout_ms` budget, distinguishes `Timeout` / `Unavailable` /
  `Refused`, and never caches a timeout or failed lookup as a clean address.
  A maximum of two lookups may be outstanding per client (`MAX_DNS_INFLIGHT`);
  a stalled OS resolver holds its slot until it answers, and later attempts
  fail closed instead of adding unbounded detached threads.
- `post_body()` now spends the same end-to-end budget on resolution as on
  connect/write/read. Existing W2K-28 public-address refusal is unchanged in
  meaning and message; it is now a typed `ResolveFailure::Refused`.

Evidence: `tests/phase7_bridge.txt` — 41 passed, 0 failed. Covers host/key/path
injection, secret-free errors, slow lookup timeout, failed lookup, saturated
gate, and the unchanged public-address gate.

## Responder: insufficient pidfd fallback proof

- Added `Action::NotApplied` / wire word `not-applied`. When the operator has
  opted into unanchored signalling with
  `respond.require_anchored_identity = false` but `pidfd_open()` failed with a
  non-ESRCH errno, the `kill(2)` fallback is now refused: no anchor plus no
  handle means no proof that a bare pid still names the finding's process. The
  finding is **not** dropped or softened — `main.rs` already enqueues every
  finding with the responder's action, so Sentinel receives `not-applied`
  beside `enforcement_requested = true` and `action != killed`.
- A measured `Match` (event start time compared with live `/proc`) keeps the
  documented compatibility fallback; this change does not widen enforcement.
  `Recycled`, `Exited` and `Unverifiable` still return before any signal.
- The proof table is pure and tested; default
  `respond.require_anchored_identity = true` and default `mode = "observe"`
  remain unchanged. No process is killed by a newly permitted path.

Evidence: `tests/phase7_respond.txt` — 27 passed, 0 failed, 1 live-VM test
deliberately ignored (`hidepid=2` foreign-uid target). Bridge wire coverage for
the new word is included in `phase7_bridge.txt`.

## systemd / capability / resource review (read-only)

Reviewed without editing:

- `systemd/warden.service` grants exactly `CAP_BPF CAP_PERFMON CAP_SYS_PTRACE
  CAP_KILL CAP_SYS_ADMIN` in both `AmbientCapabilities` and
  `CapabilityBoundingSet`, with `NoNewPrivileges`, `ProtectSystem=strict`,
  `SystemCallFilter=@system-service bpf perf_event_open`,
  `SystemCallErrorNumber=EPERM`, `RestrictAddressFamilies=AF_UNIX AF_INET
  AF_INET6`, `StateDirectory=warden`, `StateDirectoryMode=0700` and
  `UMask=0077`. Phase 7 adds no syscall, socket family, path, unit capability
  or restart privilege. The bounded DNS worker uses existing thread/mutex and
  socket facilities already inside `@system-service`.
- `src/resources.rs` / unit `Phase 9 resource envelope`: hard ceilings remain
  768 MB, 200% CPU, 128 tasks, 4096 open files, IO weight 20. The two-slot DNS
  gate is bounded independently of those ceilings and does not raise them.
- `config/warden.example.toml`, `config/warden.toml` and `src/config.rs`:
  `mode = "observe"` and `require_anchored_identity = true` remain the shipped
  defaults. No new opt-in was added; `not-applied` is a report, not a new
  permission.

## Limitations

- The OS resolver can still hold one of the two slots indefinitely if glibc or
  the kernel never answers. The caller is bounded and the state is explicit;
  Warden does not claim to cancel an in-flight `getaddrinfo`.
- Under the shipped unit the unanchored-without-pidfd path should not occur
  (`pidfd_open` is allowed). The proof gate is exercised as a table because a
  true EPERM/ENOSYS downgrade requires a stricter operator seccomp profile;
  no live enforcement authority was granted to test it.
- `not-applied` is a visibility word, not remediation. The operator must fix
  identity capture or resolver/capability constraints; Warden does not repair
  either.

## Verdict

`COMPLETE_WITH_LIMITATIONS` — injection is refused at every interpolation, DNS
is deadline-bounded and loss-accounted, and a weak unanchored fallback is
refused with a distinct wire word; the OS resolver's in-flight work cannot be
cancelled and the live downgrade path remains environment-dependent.

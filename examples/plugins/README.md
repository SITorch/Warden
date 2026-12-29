# Warden Plugin System (`warden.plugin.v1`)

Warden supports **out-of-process, multi-language plugins** over a local Unix Domain Socket (`AF_UNIX`) using bounded length-prefixed JSON frames. Any language that supports Unix sockets and JSON (Rust, Go, Python, Node.js, C, Zig) can implement a plugin with zero FFI and zero shared memory.

## Security Guarantees

1. **Process isolation:** Plugins never run inside `warden` and never inherit `CAP_BPF`, `CAP_SYS_ADMIN`, `CAP_PERFMON`, `CAP_NET_ADMIN`, `CAP_KILL`, or `CAP_SYS_PTRACE`.
2. **Kernel peer authentication:** Every connection is verified via `SO_PEERCRED` against `expected_uid` and `expected_gid` in `plugin.toml`.
3. **Supply-chain pinning:** When `binary_path` is set, Warden opens it with `O_NOFOLLOW`, rejects group/world-writable modes, and verifies `binary_sha256` in constant time.
4. **Propose, never execute:** Plugins receive read-only events (`on_finding`, `on_inventory`, `on_health`) and return structured proposals (`emit_finding`, `propose_quarantine_ip`, `enrich_metadata`) bounded by manifest capabilities and rate limits.
5. **Fault isolation:** Bounded non-blocking queues, strict I/O timeouts, and a per-plugin `Closed -> Open -> HalfOpen` circuit breaker ensure a slow or crashed plugin cannot stall eBPF telemetry.

## Wire Protocol (`warden.plugin.v1`)

Every message is framed as:

```text
[4-byte big-endian u32 length][UTF-8 JSON payload (1..=262144 bytes)]
```

Handshake sequence:

1. Host connects to `socket_path` and checks `SO_PEERCRED`.
2. Host sends `{"type":"hello", ...}` advertising manifest-authorized events and capabilities.
3. Plugin replies `{"type":"hello_ack", ...}`. Requested events and capabilities are **intersected** with the manifest—a plugin can never escalate privileges.
4. Host delivers `{"type":"event", ...}` and expects `{"type":"response","event_id":N,"ok":true,"proposals":[...]}`.

## Example Manifest (`plugin.toml`)

```toml
id = "slack-notifier"
version = "1.0.0"
enabled = true
socket_path = "/run/warden-plugins/slack-notifier.sock"
expected_uid = 992
expected_gid = 992
allowed_events = ["on_finding"]
allowed_capabilities = ["enrich_metadata"]
timeout_ms = 250
max_queue_len = 256
max_proposals_per_min = 60
circuit_breaker_threshold = 5
circuit_breaker_cooldown_secs = 30
```

## Reference Plugin

See [`python/warden_echo_plugin.py`](python/warden_echo_plugin.py) for a minimal, zero-dependency Python 3 plugin implementing the full `warden.plugin.v1` protocol.

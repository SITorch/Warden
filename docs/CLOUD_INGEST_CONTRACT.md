# Warden Agent <-> Warden Cloud — Phase 0 Protocol & Trust Contract

This document is the authoritative wire-level contract extracted directly from
`src/bridge.rs`, `src/heartbeat.rs`, `src/deliver.rs`, `src/tls.rs`,
`src/audit_chain.rs`, `src/cloud_sync.rs`, `src/containment.rs`,
`src/remote_control.rs`, `src/inventory.rs`, `src/cis_audit.rs`, and
`src/config.rs` (`warden v0.1.0-rc.12`).

---

## 1. Transport & Mutual Authentication Model

| Layer | Mechanism | Enforcement in Warden Agent |
| :--- | :--- | :--- |
| **Transport Confidentiality & Mutual Identity** | **mTLS (TLS 1.2+ floor; rustls/ring in the current rc.12 candidate tree, OpenSSL 3 in the frozen rc.8 artifact)** | All-or-nothing triple (`tls_ca_file`, `tls_cert_file`, `tls_key_file`, optional `tls_sni`) supported on **both** `[bridge]` and `[heartbeat]`. Symlinks rejected; private key must be `0600`. |
| **Public Cleartext Refusal (`W2K-19` / `W2K-28`)** | Startup + per-attempt IP classification | Refuses cleartext `http://` to any publicly routable IP or DNS answer unless `allow_public_plaintext = true` is explicitly attested. Bypassed when `https://` + mTLS is active. |
| **Tenant / Node Key** | `X-API-Key: <key>` HTTP header | Sent on every `[bridge]` POST and optionally on `[heartbeat]` GET. Validated against CR/LF/control bytes and redacted by `safe_log::redact_secrets`. |
| **Optional End-to-End Payload HMAC** | `X-Warden-Timestamp` + `X-Warden-Signature` | When `bridge.signing_secret` is set, computes `HMAC-SHA256(signing_secret, "{ts}." \|\| raw_body)` and sends `X-Warden-Signature: sha256=<hex>`. Survives TLS-terminating reverse proxies. |
| **Tamper-Evident Audit Chain** | `detail.audit_chain` (`AuditSeal`) | Monotonic `seq`, `prev_hash`, `record_hash`, and optional `hmac_tag` verifiable offline or on ingest via `audit_chain::verify_chain`. |

---

## 2. Findings Ingest (`[bridge]`)

### HTTP Request Format

```http
POST /api/v1/ingest/findings HTTP/1.1
Host: ingest.wardencloud.io
User-Agent: warden/0.1.0-rc.12
X-Warden-Schema: warden.host-finding.v1
X-API-Key: <tenant-node-api-key>
X-Warden-Timestamp: 1796227200
X-Warden-Signature: sha256=<64-hex-hmac-sha256>
Content-Type: application/json
Content-Length: <bytes>
Connection: keep-alive
```

### Single-Finding Payload (`recs.len() == 1`)

```json
{
  "schema_version": "warden.host-finding.v1",
  "agent_id": "prod-web-01",
  "source": "warden",
  "event_id": "0193f1a0-7b2c-7000-8000-000000000042",
  "host": "prod-web-01",
  "event_time_unix_ms": 1796227200123,
  "observed_at_unix_ms": 1796227200125,
  "kernel_event_ts_ns": 9482310442100,
  "kernel_event_unix_ms": 1796227200123,
  "kernel_event_clock": "CLOCK_MONOTONIC",
  "kernel_event_conversion": "converted",
  "kernel_event_conversion_reason": null,
  "event_time_source": "kernel_monotonic",
  "event_time_clock": "realtime_unix_ms",
  "event_type": "endpoint:process_creation",
  "severity": "critical",
  "summary": "in-memory executable protection (anonymous mmap RWX W^X violation) by pid 4192 (python3) — reqprot=0x7",
  "process": {
    "pid": 4192,
    "ppid": 1024,
    "uid": 33,
    "comm": "python3",
    "exe": "/usr/bin/python3.13",
    "cmdline": "python3 -c ...",
    "cgroup": "/system.slice/app.service",
    "starttime": 882144
  },
  "identity_consistency": "not_applicable",
  "target_pid": null,
  "action": "observed",
  "enforcement_requested": false,
  "sensor_health": { "...": "Phase 1 live sensor health snapshot" },
  "detail": {
    "reason": "mprotect_rwx_violation",
    "memory_op": "mmap_anon_rwx",
    "mitre_techniques": "T1055,T1620",
    "audit_chain": {
      "seq": 42,
      "prev_hash": "...",
      "record_hash": "...",
      "hmac_tag": "..."
    }
  }
}
```

### Batch Payload (`recs.len() > 1`, up to 64 per request)

```json
{
  "findings": [
    { "schema_version": "warden.host-finding.v1", "event_id": "...", "...": "..." },
    { "schema_version": "warden.host-finding.v1", "event_id": "...", "...": "..." }
  ]
}
```

### HTTP Response Contract (Server -> Agent)

| HTTP Status | Agent Classification | Agent Action |
| :--- | :--- | :--- |
| **`200`–`299`** | `Delivered` | Removes records from memory queue / `0600` disk spool and resets backoff. |
| **`400`** with JSON `{"errors": [{"index": 1, "reason": "..."}]}` | `Isolated` | Moves ONLY the named 0-based indices into `0600` `bridge_quarantine.jsonl` and retries all remaining good findings in the batch. |
| **`400`** without valid `errors[]` | `Permanent` | Dead-letters the batch (does not retry indefinitely). |
| **`408`, `425`, `429`, `500`–`599`** (or network/timeout/non-HTTP banner) | `Transient` | Retries with exponential backoff (`backoff_ms` -> `max_backoff_ms`); spills overflow to `0600` disk spool (`spool_path`, capped by `spool_max_bytes`). Safe because Cloud deduplicates by `event_id`. |
| **Other `4xx`** (e.g., `401`, `403`, `404`, `413`, `422`) | `Permanent` | Refused; logged without echoing secrets. |

---

## 3. Dead-Man's-Switch Heartbeat (`[heartbeat]`)

### HTTP Request Format (`http://` or `https://` mTLS)

```http
GET /api/v1/ingest/heartbeat?host=prod-web-01&seq=1042&ts=1796227200&mac=<64-hex-hmac-sha256> HTTP/1.1
Host: ingest.wardencloud.io
User-Agent: warden/0.1.0-rc.12
X-API-Key: <tenant-node-api-key>
Connection: close
```

- **MAC Formula:** `mac = hex(HMAC-SHA256(heartbeat.secret, "{host}|{seq}|{ts}"))`
- **Anti-Replay:** `seq` is persisted atomically (`0600`, `seq_file`) and strictly climbs across restarts. Cloud MUST verify `mac` in constant time, enforce `seq > last_seq` for the node, and enforce clock skew `|now - ts| <= 60s`.
- **Acceptance:** Strictly `200`–`299` HTTP status line (`HTTP/1.x 2xx`). Empty responses, non-HTTP banners, or `4xx`/`5xx` count as failed beats.

---

## 4. Reference Production Cloud Configuration (`warden.toml`)

```toml
[bridge]
url = "https://ingest.wardencloud.io/api/v1/ingest/findings"
api_key = "wc_live_..."
signing_secret = "whsec_..."
host = "prod-web-01"
timeout_ms = 5000
tls_ca_file = "/etc/warden/certs/ca.pem"
tls_cert_file = "/etc/warden/certs/agent.pem"
tls_key_file = "/etc/warden/certs/agent.key" # mode 0600

[heartbeat]
url = "https://ingest.wardencloud.io/api/v1/ingest/heartbeat"
interval_secs = 30
api_key = "wc_live_..."
secret = "whhb_..."
seq_file = "/var/lib/warden/hb_seq"
tls_ca_file = "/etc/warden/certs/ca.pem"
tls_cert_file = "/etc/warden/certs/agent.pem"
tls_key_file = "/etc/warden/certs/agent.key" # mode 0600

[cloud_control]
enabled = true
node_id = "prod-web-01"
tenant_id = "<tenant>"
allow_remote_commands = true          # required for every command action
pinned_public_key_hex = "<ed25519-hex>"
stream_enabled = true                 # SSE stream with poll fallback
posture_enabled = true                # Phase 2 inventory + CIS posture
posture_interval_secs = 300
posture_full_resync_secs = 21600
```

---

## 5. Realtime Control Plane (`[cloud_control]`)

The control plane is disabled unless `[cloud_control].enabled = true` and
`node_id` is configured. Policy, IoC, shun and command signatures are verified
against `pinned_public_key_hex` or the Ed25519 key fetched once from
`GET /api/v1/policies/public-key`.

### 5.1 Persistent SSE Stream

When `stream_enabled = true` (default) the agent opens one outbound connection:

```http
GET /api/v1/agent/stream HTTP/1.1
Host: ingest.wardencloud.io
X-API-Key: <tenant-node-api-key>
Accept: text/event-stream
User-Agent: warden/0.1.0-rc.12
Connection: keep-alive
```

- The server emits `event: sync_wake` or `event: revoked` frames. Each frame
  wakes the poll loop, which then re-reads the signed bundle and command
  endpoints; an envelope is never trusted on the stream alone.
- A `404`, `405`, or `501` response means the server does not implement the
  stream; the agent records that and continues polling. `401`/`403` retry with a
  bounded backoff. A dropped connection retries with exponential backoff capped
  at 30 s.
- When `stream_enabled = false`, the agent uses only the poll loop.

### 5.2 Signed Commands

`GET /api/v1/agent/commands` returns:

```json
{
  "commands": [
    {
      "id": "cmd-01J...",
      "node_id": "prod-web-01",
      "action": "kill_process",
      "payload": { "pid": 4192, "start_time": 882144, "signal": "KILL" },
      "payload_sha256": "<sha256 of canonical JSON payload>",
      "expires_at": "2026-12-14T21:00:00Z",
      "signature_ed25519": "<hex signature>"
    }
  ]
}
```

The agent accepts a command only when **all** of the following hold:

1. `id` is 1–128 chars of `[A-Za-z0-9_-]`.
2. `node_id` equals the configured local node; a host without `node_id` refuses
   every remote command.
3. `expires_at` parses, is not in the past, and is at most
   `MAX_COMMAND_TTL_SECS` (3600 s) in the future.
4. `payload_sha256` matches the canonical serialization of `payload` (or the
   canonical empty object).
5. `signature_ed25519` verifies over
   `{id}|{node_id}|{action}|{payload_sha256}|{expires_at_unix}` against a trusted
   Ed25519 key.
6. The `id` has not already been recorded in the durable replay ledger.

Accepted actions are `reload_policy`, `quarantine_ip`, `unquarantine_ip`,
`emergency_disarm`, `collect_diagnostics`, `contain_host`, `lift_containment`,
`kill_process`, `freeze_cgroup`, `thaw_cgroup`, `quarantine_file`,
`fetch_forensics`, `set_posture`, and `scan_posture`. Arbitrary shell execution
is not an action.

| Action | Required payload | Notes |
| :--- | :--- | :--- |
| `quarantine_ip` | `ip`; optional `ttl_secs` (60–86400, default 900) | Adds an egress deny rule. |
| `unquarantine_ip` | `ip` | Removes the rule. |
| `contain_host` | `reason` (1–256 bytes); optional `kill_sessions` (bool), `auto_lift_secs` (0 or 60–86400), `lifeline_cidrs` (up to 16) | Transactional egress + XDP denial; refuses with no attached kernel hook. |
| `lift_containment` | `reason` | Restores the exact pre-engagement arm state. |
| `kill_process` | `pid` (>1), `signal` in the allowlist; optional `start_time` | Refuses init, the agent, or an unanchored/recycled pid. |
| `freeze_cgroup` / `thaw_cgroup` | `cgroup` path inside the agent's hierarchy | Writes `cgroup.freeze`. |
| `quarantine_file` | `path` | `O_NOFOLLOW` + regular-file check, then move into the quarantine directory. |
| `fetch_forensics` | optional `pid`, `include_sockets` | Bounded process and socket snapshot. |
| `set_posture` | `profile` | Selects the local posture profile. |
| `scan_posture` | optional `full_inventory` | Requests an immediate posture evaluation. |

The outcome is reported to `POST /api/v1/agent/commands/{id}/ack` with an
`X-Idempotency-Key`, and the ACK journal survives restarts:

```json
{ "succeeded": true, "summary": "SIGKILL delivered to pid 4192 (starttime 882144)" }
```

### 5.3 Containment Safety

`contain_host` denies egress except to the lifeline: the configured Cloud
endpoint, DNS resolvers, and the default route's gateway (plus any
`lifeline_cidrs`). It can sever interactive sessions with `kill_sessions` and
lift itself after `auto_lift_secs`. **An operator who reaches the host over a
path not in the lifeline can lose that path.** Validate the lifeline on a
disposable VM with console access first.

---

## 6. Phase 2 Posture (`POST /api/v1/agent/posture`)

While cloud control is enabled and `posture_enabled = true` (default), the agent
evaluates local CIS checks and package inventory, and uploads a posture payload
when something changes:

```http
POST /api/v1/agent/posture HTTP/1.1
Host: ingest.wardencloud.io
X-API-Key: <tenant-node-api-key>
X-Idempotency-Key: <derived from the canonical payload>
Content-Type: application/json
User-Agent: warden/0.1.0-rc.12
```

```json
{
  "node_id": "prod-web-01",
  "hostname": "prod-web-01",
  "collected_at_unix": 1796227200,
  "os": {
    "id": "debian",
    "version_id": "13",
    "codename": "trixie",
    "pretty_name": "Debian GNU/Linux 13 (trixie)",
    "kernel_release": "6.12.0-1-amd64"
  },
  "inventory_mode": "delta",
  "inventory_hash": "<sha256>",
  "prev_hash": "<sha256 or omitted>",
  "packages": [
    {
      "ecosystem": "dpkg",
      "name": "openssl",
      "source_name": "openssl",
      "version": "3.0.16-1",
      "arch": "amd64",
      "runtime_loaded": true,
      "network_exposed": true,
      "exposed_ports": [443]
    }
  ],
  "removed_packages": [],
  "cis_score": 82,
  "cis_checks": [
    {
      "id": "CIS-SSH-1",
      "category": "ssh",
      "title": "PermitRootLogin no",
      "severity": "high",
      "status": "pass",
      "weight": 3,
      "actual": "no",
      "expected": "no",
      "remediation": "Set `PermitRootLogin no` and reload sshd."
    }
  ],
  "cis_drifts": [],
  "os_hardening": {
    "tier": "baseline",
    "secure_boot": "enabled",
    "lockdown": {
      "status": "observed",
      "active_mode": "integrity",
      "minimum_required": "integrity",
      "meets_minimum": true
    },
    "ima": {
      "status": "unknown",
      "ascii_runtime_measurements": "permission_denied",
      "binary_runtime_measurements": "permission_denied",
      "runtime_measurements_count": "permission_denied",
      "violations": "permission_denied",
      "policy": "permission_denied",
      "measurement_count": null,
      "violation_count": null,
      "hash_algorithm": null,
      "boot_cmdline_ima_policy": null,
      "boot_cmdline_ima_appraise": null,
      "evidence_complete": false
    },
    "dm_verity": {
      "status": "absent",
      "dm_devices_examined": 0,
      "verity_devices": [],
      "verity_mounts": [],
      "corrupted_devices": [],
      "module_present": true,
      "system_mount_verified": false,
      "table_status_verified": true
    },
    "issues": []
  }
}
```

`os_hardening` is the optional Wave-5 read-only OS hardening attestation
(Secure Boot, kernel lockdown, IMA, dm-verity). It is emitted by current agents
and omitted by older peers; consumers must treat it as optional. It is
attestation only: Warden never changes Secure Boot keys, bootloaders, kernel
command lines, IMA policy, or dm-verity tables. `null` counts/evidence remain
`null` (unknown/unreadable), never coerced to zero or `pass`. IMA
`evidence_complete` requires `measurement_count > 1` (a boot-aggregate-only log
is reported with `ima_no_runtime_measurements`, never `pass`/Hardened).
dm-verity `status` is `active` only with a verified mapping whose entire
non-empty active table is literal `verity` targets in status `V`; `corrupted`
marks any `verity` status `C`, and `verity_mounts` lists verified read-only `/`
or `/usr` bindings (`"<dm-name>:<mount-point>"`) using only the effective (last)
mountinfo record per mount point; `system_mount_verified` and
`table_status_verified` expose whether the effective mount cross-check and
kernel table query succeeded. The full posture contract and
deployment profile are documented in
`docs/security/WARDEN_OS_HARDENING_PROFILE.md`.

- A `2xx` response may include `{"resync_required": true}`, which forces a full
  baseline on the next tick.
- A permanent `4xx` drops the pending payload; transient failures retry with
  backoff.
- The default delta interval is 300 s and the forced full resync interval is
  21,600 s. Set `posture_enabled = false` to disable collection.

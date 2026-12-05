# Warden Agent <-> Warden Cloud — Phase 0 Protocol & Trust Contract

This document is the authoritative wire-level contract extracted directly from
`src/bridge.rs`, `src/heartbeat.rs`, `src/deliver.rs`, `src/tls.rs`,
`src/audit_chain.rs`, and `src/config.rs` (`warden v0.1.0-beta.2`).

---

## 1. Transport & Mutual Authentication Model

| Layer | Mechanism | Enforcement in Warden Agent |
| :--- | :--- | :--- |
| **Transport Confidentiality & Mutual Identity** | **mTLS (OpenSSL 3, TLS 1.2+ floor, `SSL_OP_NO_COMPRESSION`)** | All-or-nothing triple (`tls_ca_file`, `tls_cert_file`, `tls_key_file`, optional `tls_sni`) supported on **both** `[bridge]` and `[heartbeat]`. Symlinks rejected; private key must be `0600`. |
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
User-Agent: warden/0.1.0-beta.2
X-Warden-Schema: warden.host-finding.v1
X-API-Key: <tenant-node-api-key>
X-Warden-Timestamp: 1796227200
X-Warden-Signature: sha256=<64-hex-hmac-sha256>
Content-Type: application/json
Content-Length: <bytes>
Connection: close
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
User-Agent: warden/0.1.0-beta.2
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
```

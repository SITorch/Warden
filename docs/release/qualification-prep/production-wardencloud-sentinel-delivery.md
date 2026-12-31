# Preparation — live production WardenCloud/SENTINEL delivery

status=`NOT_RUN — blocked; preparation only; no endpoint, tenant, credential, egress permission or authorization has been supplied`

> **Authorization gate.** Do not contact WardenCloud, SENTINEL, a production
> endpoint, or any real host while executing this checklist. The item remains
> `NOT_RUN` until every input in §2 is supplied in writing and the run is
> explicitly authorized. Local loopback-fixture passes — including the
> 2026-12-31 rc.14 campaign Phase 1 runtime 3/3, Phase 2 posture/CIS 5/5 and
> Phase 3 remote actions 51/51 against a local WardenCloud fixture on disposable
> VMs, as well as the historical rc.10 campaign — are not production delivery
> and do not transfer to this production row. The historical rc.13 candidate
> `3e90970e…`, historical rc.12 candidate `c71522d2…` and historical rc.11
> candidate `aff6aafa…` had no production delivery run and do not transfer
> either.
> Production remains **`NOT QUALIFIED`**.

## 1. Scope and evidence boundary

This runbook covers the bounded live delivery checks that the SENTINEL
integration report requires to move from `BLOCKED` to a reviewable result:
findings delivery over `[bridge]`, heartbeat over `[heartbeat]`, optional
WardenCloud control-plane connectivity in `[cloud_control]`, backlog/spool
behaviour during a deliberate outage, and signature/transport refusal cases.

It is **not** a destructive remote-action, containment, or production host test.
Remote commands (`allow_remote_commands`) stay `false`; containment/enforcement
stay disabled. Those have their own qualification rows and were exercised only
in bounded disposable-VM/local-fixture campaign runs.

Primary references:

- [SENTINEL integration report](../PRQ_05_SENTINEL_INTEGRATION_REPORT.md)
- [Cloud ingest contract](../../CLOUD_INGEST_CONTRACT.md)
- [Public live-validation runbook](../WARDEN_PUBLIC_LIVE_RUNBOOK.md)
- [Example configuration](../../../config/warden.toml) (`[bridge]`,
  `[heartbeat]`, `[cloud_control]` comments are authoritative for keys)
- [Known limitations](../WARDEN_FINAL_KNOWN_LIMITATIONS.md)

## 2. Mandatory authorization inputs (all required before start)

Record each answer in the run record. If any item is missing, stop: the row
stays `NOT_RUN`/`BLOCKED`; do not substitute placeholders or invent data.

| ID | Input | Required content |
|---|---|---|
| A1 | Written authorization | Named approving owner, scope, environment, permitted actions, time window, and confirmation that test data may be created |
| A2 | WardenCloud environment | Full findings-ingest URL, API base/stream URL if used, environment name (production or dedicated staging/non-production tenant), and allowed egress destinations |
| A3 | Tenant and node identity | `tenant_id` (or written approval of `allow_global_unscoped_tenant` for bundles-only), `node_id` for control-plane binding, optional `scope_id`, and a non-production/disposable host asset label |
| A4 | SENTINEL endpoint (if in scope) | Authorized collector/heartbeat URL(s), verification and expected event/alert path, and whether the SENTINEL collector is separate from WardenCloud |
| A5 | Credentials and trust material | WardenCloud node API key; heartbeat shared secret; mTLS CA, client certificate and key if mTLS is required/available; Ed25519 pinned public key for signed bundles if control plane is enabled |
| A6 | Test data permission | Written approval to create recognizable synthetic test findings/alerts in that tenant and the retention/deletion rule afterwards |
| A7 | Test host | Disposable or explicitly approved non-critical host with console/out-of-band recovery, root access for service install, NTP-synchronised clock, and confirmation that historical soak VM `w-rc10-closeout-deb13` is not used |
| A8 | Contacts and rollback | Operator, reviewer, WardenCloud/SENTINEL contact, stop/de-escalation procedure, and how to disable/remove the test config |

Never paste secrets into tickets, chat, logs, commits, or public evidence. Pass
them through root-only files (`0600`) or the approved secret store; evidence
must redact them.

## 3. Pre-run preconditions (host-side, no network yet)

1. Confirm candidate identity matches the recorded rc.14 values: binary
   11,553,976 bytes / SHA-256
   `71248152e05467579c01d4c3e5cc2135fff76986dd0f26e14de9cd20d2c92de2` (portable
   build with Zig 0.14.1 targeting glibc 2.34; highest required symbol
   `GLIBC_2.34`); object 2,190,632 bytes / SHA-256
   `78e64fe579828bec8d1f9cd5fbe283073fd2b867591a6361247da8975a8a4f90` /
   FNV-1a `7cc7028511f5bce3`; command output reports
   `warden 0.1.0-rc.14 — eBPF object 2190632 bytes (fnv-1a 7cc7028511f5bce3)`.
   Do not rebuild or run `make bpf`/`scripts/sync_provenance.py`; any mismatch
   blocks the run.
2. Keep a default safe baseline: `mode = "observe"`, `arm = false`, all
   `respond.kill_* = false`, `[cloud_control]` disabled until the separate
   control-plane step is authorized, remote commands disabled.
3. Prefer direct mTLS where credentials are supplied: set `url = "https://…"`
   **and all three** of `tls_ca_file`, `tls_cert_file`, `tls_key_file`
   (`tls_key_file` must not be group/world readable). A partial triple is
   refused. SENTINEL heartbeat supports the same mTLS fields.
4. If cleartext HTTP is used, it must terminate at a trusted local/private
   edge or an explicitly attested tunnel. `--check` and startup refuse a
   cleartext `http://` target reaching a publicly routable address unless
   `allow_public_plaintext = true` is set; that flag is a network attestation,
   not an encryption feature. Record why it is set if it is set.
5. Configure state paths on persistent, protected storage (e.g. under
   `/var/lib/warden/`): bridge spool and quarantine paths, heartbeat `seq_file`,
   and absolute `cloud_control.replay_state_path` (if cloud control is enabled).
   Verify free space and that the service account can write them.
6. Build a config with real values in a root-only working copy; run:
   - `warden --config <file> --check --strict`
   - `warden --config <file> --doctor` (if installed environment supports it)
   Record exit codes and redacted output. A refusal is a pre-run `FAIL`, not
   something to bypass by disabling validation.

## 4. Check list and procedure

Run checks in order. Every check gets `PASS`, `FAIL`, `BLOCKED` or `SKIP` in the
evidence record; a `SKIP` or `BLOCKED` cannot count toward a full pass.

### A. Local redaction and startup

| ID | Check | Pass observation |
|---|---|---|
| P1 | Secrets not echoed in `--check`, `--doctor`, journal, health output, or evidence | API key, heartbeat secret, private key bytes absent from all captured text |
| P2 | Startup transport classification | Startup line names bridge/heartbeat pickup; path classified loopback/private/attested or refused as configured |
| P3 | Default posture on the test host | `mode = observe`, no armed responder, no unexpected container/host changes |

### B. Findings delivery (`[bridge]`)

| ID | Check | Pass observation |
|---|---|---|
| D1 | One recognizable synthetic local finding reaches the authorized WardenCloud/SENTINEL ingest path | Server returns expected 2xx acceptance; exact finding identifier/timestamp correlates both sides |
| D2 | Batch/order and duplicate/replay behaviour | Accepted findings appear once in the authorized tenant; duplicate/replay outcome matches the ingest contract and is recorded |
| D3 | Server-side validation | HMAC/signature verification (where enabled for the authorized endpoint) and schema/tenant attribution succeed; no test finding lands in another tenant |
| D4 | Forced outage, spool and recovery | With the authorized test endpoint temporarily unreachable (or via an approved local denial), findings spool with mode `0600`; after restoration queued findings are delivered in order; no silent drops; spool/queue depth and drop counters recorded |
| D5 | Refusal handling | An intentionally malformed/unauthorized test request is rejected by the server and handled as the contract specifies (e.g. 400 quarantine path, 401/403/5xx retry policy); no false `PASS` on rejection |

### C. Heartbeat / dead-man's switch (`[heartbeat]`)

| ID | Check | Pass observation |
|---|---|---|
| H1 | Valid heartbeat accepted | Server verifies HMAC-SHA256 over `host|seq|ts`, observes strictly increasing `seq`, and records receipt |
| H2 | Replay/forgery refusal | Replayed or forged beat is rejected by the collector; old `seq` is refused |
| H3 | Persistence across restart | `seq` continues to climb after a planned daemon restart (`seq_file` persisted) |
| H4 | Gap alarm (approved maintenance window only) | Stopping the agent within the authorized window raises the off-box gap alarm per agreed timing; restoring the agent clears it |

### D. Control plane / posture (only if explicitly in scope, A2/A3/A5)

| ID | Check | Pass observation |
|---|---|---|
| C1 | Outbound stream/auth | `GET /api/v1/agent/stream` authenticated with configured mTLS/identity; poll fallback works if stream is unavailable/404 |
| C2 | Signed bundle acceptance/refusal | A tenant-bound v2-signed bundle is accepted; wrong-tenant, tampered, unsigned/legacy v1, and bad-key bundles are rejected fail-closed (no policy change) |
| C3 | Posture upload | Full baseline and a subsequent delta upload are accepted for the authorized node; payload contains only authorized host data |
| C4 | Remote commands disabled | With `allow_remote_commands = false`, no command executes; if a control-plane negative probe is approved, it is refused and recorded |

### E. Transport security (when mTLS is in scope)

| ID | Check | Pass observation |
|---|---|---|
| T1 | Peer verification | Valid chain/hostname succeeds; wrong CA/hostname and partial TLS config fail closed (startup refused or delivery refused) |
| T2 | Client identity | Authorized agent certificate accepted; revoked/untrusted client certificate refused by the server |
| T3 | Local-protection controls | `tls_key_file` group/world-readable refused; plaintext public target refused unless the written attestation exists |

## 5. Required evidence (redacted before publication)

Capture in a controlled evidence directory, not the public repository:

- authorization record reference, time window (UTC), operator and reviewer;
- exact binary/object/SBOM hashes and version output, host OS/kernel, config
  hash, and redacted config (all secrets and private endpoints replaced);
- command lines, exit codes and timestamps for `--check`, startup, each check;
- WardenCloud/SENTINEL-side receipt/ack/alert identifiers and verification
  results (HMAC/mTLS/sequence), supplied by the environment owner;
- synthetic finding IDs, counts sent/accepted/rejected/retried/duplicated, spool
  depth before/after and recovery timeline;
- all negative/refusal outcomes and any retained deviation;
- cleanup evidence: test findings/agent enrollment removed or retained per A6,
  service stopped/disabled, config and key material removed from the host.

Redact API keys, HMAC secrets, private keys, customer identifiers, home
directories, internal hostnames/IPs and URLs unless explicitly approved for
evidence. Store raw evidence outside git.

## 6. Stop and failure rules

Stop immediately and mark the run `FAIL` (or `BLOCKED` if an input disappears)
if: client identity or secret leaks; a test finding reaches an unauthorized
tenant; signature/mTLS verification is bypassed; delivery silently drops
findings; a test host is production-critical; or any command outside the
authorized scope would execute. Follow A8 rollback and notify the approving
owner. Do not alter thresholds, endpoints, or scope after the run to obtain a
pass; record any deviation and rerun only under a new dated authorization.

## 7. Pass, fail and invalid-run rules

- **PASS (row recommendation only):** all in-scope checks in §4 are `PASS`
  against the authorized endpoint/tenant inside the approved window, the
  evidence package is complete and redacted, and the reviewer confirms the
  artifact/object identity. This is still a recommendation: the qualification
  authority updates the row and the production decision.
- **FAIL:** any in-scope check fails (missing acceptance, wrong signature/tenant
  result, lost backlog, refused valid transport, or an observed security
  failure) even if other checks pass.
- **BLOCKED / NOT_RUN:** any §2 input is absent, authorization is withdrawn, or
  the test cannot be executed; never fabricate a partial pass.
- **INVALID RUN:** wrong artifact/object, wrong tenant/environment, unauthorized
  host, stale clock, secrets exposed, or post-start scope/config changes.
  Preserve the raw run and record why it is not counted.

## 8. Status boundary

No run has been performed. The row **live production WardenCloud/SENTINEL
delivery** remains `NOT_RUN`; production remains `NOT QUALIFIED`. This document
is a preparation checklist only.

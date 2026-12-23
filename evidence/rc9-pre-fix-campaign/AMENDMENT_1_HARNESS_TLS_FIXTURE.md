# Amendment 1 — harness TLS fixture correction and continuation

**Parent campaign:** `RC9-PRE-FIX-2026-12-22` (`PRE_REGISTRATION.md`)
**Amendment recorded (UTC):** `2026-12-22T13:03:17Z`
**Continuation ID:** `RC9-PRE-FIX-2026-12-22-A1`
**Evidence class:** `PRE_FIX_DISCOVERY — NOT QUALIFICATION`
**Frozen artifact/object:** unchanged (`93456cbe…` / `c050b2e6…`)

## 1. Original pre-registered execution results (retained, not rewritten)

The pre-registered Phase 1 and Phase 2 commands were executed first on the
unchanged frozen tree and artifact. Raw logs are retained under
`evidence/rc9-pre-fix-campaign/phase1-e2e/` and
`evidence/rc9-pre-fix-campaign/phase2-containment/`.

| Phase | Result | Raw evidence |
| --- | --- | --- |
| 1 `live_cloud_e2e` | `FAIL` (exit 101, 0 passed / 1 failed) | `live_wardencloud_and_agent_tls_mtls_sse_end_to_end` timed out waiting for `stream_connected=true`; debug log: `bridge TLS handshake failed: invalid peer certificate: Other(OtherError(CaUsedAsEndEntity))` |
| 1 `live_cloud_freeze_thaw` | `FAIL` (exit 101, 0 passed / 1 failed) | same `CaUsedAsEndEntity` debug error; stream never connected |
| 1 `phase2_posture_e2e` | `FAIL` (exit 101, 0 passed / 1 failed) | same `CaUsedAsEndEntity` debug error; stream never connected |
| 2 `containment_live.py` | `FAIL` (exit 1; `pass=22 fail=2 blocked=0`) | `primary.cloud_stream` and `harness.error`: WardenCloud never reported `stream_connected=true`; cleanup verified clean (no daemon/cloud/cgroup/veth/netns/workdir remained) |

## 2. Root cause and classification

All three ignored Rust tests and `scripts/qualification/containment_live.py`
generated a single self-signed certificate with
`basicConstraints=CA:TRUE, keyCertSign` and used that same certificate as the
TLS end-entity server certificate. `curl --cacert` accepts this; the shipped
Warden TLS client (`rustls 0.23.46` / webpki) correctly rejects a CA
certificate used as an end-entity leaf (`CaUsedAsEndEntity`, RFC 5280
constraints).

Classification: **`HARNESS`** — test/qualification fixture defect. Production
WardenCloud deployments use a CA-signed leaf server certificate
(`deploy/deploy.sh` uses the ACME `fullchain.pem`), so the product behavior is
correct. No artifact, embedded eBPF object, production source, policy, or
corpus is changed by this amendment.

## 3. Correction and continuation protocol

The following test/harness fixtures only are corrected to generate a throwaway
CA certificate (`basicConstraints=critical,CA:TRUE`, `keyCertSign,cRLSign`) and
a separate CA-signed leaf server certificate (`CA:FALSE`,
`digitalSignature,keyEncipherment`, `extendedKeyUsage=serverAuth`, SAN
`DNS:localhost,IP:127.0.0.1`). Clients (`curl`, Warden `tls_ca_file`) trust the
CA certificate; WardenCloud serves the leaf certificate and key. All key files
remain mode `0600`, certificates `0644`, serial files stay inside the temp
workdir.

Changed fixture files (source diff is test/script only):

- `tests/live_cloud_e2e.rs`
- `tests/live_cloud_freeze_thaw.rs`
- `tests/phase2_posture_e2e.rs`
- `scripts/qualification/containment_live.py`

The three portable test binaries are rebuilt from the corrected test sources
with the same Ubuntu 22.04 toolchain against the same frozen production
library crate and same `Cargo.lock`; the rebuilt test binary hashes are
recorded in the continuation `TESTBIN.sha256`. The frozen `target/release/warden`
artifact and embedded object are not rebuilt and their hashes must remain
`93456cbe…` / `c050b2e6…` in every continuation log.

Continuation rules:

1. Continuation evidence is stored under separate `-a1` paths/markers and is
   labeled `PRE_FIX_DISCOVERY — NOT QUALIFICATION (continuation A1)`.
2. The original pre-registered Phase 1/2 `FAIL` rows remain reported as
   `HARNESS` failures; they are never overwritten or counted as product PASS.
3. Phase 3 and Phase 4 pre-registered definitions from
   `PRE_REGISTRATION.md` are unchanged; their drivers are newly authored under
   this continuation and include the corrected CA+leaf fixture from the start.
4. Phase 1 and Phase 2 continuation runs are executed from scratch against the
   same frozen rc.9 artifact/object; any continuation failure is recorded as
   its own result.
5. Final production status remains **`NOT QUALIFIED`**.

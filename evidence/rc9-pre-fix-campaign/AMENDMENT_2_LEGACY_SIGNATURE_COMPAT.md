# Amendment 2 — legacy signature compatibility mode for continuation A2

**Parent campaign:** `RC9-PRE-FIX-2026-12-22` (`PRE_REGISTRATION.md`)
**Amendment recorded (UTC):** `2026-12-22T13:27:00Z`
**Continuation ID:** `RC9-PRE-FIX-2026-12-22-A2`
**Evidence class:** `PRE_FIX_DISCOVERY — NOT QUALIFICATION (continuation A2 legacy-signature compatibility mode)`
**Frozen artifact/object:** unchanged (`93456cbe…` / `c050b2e6…`)

## 1. Continuation A1 results (retained, not rewritten)

With only the harness TLS fixture corrected (Amendment 1), all three Phase 1
tests progressed past the TLS handshake and connected the real SSE stream
against the real `warden-cloud` binary. All three then failed at the first
remote command:

| Phase | Result | Observed reason |
| --- | --- | --- |
| 1 `live_cloud_e2e` | `FAIL` (exit 101, 0 passed / 1 failed) | pinned WardenCloud key; 4 commands `REJECTED ... (legacy sig_version None refused; v2 required by MH-02)`; timeout waiting for commands |
| 1 `live_cloud_freeze_thaw` | `FAIL` (exit 101, 0 passed / 1 failed) | `REJECTED ... (legacy sig_version None refused; v2 required by MH-02)`; freeze command timeout |
| 1 `phase2_posture_e2e` | `FAIL` (exit 101, 0 passed / 1 failed) | all posture upload/CVE/CIS checks proceeded; only signed `scan_posture` command was rejected for legacy `sig_version` |
| 2 `containment_live.py` | `FAIL` (exit 1; `pass=38 fail=2 blocked=0`) | all baseline checks passed; `contain.ack` and `harness.error` failed because the signed `contain_host` command was rejected as legacy `sig_version`; cleanup `lift_containment` was likewise rejected and never executed, leaving no containment state because containment was never engaged |

Raw evidence is retained under `phase1-e2e/continuation-a1/` and
`phase2-containment/continuation-a1/`. The A1 rows remain `FAIL`; they are not
overwritten or counted as product `PASS`.

## 2. Interop finding observed in A1

The shipped local `warden-cloud` binary (`1a362e95…`) signs remote commands
with the legacy v1 preimage `id|node_id|action|payload_sha256|expires_unix`
(`internal/policy/manager.go` `IssueCommand` / `VerifyCommandSignature`), has
no `sig_version` field on `RemoteCommand`, and contains no `warden-cmd-v2`
string. The shipped rc.9 `warden` default config has
`cloud_control.require_sig_v2 = true` and rejects those commands fail-closed.

This is a product interop/config finding to be triaged in phase 5 (expected
candidate: `USERSPACE` / `CONFIG_UNIT`, not `HARNESS`). It is not fixed by
this discovery amendment; the production artifact/object and both binaries
remain unchanged.

## 3. A2 continuation protocol (explicit compatibility configuration only)

To exercise the remaining pre-registered functional paths (live command
execution, containment, deep remote actions, enforce-mode FP/FN) without
modifying the frozen artifact or either binary, continuation A2 explicitly
selects the already-shipped legacy-signature compatibility setting:

```toml
[cloud_control]
require_sig_v2 = false
```

and in the three ignored Rust tests sets the test-local `CloudControl`
field `require_sig_v2: false`. No production source, policy/corpus
definition, driver acceptance criterion, or binary changes. This mirrors an
operator explicitly opting into the documented compatibility mode for a
v1-only WardenCloud deployment.

Rules for continuation A2:

1. Every A2 artifact/result is labeled
   `PRE_FIX_DISCOVERY — NOT QUALIFICATION (continuation A2 legacy-signature compatibility mode)`.
2. A1 FAIL rows and the default-configuration interop finding stay reported.
3. A2 Phase 1/2 rerun from scratch on the same frozen artifact; Phase 3 and
   Phase 4 use the same explicit `require_sig_v2 = false` configuration and
   the pre-registered definitions from `PRE_REGISTRATION.md`.
4. Any other failure in A2 is retained as its own `FAIL` and triaged.
5. Final production status remains **`NOT QUALIFIED`**.

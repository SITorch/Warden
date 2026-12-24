# Amendment 6 — Focused Phase 2 posture / CIS live row

Date (UTC): 2026-12-24
Affected artifact/object: **none** — `target/release/warden` remains
SHA-256 `9a08ad491601a9ef9000f371316d7ceef47e1136a985f54b502a8607fe561596`;
BPF object `bpf/warden.bpf.o` remains
SHA-256 `c050b2e61ce9b66f0e5545956398e2cd04d8f245cee4fb4df3adb1da842d4db6`
(FNV-1a `c05189a4cf75ef6d`). WardenCloud fixture binary remains
SHA-256 `cc63412976aa85c5b631a8e2985fd79e08a220ef94787a0e98b7780476a1a516`.

This amendment introduces a focused qualification driver for the Phase 2
posture-upload and CIS-audit path. No product code, artifact, object, or
previously archived evidence was modified or removed.

## 1. Why a separate row

The Phase 3 remote-actions rerun (`phase3-remote-actions-closeout/`) ran with
`posture_enabled = true` and incidentally produced a real startup posture upload
and CIS drift in `run/posture-summary.json` and `run/warden-phase3.log`.
However, the Phase 3 driver only checked cloud reachability for
`scan_posture`, so that run did not independently verify package inventory
integrity, CIS check payloads, drift persistence, or refusal handling as a
dedicated qualification row. This row verifies them explicitly on the same
frozen rc.10 artifact/object.

## 2. Driver

File: `evidence/rc10-qualification-campaign/drivers/phase2_posture_live.py`

- Initial version: SHA-256
  `291269ad70d1d451ccfbc8aabaf5cde633b1562f6f9ede5e06337be41d40329d`
- Final version: SHA-256
  `43e8d0b22ea8bb307c1e8002baaf38118ef099e55ea4c1ceffc812381bc9f483`

Run as root inside the disposable Debian 13 VM against the frozen
`/root/qual/warden` (092a08ad4916… hash checked by the driver) and local
`warden-cloud` over loopback mTLS/SSE with default v2 signatures and
`posture_enabled = true`. The driver uses only a temporary cgroup leaf and a
temporary work directory, both removed on cleanup.

Cases:

1. `posture.baseline.startup_upload` — real startup posture upload appears in
   WardenCloud `/api/v1/posture/summary` with 283 real dpkg packages, four
   package versions cross-checked against host `dpkg-query` with no
   mismatches, a 64-hex inventory hash, 18 CIS checks with score/avg score
   consistency, the read-only `os_hardening` attestation, host OS identity,
   and a loopback-only boundary.
2. `posture.scan.full` — signed v2 `scan_posture {full_inventory:true}` is
   issued, ACKed, logged by the daemon, and refreshes the cloud node
   `updated_at` with a 283-package inventory.
3. `posture.scan.delta` — signed v2 `scan_posture {full_inventory:false}` is
   ACKed, logged, and preserves the node's package inventory/hash.
4. `posture.cis.drift_detection` — signed v2 `set_posture {profile:"balanced"}`
   is accepted, then a full scan persists a `CIS-AGENT-1` config drift
   (`warn -> pass`, Observe → Enforce with egress armed), the cloud summary
   reports `recent_drifts >= 1`, and the daemon logs
   `cis_audit: CONFIG DRIFT CIS-AGENT-1`.
5. `posture.refusal.invalid_profile_and_restore` — signed v2
   `set_posture {profile:"observe"}` restores Observe; an invalid profile is
   rejected with HTTP 400 without creating a command; a signed v2
   `fetch_forensics` command reports `posture=Observe`.

Cleanup verifies no Warden/cloud processes, no test cgroups, work directory
removed, and no live test processes.

## 3. Attempts (all raw outputs retained)

| Attempt | Location | Result | Notes |
| --- | --- | --- | --- |
| Attempt 1 | `phase2-posture-cis-closeout/attempts/attempt1-pre-timing-fix/` | 4 PASS / 1 FAIL (overall FAIL); cleanup PASS | `posture.cis.drift_detection` failed: the driver issued `scan_posture` 0.86 s after `set_posture`, before the daemon synced the posture worker's runtime context. |
| Attempt 2 (final) | `phase2-posture-cis-closeout/run/` and `posture-run.log` / `.rc` / `.err` | **5 PASS / 0 FAIL / 0 BLOCKED (`PASS`)**; cleanup PASS | Driver waits one 10 s daemon refresh tick after `set_posture` before issuing the scan. |

### Attempt 1 failure diagnosis (harness timing, not a product defect)

In `src/daemon.rs`, `PostureWorkerHandle::update_ctx` is called inside the
periodic refresh block gated by `last_refresh.elapsed() >= PROTECT_REFRESH`,
and `PROTECT_REFRESH` is a 10 s constant. `apply_posture_profile` changes the
detector mode/arm state immediately, but the posture worker receives the new
runtime context on the next 10 s refresh tick. Attempt 1's `scan_posture`
issued 0.86 s after the `set_posture` ACK therefore evaluated the old startup
context (`Observe`), and no drift was generated. The daemon was healthy and
the invalid-profile/restore case passed; the failure is recorded verbatim in
attempt 1.

The fix in the final driver waits 11.5 s after the `set_posture` ACK so at
least one full 10 s tick has propagated the accepted posture before the scan.
No product code or artifact was changed.

## 4. Final execution result (attempt 2)

- VM: disposable Debian 13 (`w-rc10-closeout-deb13`), kernel
  `6.12.122+deb13-amd64`
- Command exit code: `0` (`posture-run.rc`)
- Summary: `total=5 pass=5 cleanup=PASS overall=PASS`
- Baseline facts in `run/posture-summary-baseline.json`: 283 packages,
  CIS score 70 across 18 checks, `os_hardening.tier = baseline`
  (`secure_boot=enabled`, `lockdown=observed(integrity)`,
  `ima=active` complete with the existing `ima_weak_hash_algorithm` medium
  issue, `dm_verity=unsupported` on this VM). These are the VM's real observed
  values; no profile is claimed as met.
- Drift in `run/posture-drifts.json`: `CIS-AGENT-1` Warden enforce mode and
  kernel gates armed, prev `warn`
  (`mode=Observe, egress_armed=false, xdp_armed=false, state_degraded=false`)
  → new `pass`
  (`mode=Enforce, egress_armed=true, xdp_armed=false, state_degraded=false`),
  `recent_drifts = 1`.
- Invalid profile HTTP 400 body:
  `{"error":"set_posture requires profile in {observe, balanced, lockdown}"}`.
- Cleanup: PASS (no Warden/cloud processes, no test cgroups, work directory
  removed).

## 5. Boundary

Evidence is bounded to one disposable Debian 13 VM guest and a loopback
WardenCloud fixture. It does not exercise a production endpoint, SENTINEL
delivery, or non-observational hardening profile enforcement, and it is not
official Phase 4 TP/FN/TN/FP evidence. The `os_hardening` upload is the VM's
read-only attestation; it does not mean the host met the Secure Boot/lockdown
deployment profile.

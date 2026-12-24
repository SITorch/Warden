# Amendment 4 — Phase 4 custom-corpus harness clarifications after smoke runs

**Parent campaign:** `RC9-PRE-FIX-2026-12-22` (`PRE_REGISTRATION.md`)
**Amendment recorded (UTC):** `2026-12-23T08:45:00Z`
**Continuation ID:** `RC9-PRE-FIX-2026-12-22-A2`
**Evidence class:** `PRE_FIX_DISCOVERY — NOT QUALIFICATION (continuation A2 legacy-signature compatibility mode)`
**Frozen artifact/object:** unchanged (`93456cbe…` / `c050b2e6…`, source digest `2b64f01c…`)

## 1. Scope and invariants

This amendment records harness/driver clarifications made after the retained
Phase 4 custom-corpus smoke attempts and before the definitive 141-unit
campaign run. It changes only the discovery driver
`evidence/rc9-pre-fix-campaign/drivers/phase4_fpfn.py` (executed from
`/root/qual/scripts/qualification/phase4_fpfn.py`). No source file, Cargo
manifest, portable `warden` artifact (`93456cbe…`), embedded eBPF object
(`c050b2e6…`), shipped `warden-cloud` binary (`1a362e95…`), or SHA-256-pinned
policy under `evidence/rc9-pre-fix-campaign/policies/` was modified. The
policy manifest and all eight policy hashes were verified before and after
every driver replacement; the VM manifest SHA-256 remained
`abaf3742aa7297dcababe4b9434ce4eb5dc29b41eedec172e6d56bee60c2e73f`.

All smoke outputs remain preserved in the disposable VM
`w-rc9-campaign` under `/root/qual/phase4-fpfn/` and are copied to the host
evidence tree without rewriting their verdicts. Smoke output is never
qualification evidence. The definitive full run uses a new output directory
and fresh fixture state; it is not merged with any smoke path.

## 2. Smoke attempt history

| Attempt | Output path (VM) | Driver SHA-256 | Outcome |
| --- | --- | --- | --- |
| 1 | `/root/qual/phase4-fpfn/custom-smoke-attempt1-driver-error` | not captured (aborted before metadata) | Failed before any unit: `KeyError: 'A14'` in `unit_spec` sensor map; raw traceback retained |
| 2 | `/root/qual/phase4-fpfn/custom-smoke-attempt2` | `d34709bdf94af4364f0f1292d750c10c47bc937a9242573912025a950b6a6103` | 47 units executed; 24 mismatched units / 34 mismatches; cleanup and pins after run OK |
| 3 | `/root/qual/phase4-fpfn/custom-smoke-attempt3` | `f36bf8f2b7f0c3f96f225d30e8bd61c8cace3801b4e9d1cbc04ba98cb2f5c07f` | 47 units executed; 11 mismatched units / 11 mismatches; startup/teardown/cleanup issue counts 0; pins after run OK |
| 4 | `/root/qual/phase4-fpfn/custom-smoke-attempt4` | `c62f3a0f75313e861777f4040e6675d0a7e0b6360e3e1720e52f5545a3279df9` | Smoke rerun after the A12-mmap matcher clarification; results recorded in §4 |

Attempt 1 failed while building the plan. `unit_spec` built the sensor name
from a case-id map that omitted `A14`; A14 variants were added to the map in
the next driver revision. No unit, daemon, fixture, or metric was produced by
attempt 1.

### 2.1 Attempt 2 observations and harness corrections

Attempt 2 exposed driver overconstraints rather than new product failures:

- **A14 plan error fixed:** `unit_spec` now assigns `responder` as the sensor
  family for every A14 variant (each variant uses its own pinned responder
  policy).
- **Attack severity escalation was mis-scored as FN:** A2, A5, A7, A9, and
  A10 were observed with the expected `event_type`, exact reason, expected
  actor attribution, and severity `critical` instead of the nominal `high`.
  The actual envelope carried a kill-chain escalation (`rce_to_c2_exfiltration`,
  `intrusion_to_persistence`, `rce_to_c2_exfiltration`,
  `intrusion_to_privilege_escalation`, and
  `active_defense_evasion_and_tamper` respectively). The matching rule now
  accepts observed severity `>=` the pre-registered nominal severity while
  preserving the actual severity and recording every escalation in
  `metrics.detection.severity_escalations`; the nominal expectation is never
  rewritten. The pre-registered requirement is that the expected qualifying
  finding appears with trigger attribution, not that a higher-severity
  correlated finding be discarded.
- **A11 raw helper operation clarified:** the `open_write` helper now opens
  the guarded fixture with `O_WRONLY` and rewrites the existing first byte
  (`P`) via `pwrite`, preserving fixture content and representing a pure
  write-intent operation (the earlier `O_RDWR` open/read/rewrite path was not
  a clean write-intent trigger).
- **A12 armed fixture check deferred until after disarm:** an armed guarded
  policy also denies root access to `guard.key` (`authorized_uid=65534`,
  `allow_root=false`), so calling `guard_fixture_intact()` while armed raised
  `PermissionError(1, 'Operation not permitted')` for root. The check now runs
  in teardown after `SIGHUP` disarm of the armed LSM and before fixture
  cleanup; enforcement still requires both helper `EPERM` and an intact
  fixture after disarm.
- **Benign enforcement decoupled from detection:** successful benign
  enforcement TN no longer requires a completely alert-free window. The
  pre-registered definitions separate benign detection TN/FP (no qualifying
  alert attributed to the trigger) from benign enforcement TN/FP (operation
  succeeds with no unexpected denial/responder effect). Detection-only alerts
  remain counted as detection FP; they are not also counted as enforcement FP.
- **Raw alert attribution made explicit:** each unit records normalized raw
  window findings from sink envelopes (policies with a bridge) or journal
  findings (journal-only `egress.toml`). Attributed alerts are those whose
  actor/process pid equals the trigger pid; unattributed pid-0/global
  telemetry is retained separately and never deleted. Metrics aggregate
  actual emitting `event_type` and `reason` separately from each unit's
  pre-registered expected sensor family, and expected-alert controls B9/B10
  remain excluded from adjudicated benign denominators while retained raw.
- **A13 informational events preserved:** A13 remains enforcement-only with
  raw attributed events recorded for information; it does not contribute
  detection TP/FN.
- **Unit error traceback retained:** unexpected unit exceptions now include
  `error_traceback` in the result and in `run.log`.

Attempt 2 mismatches consisted of 5 severity-escalation FNs, 1 A11
`open_write` detection mismatch, 8 A12 armed-check unit errors, and 10 benign
units with both raw-alert and enforcement mismatches. Those records remain
unchanged under attempt 2.

### 2.2 Attempt 3 observations and the A12-mmap matcher

Attempt 3 executed all 47 smoke units with the attempt-2 corrections. It
showed:

- attack detection `29/30` TP with the sole remaining FN being
  `A12-mmap-r1`; A11 shadow detection `8/8`, shadow enforcement allowed `8/8`;
  A13 enforcement `4/4`; A14 kill enforcement `4/4`; all attack enforcement
  `16/16` (A12 `8/8`, A13 `4/4`, A14 `4/4`);
- benign enforcement `13/13` TN (including authorized guarded access and
  expected B9/B10 controls), no unexpected denial/kill; B9 expected shadow
  alerts and B10 expected self-tamper refusal matched their controls;
- benign raw detection `10/11` FP and only B2 TN. The 10 raw FP units are B1,
  B3, B4, B5 read, B5 write, B6, B7, B8 allowed, B8 sibling, and B11; these
  are preserved as raw findings and were not edited out;
- `severity_escalations` recorded exactly A2, A5, A7, A9, A10.

For `A12-mmap-r1`, the armed policy denied the helper's `O_RDONLY` open of
`guard.key` before a `mmap` syscall could be reached. The emitted
`endpoint:access_denied` envelope was `severity=high`,
`reason=guarded_access_denied`, `denied=true`, `intent=read`, `actor_uid=0`,
`authorized_uid=65534`, at `hook=open` for the trigger pid. The driver had
hard-coded `hook=mmap`. It now accepts `hook_any = ["open", "mmap"]` only for
the A12-mmap case; all other A11/A12 cases still require the exact configured
hook. This is a fail-closed observation at an earlier hook in the same guarded
open/mmap path, not a missing denial.

Attempt 3's raw benign alert attribution by actual emitter was:
`endpoint:process_creation` 36 alerts across 11 units
(`mprotect_anon_exec`, `untrusted_shared_library`,
`unknown_malware_calibrated_score`), `endpoint:network_intel` 2 alerts across
B1/B8-allowed (B1 sink `orphan_connect_result`; B8-allowed journal-only
unspecified reason) plus 2 unattributed pid-0
`bounded_state_or_attribution_gap` informational events preserved separately,
`endpoint:privilege_change` 8 alerts on B3 (`credential_state_committed` /
`setid_attempt_observed`), and the expected B9/B10 controls (2 shadow
`endpoint:access_denied` + 1 `endpoint:self_tamper` refused). B8 units are
journal-only because `egress.toml` has no `[bridge]`; their attributed
journal alerts are retained with unspecified reason rather than guessed.
These raw observations are triaged in `TRIAGE.md`; they are not a product
PASS and are not erased by the driver.

## 3. Attempt 4 (smoke after A12-mmap matcher clarification)

Attempt 4 used driver SHA-256
`c62f3a0f75313e861777f4040e6675d0a7e0b6360e3e1720e52f5545a3279df9` on a fresh
VM output directory. It is a smoke-only repeat of the 47-unit plan; no policy,
artifact, object, source, or pre-registration definition changed.

Result: **executed 47/47 units, blocked 0, 10 mismatched units / 10
mismatches**, exit code 0, cleanup `PASS`, policies after `OK`, startup
invariant failures 0, teardown/disarm failures 0, per-unit cleanup issues 0.
The sole mismatch class is the expected raw benign-detection FP on the 10
staging-helper units (B1, B3, B4, B5-read, B5-write, B6, B7, B8-allowed,
B8-sibling, B11); B2 remained detection TN. No attack-unit mismatch remained:
attack detection was `30/30` TP, attack enforcement `16/16` TP, A11 shadow
allowed was `8/8`, A13 was informational only (`4/4` units with 13 journal
events), A14 kill enforcement was `4/4`, benign enforcement was `13/13` TN
with 0 FP, B9/B10 expected controls matched `2/2`, and A12-mmap detection TP
was accepted at the armed `open` hook per §2.2. `severity_escalations`
recorded exactly A2, A5, A7, A9, A10 as in attempt 3. The raw benign alert
families and counts matched the attempt-3 attribution (36
`endpoint:process_creation`, 2 attributed `endpoint:network_intel` — B1
`orphan_connect_result` via sink and B8-allowed journal-only
`journal_or_unspecified` — plus 2 unattributed pid-0 info `network_intel`
events, 8 `endpoint:privilege_change` on B3, and the B9/B10 expected
controls). Attempt 4 therefore cleared the A12-mmap matcher issue and
remained limited to the retained raw benign observations triaged in
`TRIAGE.md`; it did not turn any raw FP into PASS.

## 4. Retention and non-qualification

Smoke attempts 1–4 stay preserved with their stdout and raw unit logs.
Mismatches, raw alerts, environment blocks, and any failed checks stay
recorded. The full 141-unit run is a separate fresh-path execution under the
same pinned policies and driver; only its own outcome and the pre-registered
metrics will be reported for the custom corpus. All Phase 4 output is
`PRE_FIX_DISCOVERY — NOT QUALIFICATION (continuation A2 legacy-signature
compatibility mode)`. Production remains **`NOT QUALIFIED`** and the frozen
rc.9 verdict remains **`FAIL`**.

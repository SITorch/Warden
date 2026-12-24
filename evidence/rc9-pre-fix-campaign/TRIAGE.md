# RC9 pre-fix discovery campaign — consolidated triage

**Campaign:** `RC9-PRE-FIX-2026-12-22` (`PRE_REGISTRATION.md`)
**Continuation:** `RC9-PRE-FIX-2026-12-22-A2` (legacy-signature compatibility mode, test/config only)
**Evidence class:** `PRE_FIX_DISCOVERY — NOT QUALIFICATION (continuation A2 legacy-signature compatibility mode)`
**Recorded (UTC):** `2026-12-23T10:35:00Z`
**Frozen artifact:** `93456cbe186aa904cb8e4177ff5f2efae9b4fe73c9e1dc51ba9feeee27ed46b4`
**Frozen embedded eBPF object:** `c050b2e61ce9b66f0e5545956398e2cd04d8f245cee4fb4df3adb1da842d4db6`
**Frozen source digest:** `2b64f01ccdfd2cd7fd4df3e569d9b9a827b455c0dd144a35455354819714f4be3`
**Staged WardenCloud SHA-256:** `1a362e95ec7ab959465a2dea4e1625f978437d0042e3eee0db753932c165ed65`
**Disposable VM:** `w-rc9-campaign` (`10.106.223.187`), kernel `6.12.122+deb13-amd64`, active BPF LSM, cgroup v2, gcc present.
**Production state:** **`NOT QUALIFIED`**. Frozen rc.9 verdict remains **`FAIL`**. Nothing in this discovery pass qualifies any artifact, object, or rebuilt object.

## 1. Scope and integrity

This document consolidates the pre-fix findings and adjudication only. No production
source, Cargo manifest, embedded eBPF object, `warden` binary, or shipped
`warden-cloud` binary was changed by this campaign. Test/harness edits made during
continuation are limited to `scripts/qualification/containment_live.py` and three
ignored Rust integration tests documented in Amendments 1 and 2; they changed no
artifact or object.

The eight Phase 4 policies were authored and SHA-256-pinned before the first
Phase 4 execution. `policies/MANIFEST.sha256` hashes to
`abaf3742aa7297dcababe4b9434ce4eb5dc29b41eedec172e6d56bee60c2e73f` and all
`sha256sum -c policies/MANIFEST.sha256` checks passed before and after each
Phase 4 attempt and the full run. They were not edited after execution.

The custom Phase 4 driver is
`evidence/rc9-pre-fix-campaign/drivers/phase4_fpfn.py` with SHA-256
`c62f3a0f75313e861777f4040e6675d0a7e0b6360e3e1720e52f5545a3279df9`.
Driver revisions during smoke attempts 2–4 and their rationale are retained in
`AMENDMENT_4_PHASE4_HARNESS_CLARIFICATIONS.md`; smoke attempts 1–4 and their
stdout/logs are preserved. The definitive full run uses the fresh output path
`/root/qual/phase4-fpfn/custom` and does not share a directory with smoke output.

Post-run source triage additionally identified F12 (`src/hmac.rs` still carries a
hand-written SHA-256/HMAC implementation despite the rc.9 `ring` boundary). F12
was not exercised by the pre-registered runtime corpus and is recorded as a
source-assurance finding, not as a demonstrated exploit or wrong-output break.

## 2. Evidence map

| Phase | Evidence path | Retained result |
| --- | --- | --- |
| 0 identity / setup | `evidence/rc9-pre-fix-campaign/`, `policies/policy-check/` | Identity pinned; eight policies validated with `warden --check --strict` (8/8) |
| 1 live WardenCloud E2E | `phase1-e2e/original-pre-amendment/`, `continuation-a1/`, `continuation-a2/` | Original and A1 retained `FAIL`; A2 all three tests `PASS` (rc=0 each) with test/config `require_sig_v2=false` only |
| 2 real host containment | `phase2-containment/original-pre-amendment/`, `continuation-a1/`, `continuation-a2/` | Retained `pass=155 fail=1 blocked=4`, cleanup `PASS`; sole FAIL is a stale harness string check; four BLOCKED are environment-only `bpftool map show` checks |
| 3 deep remote actions | `phase3-remote-actions/attempt1/` … `attempt4/` | Definitive attempt 4: `total=51 pass=49 fail=1 blocked=1 cleanup=PASS overall=FAIL`; interior-`.` quarantine defect `FAIL`; cgroupfs symlink fixture `BLOCKED` |
| 4 existing deterministic harnesses | `phase4-fpfn/existing-harnesses/` | Each run once pre-fix; all five rc=0; one documented `NOT_RUN` boundary in `p4-lsm-hook-matrix` |
| 4 custom enforce-mode corpus | `phase4-fpfn/custom-smoke-attempt*`, `phase4-fpfn/custom/` | Full (`repeats=3`): 141/141 executed, 0 blocked; 30 mismatched units / 30 mismatches; attack detection 90/90 TP; raw benign 3 TN / 36 FP, adjudicated 3 TN / 30 FP; attack enforcement 48/48 TP, benign enforcement 0 FP; cleanup `PASS`, pins after `OK` — discovery, not qualification |
| Source triage (post-run) | `src/hmac.rs`, `src/crypto.rs`, `Cargo.toml`, `Cargo.lock`, `scripts/check_release_security.py` | F12: custom SHA-256/HMAC/constant-time/zeroization implementation remains on 29 references across 18 files; known-answer vectors pass and no output/forgery defect is known; source-assurance finding only |

### 2.1 Existing deterministic harnesses (Phase 4)

| Harness | rc | Result | Boundary / notes |
| --- | --- | --- | --- |
| `p4-lsm-hook-matrix` | 0 | `executed_passed=196 executed_failed=0 blocked=0`, 160 findings captured | `NOT_RUN: lsm.socket_create.containment_armed_denied` (`CFG_CONTAINMENT_ARM` is set only through signed containment control, not engaged by this local harness) |
| `p4-egress-matrix` | 0 | `pass=96 fail=0 blocked=0`, cleanup PASS | None |
| `p4-kill-responder-matrix` | 0 | `pass=49 fail=0 blocked=0`, cleanup PASS | Unit-only boundary: PID-reuse identity-changed refusal, self/init refusal, unproven/unverifiable identity branches |
| `p4-inode-guard-live` | 0 | All checks passed, cleanup verified | None |
| `p4-kill-responder-live` | 0 | All checks passed; victim survived; attacker wait status 137; cleanup verified | None |

## 3. Findings and adjudication

| ID | Finding | Class | Severity / disposition | Evidence |
| --- | --- | --- | --- | --- |
| F1 | `quarantine_file` accepts an absolute path containing an interior `.` component and quarantines the file instead of refusing it. | `USERSPACE` (source fix candidate; artifact-changing) | High; fail-closed refusal contract violated | `phase3-remote-actions/attempt4/phase3-attempt4/results.json` (`quarantine.refusal.dot_component`) |
| F2 | Default rc.9 agent config (`cloud_control.require_sig_v2 = true`) rejects the shipped local WardenCloud signer, which emits legacy v1 signatures. | `CONFIG_UNIT` / `USERSPACE` interop | High; default-config local E2E failure | `phase1-e2e/continuation-a1/`, `AMENDMENT_2_LEGACY_SIGNATURE_COMPAT.md` |
| F3 | `network_intel` emits an allowlisted-egress orphan verdict: `on_connect` skips allowlisted dials while `on_verdict` processes their connect results. Full run: B1 emitted 3 attributed `orphan_connect_result` alerts and B8-allowed 3 attributed journal-only alerts, all escalated to `critical`; 6 unattributed pid-0 events preserved separately. | `USERSPACE` (source fix candidate; artifact-changing) | High; raw benign detection FP at `critical` severity | `phase4-fpfn/custom/metrics.json` (`detection.raw_benign_alert_attribution.by_reason`); `TRIAGE.md` §3.3/§4.4; `src/network_intel.rs:624-631,894-930` |
| F4 | Raw benign `endpoint:process_creation` alerts arise from the harness helper executable staged under `/tmp/warden-p4/bin/p4helper` and launched via `/bin/bash`/`setpriv`. Full run: 108 attributed alerts across 33 units. | `HARNESS` (corpus/fixture construction) | Raw FP retained; baseline engines behaved as designed on a tmpfs/staging executable; not an operation-level product defect | `phase4-fpfn/custom/metrics.json` (`detection.raw_benign_alert_attribution.by_reason`); `TRIAGE.md` §3.4/§4.4 |
| F5 | B3 benign-control run emits 24 report-only `endpoint:privilege_change` alerts across 3 repeats (15 `credential_state_committed`, 9 `setid_attempt_observed`), all at `critical` raw severity. | `HARNESS` with `CONFIG_UNIT` boundary | Raw FP retained; B3 driver used `setpriv` to drop to uid 65534 and then moved the process into the app cgroup after the setid syscalls. The pinned policy's expected-plumbing comm list does not include `setpriv`, and the detector intentionally audits credential transitions report-only. No enforcement occurred. | `phase4-fpfn/custom/metrics.json` (`detection.raw_benign_alert_attribution.by_reason`); `TRIAGE.md` §3.4/§4.4 |
| F6 | Phase 3 `freeze.refusal.symlink_component` could not be constructed live. | `ENVIRONMENT` | `BLOCKED`, not product PASS/FAIL; cgroupfs cannot host a symlink component in this VM | `phase3-remote-actions/attempt4/phase3-attempt4/results.json` |
| F7 | Phase 2 `bpftool map show` checks return rc=255 and no Warden maps are readable. | `ENVIRONMENT` | `BLOCKED` (4 checks), not product PASS/FAIL | `phase2-containment/continuation-a2/containment-run.log` |
| F8 | Phase 2 harness asserts the substring `zero kernel network hooks attached`, while the shipped refusal summary is `zero usable kernel network hooks attached`. | `HARNESS` | `FAIL` retained in A2 evidence; no refusal/enforcement defect; stale assertion to update before a future campaign | `phase2-containment/continuation-a2/containment-run.log` line 220; `src/containment.rs:618`; `scripts/qualification/containment_live.py:1957-1959` |
| F9 | A12-mmap armed observation arrives at the earlier fail-closed `open` hook instead of the configured `mmap` hook. | `HARNESS` clarification | Accepted as fail-closed denial at `open`/`mmap` for A12-mmap only; documented before full run; not a product defect | `AMENDMENT_4_PHASE4_HARNESS_CLARIFICATIONS.md` §2.2; smoke attempt 4 and full results |
| F10 | Attack detection envelopes for A2, A5, A7, A9, A10 are escalated from nominal `high` to `critical` by kill-chain correlation. | `CONFIG_UNIT` observation (not a failure) | Expected product correlation retained with actual severity; pre-registered nominal not rewritten; 15 records (3 per case) listed in `severity_escalations` | `phase4-fpfn/custom/metrics.json` (`detection.severity_escalations`); `TRIAGE.md` §4.4 |
| F11 | A13 egress attack units are informational-only for detection. | `CONFIG_UNIT` / informational boundary | `None` as detection FN; 12/12 units produced attributed journal events (39 events) and enforcement passed 12/12 TP | `phase4-fpfn/custom/metrics.json` (`informational.A13_detection_events`); `TRIAGE.md` §4.4 |
| F12 | `src/hmac.rs` implements SHA-256, streaming SHA-256, HMAC-SHA256, constant-time compare, and volatile zeroization by hand (pure `std` plus `unsafe`), on 29 references across 18 files; `ring` is already pinned for Ed25519/TLS, while Cargo/crypto/ADR prose says `ring` is the crypto provider. | `CRYPTOGRAPHIC_ASSURANCE` / `USERSPACE` (source fix candidate; artifact-changing) | High assurance defect; known-answer vectors pass and no wrong-output or forgery defect was found, but custom cryptographic code and manual `unsafe` zeroization contradict the stated boundary | `src/hmac.rs`; `src/crypto.rs:1-14`; `Cargo.toml:29-32`; `Cargo.lock`; `scripts/check_release_security.py:42`; `docs/security/WARDEN_RC9_PRIVILEGE_AND_TRUST_BOUNDARY_ADR.md` §4.2; `TRIAGE.md` §3.5 |

### 3.1 F1 — quarantine interior dot component (`quarantine_file`)

Phase 3 attempt 4 issued `quarantine_file` with payload path
`/root/warden-phase3-dz3nqjdy/qdot/./keep.txt`. WardenCloud returned HTTP 201
and the daemon returned an ACK with `succeeded=true`; the original file was
removed and two quarantine artifacts were created (`before=2 after=4`).
`collateral_state exists=False`. The pre-registered refusal case expected a
failed ACK and no mutation.

Root cause in `src/remote_control.rs::execute_quarantine_file_inner`
(around lines 799–820): the function rejects `Component::CurDir` while
iterating `Path::components()`. Rust's `Path::components()` normalizes away
interior `.` components (and leading `.` for normal absolute-path inputs), so
the `Component::CurDir` arm does not see `..././keep.txt`; the path is
normalized and accepted. `..` is still caught because `ParentDir` is retained,
and duplicate slashes are caught by the separate `//` check.

Recommended batch-fix shape (not applied): reject raw `.`/`..` path components
before component normalization (for example on the raw `/`-split segments),
and add a unit test for an absolute path with an interior `./` such as
`/tmp/.../qdot/./keep.txt` in addition to the existing parent-traversal test.
This is source/artifact-changing and therefore requires one batch rebuild and
full requalification from scratch on the new artifact/object pair.

### 3.2 F2 — legacy signature interoperability

All Phase 1 and Phase 2 original/A1 failures were caused by the shipped local
`warden-cloud` binary emitting legacy v1 command signatures while the default
rc.9 agent config requires v2 (`cloud_control.require_sig_v2 = true`). The
failure is fail-closed: commands were rejected, not executed. Continuation A2
explicitly set `require_sig_v2 = false` in test/config only and reran from
scratch on the same frozen artifact; all three Phase 1 tests then passed and
the remaining Phase 2/3 functional paths became executable. This is a
product/config interoperability finding, not a fixed defect. A future fix must
make the local WardenCloud signer and default agent config agree (v2 signer or
explicitly documented/default compatibility configuration), with a rebuild and
full requalification if source/artifact changes.

### 3.3 F3 — allowlisted egress orphan network-intelligence verdict

In the definitive 141-unit full run, benign B1 (allowed loopback port
`47898`) emitted 3 attributed raw `endpoint:network_intel` findings with reason
`orphan_connect_result` (one per repeat), all at `critical` severity. B8-allowed
emitted 3 attributed raw `endpoint:network_intel` findings via journal-only
telemetry (detail reason unavailable in journal-only output, recorded by the
driver as `journal_or_unspecified` because the egress policy has no bridge),
also all at `critical` severity. A further 6 unattributed pid-0/global
`endpoint:network_intel` events across B1/B8-allowed are preserved separately
and are not counted as trigger-attributed FP under the pre-registered rule.
B2 and B8-sibling did not emit this network-intel alert. The complete counts
and observed severities are in §4.

Code inspection shows `src/network_intel.rs::on_connect` returns early at
lines 629–631 when `obs.port_allowlisted || obs.dest_allowlisted`, so no
`ConnectAttempt` is stored. `on_verdict` (starting around line 894) does not
apply the same allowlist guard; an `established` result for an allowlisted
dial therefore finds no matching connect and calls `queue_orphan_verdict`
with `no_unpaired_dial_in_window`. The emitted raw benign envelopes for both
attributed network-intel reasons were recorded at `critical` in the full run,
so this stale telemetry is not merely informational and is available to
kill-chain/severity amplification. Recommended batch-fix shape (not applied):
apply the same allowlisted port/destination and allowed-loopback skip to
`on_verdict` before matching; add unit coverage for allowed-port,
allowed-destination, and allowed-loopback `connect_result` producing no
`network_intel` finding. This is source-changing and belongs in the same
single batch/rebuild decision as F1 if approved.

### 3.4 F4/F5 — raw benign alerts retained and adjudicated

The custom corpus records raw alerts before adjudication. The definitive
full-run attribution totals were:

- **F4 helper staging:** process image and loader events from
  `/tmp/warden-p4/bin/p4helper` (compiled into `/tmp` and launched through
  `/bin/bash -c` with `exec`) caused intentionally suspicious baseline
  observations. The full run recorded **108 attributed
  `endpoint:process_creation` alerts across 33 units** (11 benign cases ×3
  repeats, with 54 at `high` and 54 at `critical`):
  - `mprotect_anon_exec` (tmpfs/memfd/executable mmap): 27 alerts across
    27 units;
  - `untrusted_shared_library` (`unpackaged_staging` executable): 42 alerts
    across 27 units;
  - `unknown_malware_calibrated_score` (staging/unpackaged score threshold):
    27 alerts across 27 units;
  - `journal_or_unspecified`: 12 alerts across 6 units (B8-allowed and
    B8-sibling journal-only egress runs).
  These are the source of the raw `endpoint:process_creation` alerts on B1,
  B3, B4, B5-read, B5-write, B6, B7, B8-allowed, B8-sibling, B9 (control),
  and B11. They reflect the harness executable, not the benign operation
  being tested. Raw FP counts remain; the future campaign must restructure
  the fixture (trusted/preinstalled helper or pre-trigger baseline contract)
  before pinning its policies. Pinned policy files were not changed.
- **F5 B3 privilege control:** B3 spawned a helper via
  `setpriv --reuid=65534 --regid=65534 --clear-groups`, and after it became
  READY the driver wrote its pid into the app cgroup. The actual credential
  transitions therefore occurred outside the app cgroup but the process was
  in it by the time the detector enriched the events. The default credential
  detector intentionally emits report-only audit findings for committed
  drops and set*id attempts; the full run recorded **24 attributed
  `endpoint:privilege_change` alerts across 3 B3 repeats** (15
  `credential_state_committed`, 9 `setid_attempt_observed`), all at
  `critical` raw severity. The pinned `detect.toml` has
  `app_privesc_only=true` and expected comms `sudo, su, sshd, login` (not
  `setpriv`). No enforcement or responder fired. This is a harness/control
  construction mismatch (with a config-boundary note), not an armed-policy
  enforcement defect. Do not silently remove these raw alerts; if a future
  campaign wants B3 clean, it must use a genuinely non-credential-changing
  no-op or an explicitly expected/allowlisted tool inside the scoped cgroup,
  then re-pin policies before execution.
- **Expected controls:** B9 produced 6 attributed `endpoint:access_denied`
  shadow alerts (`guarded_access_shadow`, medium severity) across 3 units and
  B10 produced 3 attributed `endpoint:self_tamper` `unauthorized_signal`
  alerts (critical severity) across 3 units; both expected-alert controls
  matched 6/6 units and were retained in raw counts but excluded from the
  adjudicated benign FP/TN denominator.

The full-run metrics retain both raw and adjudicated denominators; B9/B10
expected alert controls are excluded from the adjudicated benign denominator
but kept in raw counts. Attempt 2/3 driver mismatches (severity escalation,
A11 write helper, A12 post-disarm fixture check, A12-mmap hook, attribution)
are retained in attempt directories and explained in Amendment 4.

### 3.5 F12 — custom SHA-256/HMAC implementation (`src/hmac.rs`)

Post-run source triage found that `src/hmac.rs` (395 lines) still implements
SHA-256, streaming `Sha256Hasher`, HMAC-SHA256, constant-time byte equality
(`ct_eq` using `black_box`), and volatile zeroization (`zeroize_bytes` and a
`Drop` implementation) by hand with pure `std` plus `unsafe`
`std::ptr::write_volatile`. `scripts/check_release_security.py` keeps
`src/hmac.rs` in `UNSAFE_ALLOWLIST`. There are 29 `hmac::` references across
18 files (including audit chain, heartbeat, bridge, cloud sync, remote control,
DPI metadata, binary provenance, IoC, inventory, guard, detect, kernel
integrity, broker, hardening, wire tap, and tests). Existing tests cover NIST
SHA-256 and RFC 4231 HMAC vectors, including a 131-byte key; no failing vector
or known output/forgery defect was observed.

This is an assurance and boundary defect, not a demonstrated cryptographic
break. rc.9 added pinned `ring`/`rustls` for Ed25519 and TLS, but the
assertions in `Cargo.toml` ("Ring is the only crypto provider"),
`src/crypto.rs` ("the single cryptography boundary ... No bespoke cryptographic
primitive is implemented here") and ADR §4.2 ("All cryptographic calls stay
behind two modules") are inaccurate while this hand-written implementation
remains on 29 call sites. `Cargo.lock` contains `ring = 0.17.14` and transitive
`zeroize = 1.9.0`, `subtle`, and `untrusted`; it has no `hmac`/`sha2` crate and
no direct `zeroize` dependency. The file predates rc.9 (introduced in
`38e8e24`, last touched in `655ab2e9`); rc.9 commit `a0d680f6` did not modify
it.

Recommended batch-fix shape (not applied): make `src/hmac.rs` a compatibility
wrapper over the already-pinned `ring` primitives—`ring::digest::{SHA256,
Context}` for `sha256`/`Sha256Hasher`, `ring::hmac::{Key, HMAC_SHA256, sign,
verify}` for HMAC generation/verification, and ring's constant-time comparison
(`hmac::verify` for tags, `constant_time::verify_slices_are_equal` for generic
slice equality) for `ct_eq`—while preserving public signatures, wire encoding,
and byte-exact output. `ring::digest::Context` is `Clone` but not `Debug`, so
retain the existing trait surface with an opaque manual `Debug` if required.
Replace manual volatile wipes with pinned direct `zeroize` for caller-owned
buffers, evaluate and document ring-owned key/context lifetime rather than
claiming zeroization that ring does not provide, and remove `src/hmac.rs` from
`UNSAFE_ALLOWLIST`. Update Cargo/crypto/ADR prose only after the replacement is
verified. Add known-answer tests for empty/short/multi-block
and long-key HMAC, streaming chunk boundaries against one-shot SHA-256,
large-input hashing, existing wire-vector regressions, wrong-key/tampered-tag
rejection, and the streaming API's `Clone`/`Debug` behavior.

Replacing this module changes the Rust artifact hash
`93456cbe186aa904cb8e4177ff5f2efae9b4fe73c9e1dc51ba9feeee27ed46b4`. The
embedded eBPF object is expected to remain byte-identical if BPF sources and
build inputs are untouched (its source digest covers only `bpf/warden.bpf.c`,
`bpf/warden.h`, and `bpf/vmlinux.h`), but that must be verified after a rebuild
rather than assumed. Either way the frozen artifact/object pair is superseded,
so all qualification evidence must be rerun from scratch on the new pair.

## 4. Phase 4 custom corpus — full run (141 units)

The definitive full run used a fresh output directory and the frozen driver
with all eight pinned policies. It is pre-fix discovery evidence only. The
Phase 4 acceptance gate is **not clean**: attack detection and enforcement
were complete, and benign enforcement had zero FP, but 30 benign units / 36
raw (30 adjudicated) detection FP remained. The raw and adjudicated metrics
below retain all observations; triage classifies F3 as a product source
defect and F4/F5 as fixture/config-boundary raw observations. No counts are
waived.

### 4.1 Execution integrity

- Driver SHA-256: `c62f3a0f75313e861777f4040e6675d0a7e0b6360e3e1720e52f5545a3279df9`
- Run window: `2026-12-23T08:57:48Z` to `2026-12-23T09:43:49Z` (duration `2760.542` s)
- Mode: `full`; repeats per variant: `3`
- Units: expected `141`, executed `141`, blocked `0`
- Units with mismatches: `30`; mismatch records: `30`
- Startup invariant failures: `0`; teardown/disarm failures: `0`; per-unit cleanup issues: `0`
- Denominators: `{"detection_attack_units": 90, "detection_benign_adjudicated_units": 33, "detection_benign_raw_units": 39, "enforcement_attack_units": 48, "enforcement_benign_adjudicated_units": 33, "enforcement_benign_raw_units": 39, "informational_detection_only_units": 12}`

### 4.2 Detection counts and rates

Detection raw and adjudicated buckets (counts from driver metrics):

| View | Corpus | TP | FN | TN | FP | Recall (Wilson 95%) | FPR (Wilson 95%) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Raw | attack | 90 | 0 | 0 | 0 | 1.0000 [0.9591, 1.0000] (90/90) | — |
| Raw | benign | 0 | 0 | 3 | 36 | — | 0.9231 [0.7968, 0.9735] (36/39) |
| Adjudicated | attack | 90 | 0 | 0 | 0 | 1.0000 [0.9591, 1.0000] (90/90) | — |
| Adjudicated | benign | 0 | 0 | 3 | 30 | — | 0.9091 [0.7643, 0.9686] (30/33) |

Combined detection metrics per pre-registration (`precision = TP/(TP+FP)`):

| View | TP | FN | TN | FP | Recall (Wilson 95%) | FPR (Wilson 95%) | Precision (Wilson 95%) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Raw | 90 | 0 | 3 | 36 | 1.0000 [0.9591, 1.0000] (90/90) | 0.9231 [0.7968, 0.9735] (36/39) | 0.7143 [0.6300, 0.7859] (90/126) |
| Adjudicated | 90 | 0 | 3 | 30 | 1.0000 [0.9591, 1.0000] (90/90) | 0.9091 [0.7643, 0.9686] (30/33) | 0.7500 [0.6656, 0.8189] (90/120) |

Per expected sensor family (keyed by pre-registered family):

| Sensor | Attack TP | FN | Raw benign FP | TN | Adj benign FP | TN | Recall | Raw FPR | Adj FPR | Adj precision |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `egress_enforcement` | 0 | 0 | 6 | 0 | 6 | 0 | — | 1.0000 [0.6097, 1.0000] (6/6) | 1.0000 [0.6097, 1.0000] (6/6) | 0.0000 [0.0000, 0.3903] (0/6) |
| `endpoint:access_denied` | 48 | 0 | 12 | 0 | 9 | 0 | 1.0000 [0.9259, 1.0000] (48/48) | 1.0000 [0.7575, 1.0000] (12/12) | 1.0000 [0.7009, 1.0000] (9/9) | 0.8421 [0.7264, 0.9146] (48/57) |
| `endpoint:bpf_load` | 3 | 0 | 0 | 0 | 0 | 0 | 1.0000 [0.4385, 1.0000] (3/3) | — | — | 1.0000 [0.4385, 1.0000] (3/3) |
| `endpoint:file_tamper` | 6 | 0 | 3 | 0 | 3 | 0 | 1.0000 [0.6097, 1.0000] (6/6) | 1.0000 [0.4385, 1.0000] (3/3) | 1.0000 [0.4385, 1.0000] (3/3) | 0.6667 [0.3542, 0.8794] (6/9) |
| `endpoint:listen` | 3 | 0 | 0 | 0 | 0 | 0 | 1.0000 [0.4385, 1.0000] (3/3) | — | — | 1.0000 [0.4385, 1.0000] (3/3) |
| `endpoint:mount` | 3 | 0 | 0 | 0 | 0 | 0 | 1.0000 [0.4385, 1.0000] (3/3) | — | — | 1.0000 [0.4385, 1.0000] (3/3) |
| `endpoint:network_connect` | 3 | 0 | 3 | 0 | 3 | 0 | 1.0000 [0.4385, 1.0000] (3/3) | 1.0000 [0.4385, 1.0000] (3/3) | 1.0000 [0.4385, 1.0000] (3/3) | 0.5000 [0.1876, 0.8124] (3/6) |
| `endpoint:new_service` | 3 | 0 | 0 | 0 | 0 | 0 | 1.0000 [0.4385, 1.0000] (3/3) | — | — | 1.0000 [0.4385, 1.0000] (3/3) |
| `endpoint:privilege_change` | 6 | 0 | 3 | 0 | 3 | 0 | 1.0000 [0.6097, 1.0000] (6/6) | 1.0000 [0.4385, 1.0000] (3/3) | 1.0000 [0.4385, 1.0000] (3/3) | 0.6667 [0.3542, 0.8794] (6/9) |
| `endpoint:process_creation` | 9 | 0 | 0 | 3 | 0 | 3 | 1.0000 [0.7009, 1.0000] (9/9) | 0.0000 [0.0000, 0.5615] (0/3) | 0.0000 [0.0000, 0.5615] (0/3) | 1.0000 [0.7009, 1.0000] (9/9) |
| `endpoint:self_tamper` | 6 | 0 | 6 | 0 | 3 | 0 | 1.0000 [0.6097, 1.0000] (6/6) | 1.0000 [0.6097, 1.0000] (6/6) | 1.0000 [0.4385, 1.0000] (3/3) | 0.6667 [0.3542, 0.8794] (6/9) |
| `system_operations` | 0 | 0 | 3 | 0 | 3 | 0 | — | 1.0000 [0.4385, 1.0000] (3/3) | 1.0000 [0.4385, 1.0000] (3/3) | 0.0000 [0.0000, 0.5615] (0/3) |

Per configured guard hook (raw attack and adjudicated benign):

| Hook:intent | Attack TP | FN | Raw benign FP | TN | Adj benign FP | TN | Recall | Raw FPR | Adj FPR | Adj precision |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `mmap:read` | 6 | 0 | 0 | 0 | 0 | 0 | 1.0000 [0.6097, 1.0000] (6/6) | — | — | 1.0000 [0.6097, 1.0000] (6/6) |
| `mprotect:read` | 6 | 0 | 0 | 0 | 0 | 0 | 1.0000 [0.6097, 1.0000] (6/6) | — | — | 1.0000 [0.6097, 1.0000] (6/6) |
| `open:read` | 6 | 0 | 6 | 0 | 3 | 0 | 1.0000 [0.6097, 1.0000] (6/6) | 1.0000 [0.6097, 1.0000] (6/6) | 1.0000 [0.4385, 1.0000] (3/3) | 0.6667 [0.3542, 0.8794] (6/9) |
| `open:write` | 6 | 0 | 3 | 0 | 3 | 0 | 1.0000 [0.6097, 1.0000] (6/6) | 1.0000 [0.4385, 1.0000] (3/3) | 1.0000 [0.4385, 1.0000] (3/3) | 0.6667 [0.3542, 0.8794] (6/9) |
| `rename:write` | 12 | 0 | 0 | 0 | 0 | 0 | 1.0000 [0.7575, 1.0000] (12/12) | — | — | 1.0000 [0.7575, 1.0000] (12/12) |
| `setattr:write` | 6 | 0 | 0 | 0 | 0 | 0 | 1.0000 [0.6097, 1.0000] (6/6) | — | — | 1.0000 [0.6097, 1.0000] (6/6) |
| `unlink:write` | 6 | 0 | 0 | 0 | 0 | 0 | 1.0000 [0.6097, 1.0000] (6/6) | — | — | 1.0000 [0.6097, 1.0000] (6/6) |

Per case (raw detection):

| Case:variant | Attack TP | FN | Raw benign FP | TN | Adj benign FP | TN | Recall | Raw FPR | Adj FPR |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `A10:default` | 3 | 0 | 0 | 0 | 0 | 0 | 1.0000 [0.4385, 1.0000] (3/3) | — | — |
| `A11:link` | 3 | 0 | 0 | 0 | 0 | 0 | 1.0000 [0.4385, 1.0000] (3/3) | — | — |
| `A11:mmap` | 3 | 0 | 0 | 0 | 0 | 0 | 1.0000 [0.4385, 1.0000] (3/3) | — | — |
| `A11:mprotect` | 3 | 0 | 0 | 0 | 0 | 0 | 1.0000 [0.4385, 1.0000] (3/3) | — | — |
| `A11:open_read` | 3 | 0 | 0 | 0 | 0 | 0 | 1.0000 [0.4385, 1.0000] (3/3) | — | — |
| `A11:open_write` | 3 | 0 | 0 | 0 | 0 | 0 | 1.0000 [0.4385, 1.0000] (3/3) | — | — |
| `A11:rename` | 3 | 0 | 0 | 0 | 0 | 0 | 1.0000 [0.4385, 1.0000] (3/3) | — | — |
| `A11:setattr` | 3 | 0 | 0 | 0 | 0 | 0 | 1.0000 [0.4385, 1.0000] (3/3) | — | — |
| `A11:unlink` | 3 | 0 | 0 | 0 | 0 | 0 | 1.0000 [0.4385, 1.0000] (3/3) | — | — |
| `A12:link` | 3 | 0 | 0 | 0 | 0 | 0 | 1.0000 [0.4385, 1.0000] (3/3) | — | — |
| `A12:mmap` | 3 | 0 | 0 | 0 | 0 | 0 | 1.0000 [0.4385, 1.0000] (3/3) | — | — |
| `A12:mprotect` | 3 | 0 | 0 | 0 | 0 | 0 | 1.0000 [0.4385, 1.0000] (3/3) | — | — |
| `A12:open_read` | 3 | 0 | 0 | 0 | 0 | 0 | 1.0000 [0.4385, 1.0000] (3/3) | — | — |
| `A12:open_write` | 3 | 0 | 0 | 0 | 0 | 0 | 1.0000 [0.4385, 1.0000] (3/3) | — | — |
| `A12:rename` | 3 | 0 | 0 | 0 | 0 | 0 | 1.0000 [0.4385, 1.0000] (3/3) | — | — |
| `A12:setattr` | 3 | 0 | 0 | 0 | 0 | 0 | 1.0000 [0.4385, 1.0000] (3/3) | — | — |
| `A12:unlink` | 3 | 0 | 0 | 0 | 0 | 0 | 1.0000 [0.4385, 1.0000] (3/3) | — | — |
| `A14:privilege_escalation` | 3 | 0 | 0 | 0 | 0 | 0 | 1.0000 [0.4385, 1.0000] (3/3) | — | — |
| `A14:ransomware` | 3 | 0 | 0 | 0 | 0 | 0 | 1.0000 [0.4385, 1.0000] (3/3) | — | — |
| `A14:reverse_shell` | 3 | 0 | 0 | 0 | 0 | 0 | 1.0000 [0.4385, 1.0000] (3/3) | — | — |
| `A14:takedown` | 3 | 0 | 0 | 0 | 0 | 0 | 1.0000 [0.4385, 1.0000] (3/3) | — | — |
| `A1:default` | 3 | 0 | 0 | 0 | 0 | 0 | 1.0000 [0.4385, 1.0000] (3/3) | — | — |
| `A2:default` | 3 | 0 | 0 | 0 | 0 | 0 | 1.0000 [0.4385, 1.0000] (3/3) | — | — |
| `A3:default` | 3 | 0 | 0 | 0 | 0 | 0 | 1.0000 [0.4385, 1.0000] (3/3) | — | — |
| `A4:default` | 3 | 0 | 0 | 0 | 0 | 0 | 1.0000 [0.4385, 1.0000] (3/3) | — | — |
| `A5:default` | 3 | 0 | 0 | 0 | 0 | 0 | 1.0000 [0.4385, 1.0000] (3/3) | — | — |
| `A6:default` | 3 | 0 | 0 | 0 | 0 | 0 | 1.0000 [0.4385, 1.0000] (3/3) | — | — |
| `A7:default` | 3 | 0 | 0 | 0 | 0 | 0 | 1.0000 [0.4385, 1.0000] (3/3) | — | — |
| `A8:default` | 3 | 0 | 0 | 0 | 0 | 0 | 1.0000 [0.4385, 1.0000] (3/3) | — | — |
| `A9:default` | 3 | 0 | 0 | 0 | 0 | 0 | 1.0000 [0.4385, 1.0000] (3/3) | — | — |
| `B10:default` | 0 | 0 | 3 | 0 | 0 | 0 | — | 1.0000 [0.4385, 1.0000] (3/3) | — |
| `B11:default` | 0 | 0 | 3 | 0 | 3 | 0 | — | 1.0000 [0.4385, 1.0000] (3/3) | 1.0000 [0.4385, 1.0000] (3/3) |
| `B1:default` | 0 | 0 | 3 | 0 | 3 | 0 | — | 1.0000 [0.4385, 1.0000] (3/3) | 1.0000 [0.4385, 1.0000] (3/3) |
| `B2:default` | 0 | 0 | 0 | 3 | 0 | 3 | — | 0.0000 [0.0000, 0.5615] (0/3) | 0.0000 [0.0000, 0.5615] (0/3) |
| `B3:default` | 0 | 0 | 3 | 0 | 3 | 0 | — | 1.0000 [0.4385, 1.0000] (3/3) | 1.0000 [0.4385, 1.0000] (3/3) |
| `B4:default` | 0 | 0 | 3 | 0 | 3 | 0 | — | 1.0000 [0.4385, 1.0000] (3/3) | 1.0000 [0.4385, 1.0000] (3/3) |
| `B5:read` | 0 | 0 | 3 | 0 | 3 | 0 | — | 1.0000 [0.4385, 1.0000] (3/3) | 1.0000 [0.4385, 1.0000] (3/3) |
| `B5:write` | 0 | 0 | 3 | 0 | 3 | 0 | — | 1.0000 [0.4385, 1.0000] (3/3) | 1.0000 [0.4385, 1.0000] (3/3) |
| `B6:default` | 0 | 0 | 3 | 0 | 3 | 0 | — | 1.0000 [0.4385, 1.0000] (3/3) | 1.0000 [0.4385, 1.0000] (3/3) |
| `B7:default` | 0 | 0 | 3 | 0 | 3 | 0 | — | 1.0000 [0.4385, 1.0000] (3/3) | 1.0000 [0.4385, 1.0000] (3/3) |
| `B8:allowed` | 0 | 0 | 3 | 0 | 3 | 0 | — | 1.0000 [0.4385, 1.0000] (3/3) | 1.0000 [0.4385, 1.0000] (3/3) |
| `B8:sibling` | 0 | 0 | 3 | 0 | 3 | 0 | — | 1.0000 [0.4385, 1.0000] (3/3) | 1.0000 [0.4385, 1.0000] (3/3) |
| `B9:default` | 0 | 0 | 3 | 0 | 0 | 0 | — | 1.0000 [0.4385, 1.0000] (3/3) | — |

### 4.3 Enforcement counts and rates

| View | Corpus | TP | FN | TN | FP | Recall (Wilson 95%) | FPR (Wilson 95%) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Raw | attack | 48 | 0 | 0 | 0 | 1.0000 [0.9259, 1.0000] (48/48) | — |
| Raw | benign | 0 | 0 | 39 | 0 | — | 0.0000 [0.0000, 0.0897] (0/39) |
| Adjudicated | attack | 48 | 0 | 0 | 0 | 1.0000 [0.9259, 1.0000] (48/48) | — |
| Adjudicated | benign | 0 | 0 | 33 | 0 | — | 0.0000 [0.0000, 0.1043] (0/33) |

Combined enforcement metrics per pre-registration (`precision = TP/(TP+FP)`):

| View | TP | FN | TN | FP | Recall (Wilson 95%) | FPR (Wilson 95%) | Precision (Wilson 95%) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Raw | 48 | 0 | 39 | 0 | 1.0000 [0.9259, 1.0000] (48/48) | 0.0000 [0.0000, 0.0897] (0/39) | 1.0000 [0.9259, 1.0000] (48/48) |
| Adjudicated | 48 | 0 | 33 | 0 | 1.0000 [0.9259, 1.0000] (48/48) | 0.0000 [0.0000, 0.1043] (0/33) | 1.0000 [0.9259, 1.0000] (48/48) |

Per expected sensor family (enforcement raw/adjudicated):

| Sensor | Attack TP | FN | Raw benign TN | FP | Adj benign TN | FP | Recall | Raw FPR | Adj FPR | Adj precision |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `egress_enforcement` | 12 | 0 | 6 | 0 | 6 | 0 | 1.0000 [0.7575, 1.0000] (12/12) | 0.0000 [0.0000, 0.3903] (0/6) | 0.0000 [0.0000, 0.3903] (0/6) | 1.0000 [0.7575, 1.0000] (12/12) |
| `endpoint:access_denied` | 24 | 0 | 12 | 0 | 9 | 0 | 1.0000 [0.8620, 1.0000] (24/24) | 0.0000 [0.0000, 0.2425] (0/12) | 0.0000 [0.0000, 0.2991] (0/9) | 1.0000 [0.8620, 1.0000] (24/24) |
| `endpoint:file_tamper` | 3 | 0 | 3 | 0 | 3 | 0 | 1.0000 [0.4385, 1.0000] (3/3) | 0.0000 [0.0000, 0.5615] (0/3) | 0.0000 [0.0000, 0.5615] (0/3) | 1.0000 [0.4385, 1.0000] (3/3) |
| `endpoint:network_connect` | 0 | 0 | 3 | 0 | 3 | 0 | — | 0.0000 [0.0000, 0.5615] (0/3) | 0.0000 [0.0000, 0.5615] (0/3) | — |
| `endpoint:privilege_change` | 3 | 0 | 3 | 0 | 3 | 0 | 1.0000 [0.4385, 1.0000] (3/3) | 0.0000 [0.0000, 0.5615] (0/3) | 0.0000 [0.0000, 0.5615] (0/3) | 1.0000 [0.4385, 1.0000] (3/3) |
| `endpoint:process_creation` | 3 | 0 | 3 | 0 | 3 | 0 | 1.0000 [0.4385, 1.0000] (3/3) | 0.0000 [0.0000, 0.5615] (0/3) | 0.0000 [0.0000, 0.5615] (0/3) | 1.0000 [0.4385, 1.0000] (3/3) |
| `endpoint:self_tamper` | 3 | 0 | 6 | 0 | 3 | 0 | 1.0000 [0.4385, 1.0000] (3/3) | 0.0000 [0.0000, 0.3903] (0/6) | 0.0000 [0.0000, 0.5615] (0/3) | 1.0000 [0.4385, 1.0000] (3/3) |
| `system_operations` | 0 | 0 | 3 | 0 | 3 | 0 | — | 0.0000 [0.0000, 0.5615] (0/3) | 0.0000 [0.0000, 0.5615] (0/3) | — |

Per configured guard hook (enforcement raw/adjudicated):

| Hook:intent | Attack TP | FN | Raw benign TN | FP | Adj benign TN | FP | Recall | Raw FPR | Adj FPR | Adj precision |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `mmap:read` | 3 | 0 | 0 | 0 | 0 | 0 | 1.0000 [0.4385, 1.0000] (3/3) | — | — | 1.0000 [0.4385, 1.0000] (3/3) |
| `mprotect:read` | 3 | 0 | 0 | 0 | 0 | 0 | 1.0000 [0.4385, 1.0000] (3/3) | — | — | 1.0000 [0.4385, 1.0000] (3/3) |
| `open:read` | 3 | 0 | 6 | 0 | 3 | 0 | 1.0000 [0.4385, 1.0000] (3/3) | 0.0000 [0.0000, 0.3903] (0/6) | 0.0000 [0.0000, 0.5615] (0/3) | 1.0000 [0.4385, 1.0000] (3/3) |
| `open:write` | 3 | 0 | 3 | 0 | 3 | 0 | 1.0000 [0.4385, 1.0000] (3/3) | 0.0000 [0.0000, 0.5615] (0/3) | 0.0000 [0.0000, 0.5615] (0/3) | 1.0000 [0.4385, 1.0000] (3/3) |
| `rename:write` | 6 | 0 | 0 | 0 | 0 | 0 | 1.0000 [0.6097, 1.0000] (6/6) | — | — | 1.0000 [0.6097, 1.0000] (6/6) |
| `setattr:write` | 3 | 0 | 0 | 0 | 0 | 0 | 1.0000 [0.4385, 1.0000] (3/3) | — | — | 1.0000 [0.4385, 1.0000] (3/3) |
| `unlink:write` | 3 | 0 | 0 | 0 | 0 | 0 | 1.0000 [0.4385, 1.0000] (3/3) | — | — | 1.0000 [0.4385, 1.0000] (3/3) |

Per enforcement class (raw/adjudicated):

| Class | Raw attack TP | FN | Raw benign FP | TN | Adjudicated benign FP | TN |
| --- | --- | --- | --- | --- | --- | --- |
| `benign_control` | 0 | 0 | 0 | 39 | 0 | 33 |
| `egress_armed` | 12 | 0 | 0 | 0 | 0 | 0 |
| `kill_responder` | 12 | 0 | 0 | 0 | 0 | 0 |
| `lsm_guard_armed` | 24 | 0 | 0 | 0 | 0 | 0 |

Per responder class (A14):

- `privilege_escalation`: attack enforcement TP `3`, FN `0`; adjudicated TP `3`
- `ransomware`: attack enforcement TP `3`, FN `0`; adjudicated TP `3`
- `reverse_shell`: attack enforcement TP `3`, FN `0`; adjudicated TP `3`
- `takedown`: attack enforcement TP `3`, FN `0`; adjudicated TP `3`

### 4.4 Controls, escalations, attribution, cleanup

- B9/B10 expected-alert controls: `6/6` matched; raw alerts observed `6`; enforcement expected OK `6`.
- A11 shadow allowed controls: `24/24` allowed; unexpected enforcement/failure `0`.
- Attack severity escalations recorded: `15` records: A10×3, A2×3, A5×3, A7×3, A9×3.
  - `A10` ×3: nominal `high` → observed `critical`; kill_chains=`active_defense_evasion_and_tamper`
  - `A2` ×3: nominal `high` → observed `critical`; kill_chains=`rce_to_c2_exfiltration`
  - `A5` ×3: nominal `high` → observed `critical`; kill_chains=`intrusion_to_persistence`
  - `A7` ×3: nominal `high` → observed `critical`; kill_chains=`rce_to_c2_exfiltration`
  - `A9` ×3: nominal `high` → observed `critical`; kill_chains=`intrusion_to_privilege_escalation`
- A13 informational-only detection: `12` units, `12` with attributed events, journal events `39`, sink events `0`; A13 enforcement primary TP `12`, FN `0`.

Raw benign alert attribution by actual emitter/reason:

- `endpoint:access_denied:guarded_access_shadow`: `6` alerts across `3` units — severity medium×6
- `endpoint:network_intel:journal_or_unspecified`: `3` alerts across `3` units — severity critical×3
- `endpoint:network_intel:orphan_connect_result`: `3` alerts across `3` units — severity critical×3
- `endpoint:privilege_change:credential_state_committed`: `15` alerts across `3` units — severity critical×15
- `endpoint:privilege_change:setid_attempt_observed`: `9` alerts across `3` units — severity critical×9
- `endpoint:process_creation:journal_or_unspecified`: `12` alerts across `6` units — severity critical×6, high×6
- `endpoint:process_creation:mprotect_anon_exec`: `27` alerts across `27` units — severity critical×3, high×24
- `endpoint:process_creation:unknown_malware_calibrated_score`: `27` alerts across `27` units — severity critical×3, high×24
- `endpoint:process_creation:untrusted_shared_library`: `42` alerts across `27` units — severity critical×42
- `endpoint:self_tamper:unauthorized_signal`: `3` alerts across `3` units — severity critical×3
- Unattributed telemetry preserved separately:
  - `endpoint:network_intel`: `6` events (`6` units)

Mismatched units: `30`; mismatch records: `30`.
Mismatched unit cases: B1×3, B11×3, B3×3, B4×3, B5×6, B6×3, B7×3, B8×6.
- `benign raw alert FP observed`: `30`

Mismatched unit IDs: `B1-default-r1`, `B1-default-r2`, `B1-default-r3`, `B3-default-r1`, `B3-default-r2`, `B3-default-r3`, `B4-default-r1`, `B4-default-r2`, `B4-default-r3`, `B5-read-r1`, `B5-read-r2`, `B5-read-r3`, `B5-write-r1`, `B5-write-r2`, `B5-write-r3`, `B6-default-r1`, `B6-default-r2`, `B6-default-r3`, `B7-default-r1`, `B7-default-r2`, `B7-default-r3`, `B8-allowed-r1`, `B8-allowed-r2`, `B8-allowed-r3`, `B8-sibling-r1`, `B8-sibling-r2`, `B8-sibling-r3`, `B11-default-r1`, `B11-default-r2`, `B11-default-r3`.

## 5. Batch-fix recommendation and next gate

1. **Do not modify production source/artifact/object yet.** This document is
   triage of frozen rc.9 discovery evidence. The user must decide whether to
   approve a single batch fix for these production candidates:
   - F1 `src/remote_control.rs` raw `.` component refusal;
   - F3 `src/network_intel.rs` allowlisted `connect_result` handling;
   - F12 `src/hmac.rs` replacement of hand-written SHA-256/HMAC/constant-time/
     zeroization with pinned `ring`/`zeroize` wrappers, allowlist and prose
     cleanup;
   - F2 WardenCloud/agent signature interoperability (signer vs default config)
     as a product/config change if selected.
   The recommended approval scope is one rebuild batch containing F1, F3, and
   F12, plus F2 only if the user elects to include the signer/default-config
   interoperability fix. F12 changes the Rust artifact and may or may not
   change the embedded eBPF object; the other candidates are also source
   changes. Harness-only corrections stay separate and do not require a rebuild.
2. If approved, change all approved production defects in one batch, rebuild
   the artifact/object once, verify the resulting hashes, and rerun **all**
   qualification evidence from scratch on the new pair, including Phase 1–4,
   default-config live WardenCloud E2E, clean-host reload/post-reboot, real
   containment, external delivery only if authorized credentials exist, E-09
   if separately decided, and the 24 h soak. None of the current evidence
   qualifies the rebuilt artifact or object.
3. Harness-only follow-ups for a future pre-fix campaign include F8's stale
   summary assertion, F4/F5 fixture corrections, cgroupfs symlink fixture
   handling (F6), `bpftool` map visibility precondition handling (F7), and
   future policy re-pinning. They must not be mixed into the already-pinned
   Phase 4 policy manifest or retroactively alter this campaign's retained
   verdicts.
4. The definitive 141-unit custom run did not clear the §8 discovery gate:
   attack detection was 90/90 TP with 0 FN, A11 shadow allowed 24/24, A13
   informational reported 12/12 units and enforced 12/12, A14 enforced 12/12,
   attack enforcement was 48/48 TP with 0 FN, and benign enforcement was
   39/39 raw (33/33 adjudicated) TN with 0 FP; however raw benign detection
   was 3 TN / 36 FP and adjudicated 3 TN / 30 FP (30 mismatched units / 30
   mismatches). F3 accounts for 6 critical attributed `endpoint:network_intel`
   alerts on 6 units; F4 accounts for 108 `endpoint:process_creation` alerts
   across 33 units and F5 for 24 `endpoint:privilege_change` alerts across 3
   units. F12 is an additional source-assurance finding, not part of the 141
   runtime units and not a measured runtime exploit. F3/F1/F12 are not treated
   as fixed by the driver's smoke runs; smoke attempt 4 only confirmed the
   clarified matcher and retained all raw benign alerts. Production remains
   **`NOT QUALIFIED`** and frozen rc.9 remains **`FAIL`** until a rebuilt pair
   passes full qualification.

## 6. Boundaries and unrun qualification rows

- External WardenCloud/SENTINEL delivery: `NOT_RUN` (no authorized endpoint,
  tenant, or credentials supplied); local WardenCloud E2E is not external
  delivery qualification.
- E-09 forced `map_full` insertion refusal: awaiting separate user decision
  and mechanism.
- Full 24 h soak: `NOT_RUN`; only pre-fix diagnostic runs are recorded.
- Existing deterministic `p4-lsm-hook-matrix` row
  `lsm.socket_create.containment_armed_denied`: `NOT_RUN` at its stated
  harness boundary.
- Remaining historical qualification rows on the frozen artifact (real host
  containment outside the disposable VM matrix, deep remote actions, Phase 2
  posture, live external WardenCloud/SENTINEL, clean-host reload and
  post-reboot checks, full thirty-hook LSM matrix on a bare host, standalone
  exhaustive egress on a bare host, 24 h soak) remain `NOT_RUN` or otherwise
  unqualified. Pre-fix discovery results are not a substitute for them.
- F12 was identified by source inspection after the runtime corpus; no dynamic
  timing, forgery, or wrong-output test was added for it and no such defect is
  claimed. Its disposition rests on the source-assurance mismatch and the
  existing known-answer tests, not on an exploit.
- All FAIL, BLOCKED, NOT_RUN, cleanup boundaries, raw observations, and
  environment limitations above are retained honestly; no verdict was
  rewritten after execution.

## 7. Evidence retention and cleanup

Smoke attempts 1–4, their stdout/`.rc` where produced, and the full 141-unit
output (including its `units/` tree) are copied under
`evidence/rc9-pre-fix-campaign/phase4-fpfn/` with normal repo-user-readable
ownership/permissions and no campaign `__pycache__`/`.pyc` files. The
disposable VM was verified clean after the full run: no `warden` process, no
`/tmp/warden-p4` fixture, no `/sys/fs/cgroup/warden_p4_*` cgroup, staged
driver hash unchanged, and all pinned policy hashes `OK`. The frozen artifact
hash, embedded object hash, and shipped WardenCloud hash are unchanged.

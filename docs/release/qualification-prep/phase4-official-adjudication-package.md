# Preparation — official Phase 4 TP/FN/TN/FP adjudication package

status=`NOT_RUN — unresolved; rc.14 bounded local harness executed 2026-12-31 (smoke 47/47, full 141/141, 3 repeats) as bounded harness evidence only; no official TP/FN/TN/FP count claimed`

> **Authorization gate.** A candidate Phase 4 run is **bounded harness
> execution evidence**, not official adjudication. No official TP/FN/TN/FP
> claim may be made until an independent adjudicator or authorized review
> workflow applies pre-registered rules to the evidence and signs a disposition.
> The run owner cannot self-adjudicate. A bounded rc.14 local Phase 4 harness
> was executed on 2026-12-31 (smoke 47/47, full 141/141; 3 repeats; 0 blocked,
> 0 mismatches; `evidence/rc14-qualification-campaign/phase4-fpfn-full/`), but
> that is harness execution evidence only, not an official adjudication package
> or disposition. Until an independent adjudicator signs a disposition, this
> row stays `NOT_RUN`/unresolved and production remains **`NOT QUALIFIED`**.

## 1. Purpose

This package lists the decisions an independent adjudicator must make and the
minimum workflow/rules needed to convert an authorized bounded Phase 4 run into
an official, reviewable Phase 4 result (or a recorded `FAIL`/`INSUFFICIENT`
outcome). It also preserves the historical rc.10 bounded harness evidence and
counts as a non-transferable reference only. It does not declare that
conversion complete and does not resolve the row.

## 2. Candidate evidence inventory

### 2.1 Current Release Candidate 14 identity (bounded local harness only; no official adjudication)

| Item | Value / path |
|---|---|
| Candidate | `0.1.0-rc.14` (unpublished, untagged, unqualified source candidate) |
| Candidate binary | 11,553,976 bytes, SHA-256 `71248152e05467579c01d4c3e5cc2135fff76986dd0f26e14de9cd20d2c92de2` (portable build with Zig 0.14.1 targeting glibc 2.34; highest required symbol `GLIBC_2.34`) |
| eBPF object | 2,190,632 bytes, SHA-256 `78e64fe579828bec8d1f9cd5fbe283073fd2b867591a6361247da8975a8a4f90`, FNV-1a `7cc7028511f5bce3` |
| Source digest | `140beb3c2180e15e2c9e5528fea42fae9d34e85db5efb2ca953b8dd9cc0e5867` |
| SBOM | SHA-256 `ead2d1b8ba301198fdcbde031dd796f987b37f1e9c98430437b9d9f89a65d01b` |
| Phase 4 campaign evidence | **Bounded local harness only** — `evidence/rc14-qualification-campaign/phase4-fpfn-full/`: smoke `PASS` 47/47 and full `PASS` 141/141 (3 repeats, 0 blocked, 0 mismatches, cleanup/pins PASS; detection 90 TP / 0 FN, adjudicated benign 33 TN / 0 FP, enforcement 48 TP / 0 FN, shadow allowed 24/24, A13 12/12; `AMENDMENT_PHASE4_FPFN.md`). Official Phase 4 TP/FN/TN/FP adjudication remains **`NOT_RUN`/unresolved** — no independent adjudicator or signed disposition exists |

Any authorized future official rc.14 adjudication must use these exact bytes
and a fresh dated pre-registration; the 2026-12-31 bounded harness run is not
official TP/FN/TN/FP evidence. The historical rc.13 candidate (`3e90970e…` / object
`45d1cd2f…`) had no Phase 4 run and does not transfer. The historical rc.12
candidate (`c71522d2…` / object `45d1cd2f…`) had no Phase 4 run and does not
transfer. The historical rc.11
candidate (`aff6aafa…` / object `45d1cd2f…`) had no Phase 4 run and does not
transfer. The rc.10 evidence below
applies only to the historical rc.10 artifact/object and does not transfer to
rc.14.

### 2.2 Historical rc.10 bounded harness evidence (not rc.14 evidence)

Identity is pinned in the evidence; verify these hashes and the pin checks
before using any number:

| Item | Value / path |
|---|---|
| Campaign / phase | `RC10-QUALIFICATION-2026-12-23`, Phase 4 custom FP/FN corpus (`mode=full`) |
| Candidate binary | 11,155,672 bytes, SHA-256 `9a08ad491601a9ef9000f371316d7ceef47e1136a985f54b502a8607fe561596` |
| eBPF object | 2,249,120 bytes, SHA-256 `c050b2e61ce9b66f0e5545956398e2cd04d8f245cee4fb4df3adb1da842d4db6` |
| Source digest | `2b64f01cdfd2cd7fd4df3e569d9b9a827b455c0dd144a35455354819714f4be3` |
| WardenCloud fixture | SHA-256 `cc63412976aa85c5b631a8e2985fd79e08a220ef94787a0e98b7780476a1a516`; `sentinel_external=NOT_RUN` |
| Driver | `driver.py`, SHA-256 `7c2c2c2d0b3de5d4f633bc80cbfd77a81dc5e86c1250823f6dc25c9179649402` |
| Expected / executed / blocked / mismatched units | 141 / 141 / 0 / 0 (3 repeats per variant) |
| Cleanup / pins | `cleanup_ok=true`; `pins_after_ok=true`; `pin_checks=284/284 true`; duration 2,782.825 s |

Evidence files (tracked, under `evidence/rc10-qualification-campaign/phase4-fpfn/custom/`):

- [`RESULT.txt`](../../../evidence/rc10-qualification-campaign/phase4-fpfn/custom/RESULT.txt) — harness disposition line is `EXECUTED_NO_MISMATCH`; explicitly states no official Phase 4 claim.
- [`metadata.json`](../../../evidence/rc10-qualification-campaign/phase4-fpfn/custom/metadata.json) — identity, mode, pins, environment.
- [`metrics.json`](../../../evidence/rc10-qualification-campaign/phase4-fpfn/custom/metrics.json) — unit-level raw/adjudicated-labelled counts, intervals, controls, attribution.
- [`driver.py`](../../../evidence/rc10-qualification-campaign/phase4-fpfn/custom/driver.py) — unit definitions, trigger/window logic, and harness labels.
- [`pin-checks.json`](../../../evidence/rc10-qualification-campaign/phase4-fpfn/custom/pin-checks.json) — before/after pin verification.

### Historical rc.10 candidate counts (harness labels, not official TP/FN/TN/FP)

| Measure | Candidate raw counts | Harness-labelled "adjudicated" counts |
|---|---|---|
| Detection attack units | 90 TP / 0 FN | 90 TP / 0 FN |
| Detection benign units | 39 total: 33 TN / 6 FP | 33 total: 33 TN / 0 FP |
| Enforcement attack units | 48 TP / 0 FN | 48 TP / 0 FN |
| Enforcement benign units | 39 TN / 0 FP | 33 TN / 0 FP |
| Expected-alert controls B9/B10 | 6 units observed as raw alerts (3 B9 + 3 B10); 6/6 matched expectation | Excluded from harness "adjudicated" benign denominator |
| Informational A13 detection | 12 units with attributed events (15 journal events, 0 sink events) | Treated as informational; enforcement is primary |
| Shadow controls A11 | 24/24 allowed, no unexpected enforcement | — |
| Severity escalations | 0 | — |

Important caveats for the adjudicator:

- The raw detection benign `FP=6` consists of the six B9/B10 policy-expected
  control units (B9: 3 units / 6 `endpoint:access_denied:guarded_access_shadow`
  alerts; B10: 3 units / 3 `endpoint:self_tamper:unauthorized_signal` alerts),
  plus 4 unattributed `endpoint:network_intel` informational alerts recorded
  separately. Whether excluding B9/B10 from the official benign denominator is
  legitimate is an **adjudication decision**, not a settled fact.
- The harness `adjudicated` label in `metrics.json` is produced by the harness
  driver itself; it is not an independent adjudication.
- The corpus is bounded: synthetic triggers on disposable VM(s), local
  WardenCloud loopback fixture, no external SENTINEL, one kernel family. It
  says nothing about 24 h real-environment false positives or availability.
- A13 is detection-informational (12 units) while enforcement attack units
  include A13 egress enforcement; the adjudicator must confirm the per-unit
  classification and avoid double counting.

## 3. Decisions required from the qualification authority

Record each as `APPROVED`, `REJECTED` or `DEFERRED` with rationale and a dated
name before any official count exists.

| ID | Decision | Candidate default (not yet approved) |
|---|---|---|
| J1 | Who is the independent adjudicator/reviewer, and what independence/conflict rules apply? | At least one reviewer not involved in authoring the driver/policies or running the test; conflicts disclosed |
| J2 | Is the existing bounded harness evidence acceptable as the official evidence class, or is rerun under a new protocol required? | Evidence-class decision by the qualification authority; no presumption of acceptance |
| J3 | Unit of analysis and repeat handling | One pre-registered unit (trigger + fresh daemon window); repeats must be reported both per repeat and aggregated; no post-hoc dropping of repeats |
| J4 | Exact TP/FN/TN/FP definitions and finding-match rule | As defined in pre-existing driver/unit expectations: expected finding type/reason/actor within the fixed window at or above nominal severity; benign alert = any raw alert attributed to trigger actor |
| J5 | B9/B10 expected control alerts | If treated as expected policy alerts, preserve them in raw counts and document their exclusion from the benign FP/TN denominator; otherwise count as FP |
| J6 | A13 informational units and shadow A11 handling | Report separately; do not silently convert informational units into official detection FP or drop A13 enforcement units |
| J7 | Unattributed `endpoint:network_intel` telemetry | Decide whether actor-unattributed telemetry affects false-positive counts; record rationale |
| J8 | Severity escalations and missing/blocked units | Preserve severity distribution; zero blocked/missing here, but policy must exist before reruns |
| J9 | Confidence intervals and reporting | Report exact numerator/denominator and Wilson 95 % intervals where defined; show raw and adjudicated denominators side by side |
| J10 | Rerun/reproducibility requirements | Decide if fresh-seed/clean-host rerun is needed; any rerun uses new dated pre-registration and the same frozen identity |

## 4. Independent adjudication workflow (minimum)

1. **Freeze the package:** hash the evidence files, driver and manifest; verify
   `RESULT.txt`, `metadata.json`, `pin-checks.json` and `metrics.json`
   consistency; confirm recorded rc.14 SHA-256 artifact/object/SBOM unchanged.
   The bounded rc.14 local harness evidence exists under
   `evidence/rc14-qualification-campaign/phase4-fpfn-full/`, but no official
   evidence package, independent adjudicator or signed disposition exists yet;
   this workflow cannot begin until an authorized official adjudication is
   established.
2. **Verify provenance:** inspect `driver.py` unit definitions and triggers;
   confirm the 141 expected units and that policies are pre-pinned; confirm no
   test was altered, rerun or selected after the fact.
3. **Recompute from raw evidence:** recompute unit counts, TP/FN/TN/FP by
   re-reading raw journal/sink evidence where available (if raw unit evidence is
   not included in the package, the adjudicator must request it from the
   controlled evidence archive; `metrics.json` alone is a summary).
4. **Apply pre-registered rules:** make J1–J10 decisions explicitly before
   reviewing aggregate outcomes where possible; record any post-evidence
   deviation.
5. **Resolve disagreements:** independent second reviewer takes disagreements to
   written resolution; unresolved units are reported as unresolved, not forced.
6. **Sign the report:** the signed disposition states counts, intervals,
   evidence class, scope, limitations, deviations and whether official Phase 4
   TP/FN/TN/FP is `PASS`, `FAIL` or `INSUFFICIENT`/`NOT_RUN`.
7. **Publish a redacted summary only** and update qualification records through
   the normal review process; never commit raw generated evidence or secrets.

## 5. Deliverable template (to be completed by adjudicator)

- Adjudicator name(s), independence statement, date (UTC):
- Evidence-class decision (J2) and scope:
- Rules applied (J1–J10 references) and deviations:
- Official counts:
  - Detection: TP __ / FN __ / TN __ / FP __ (units/repeats stated; intervals __)
  - Enforcement: TP __ / FN __ / TN __ / FP __ (units/repeats stated; intervals __)
  - B9/B10 expected-alert treatment and A13 informational treatment:
  - Unresolved/blocked/excluded units with reasons:
- Limitations and non-claims:
- Disposition: `PASS` / `FAIL` / `INSUFFICIENT` (circle one) — signature/approval:
- Evidence hashes and verification command output:

## 6. Status boundary

No independent adjudicator, pre-registered official rule set, evidence-class
decision, or signed disposition exists yet. The rc.14 bounded local harness was
executed on 2026-12-31 (full 141/141, 3 repeats; 0 blocked, 0 mismatches), but
official Phase 4 TP/FN/TN/FP adjudication has not been performed. The historical
rc.10 counts in §2.2 are recorded only to preserve the historical bounded
evidence and scope a future review; they are not rc.14 evidence. The row **official Phase 4 TP/FN/TN/FP adjudication** remains
`NOT_RUN`/unresolved; production remains `NOT QUALIFIED`.

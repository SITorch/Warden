# WARDEN Next-Generation Final Report

**Status:** Current-source implementation assessment  
**Scope:** Rust userspace agent, embedded eBPF object, BPF-LSM/cgroup enforcement, event pipeline, SENTINEL backend integration, and operator documentation  
**Validation context:** Unprivileged source, build, unit, integration, and offline test pass  
**Live privileged validation:** **NOT EXECUTED IN THIS PASS**

## Status labels

| Label | Meaning |
|---|---|
| `SUPPORTED` | Current source and shipped configuration expose the capability for a documented deployment mode. |
| `IMPLEMENTED_NOT_ENABLED` | Code/source exists, but the default or shipped configuration does not enable it. |
| `PARTIAL` | Some paths, protocols, event classes, or deployment modes are covered; named gaps remain. |
| `UNSUPPORTED` | No current implementation exists. |
| `UNKNOWN` | Source alone cannot establish runtime behavior; privileged or live evidence is required. |
| `DEGRADED` | A failure path preserves host operation but reduces coverage. |
| `VALIDATED` | Executed evidence in this pass supports the claim; test names and counts are cited below. |

Status labels are capability-level judgments. A `VALIDATED` test result does not automatically upgrade a kernel behavior to `SUPPORTED`, because an unprivileged test cannot prove verifier acceptance, attachment, or runtime event generation.

## Evidence conventions

- **Current-source evidence** means code, embedded artifacts, configuration, and tests in this checkout.
- **Executed evidence** means a command recorded in this pass. Commands and results are listed in the evidence ledger.
- **Historical evidence** means archived reports, phase notes, logs, and validation artifacts. These may preserve statements that were true at the time; they do not override current-source tests.
- **Privileged evidence** means verifier, attach, map, kernel-event, cgroup-enforcement, or kill-path behavior observed on a host with the necessary privileges. No such evidence was produced in this pass.

Historical documents including `Warden/docs/security/EVALUATION-AND-FIXES.md`, phase reports, validation logs, and `Warden/scratch/p14_stage14_live_out.txt` still contain older IPv6-unsupported statements. Those statements are retained as history. The current-source claims are reconciled through the machine-checked matrices and operator documentation listed in Appendix M.

---

## A. Executive summary

WARDEN is a substantial existing host-security product, not a greenfield prototype. This pass preserved its architecture and improved a narrow set of areas where source and documentation drift could create misleading security claims:

1. **Kernel event time honesty:** events now carry both kernel observation time and userspace receive time. Envelopes distinguish the event-time source and clock. This changes C2 cadence analysis from local receive-time heuristics into a timestamp-aware implementation. (`IMPLEMENTED_NOT_VALIDATED_LIVE`; Rust and backend ingest behavior `VALIDATED`.)
2. **Jittered beacon analytics:** C2 detection now computes median and median-absolute-deviation cadence statistics from kernel-stamped event times, rejects short runs and burst-like or gapped sequences, and caps confidence at `0.72`. (`PARTIAL`; deterministic unit behavior `VALIDATED`.)
3. **IPv6 UDP volume hooks:** fexit programs for `udpv6_sendmsg` and `udpv6_recvmsg` were added alongside the existing IPv4 and TCP hooks, with a six-hook volume model and non-fatal attach degradation. (`IMPLEMENTED_NOT_VALIDATED_LIVE`; ABI/coverage and artifact tests `VALIDATED`.)
4. **Threat model as source document:** a new MITRE-mapped threat model records adversary profiles, trust boundaries, controls, limitations, and validation requirements. (`SUPPORTED` as documentation; control effectiveness remains status-labeled individually.)
5. **Documentation reconciliation:** canonical coverage docs, operator guidance, doctor output, capability tests, and backend ingest tests were updated to match current source. (`VALIDATED` for machine-checked consistency.)

The strongest defensible conclusion is that WARDEN is an **advanced host-security agent with broad telemetry and layered prevention controls**, several of which are only meaningful under specific kernel, privilege, configuration, and deployment conditions. It is **not proven in this pass** to be production-ready in arbitrary environments, to withstand kernel compromise, to cover all rootkit classes, or to provide universal container, DNS, SNI, or QUIC visibility.

No live privileged validation was performed. The environment is unprivileged (`EUID=1000`, `CapEff=0x0`), and `/proc/kallsyms`/`available_filter_functions` require privileged access. Therefore all claims involving verifier acceptance, program attachment, map mutations, enforced cgroup policy, kill-path behavior, and runtime event volume remain explicitly limited.

---

## B. Scope and non-goals

### In scope

- Existing WARDEN architecture: Rust agent, embedded eBPF object, BPF-LSM, cgroup enforcement, pipeline, and SENTINEL integration.
- Current-source implementation status for major detection and prevention families.
- Focused improvements to event-time honesty, C2 analytics, and IPv6 UDP volume coverage.
- Machine-checkable documentation and tests that prevent status drift.
- Full offline Cargo/BPF validation in MISSION 01, executed last.

### Out of scope

- Greenfield replacement or migration to a heavy runtime/dependency stack.
- Claims that untested kernel hooks attach or pass the verifier on an arbitrary kernel.
- Live adversarial validation on production hosts.
- Guaranteed protection after kernel compromise or against all rootkits.
- Universal container-runtime, cloud, or network-protocol coverage.
- Committing, pushing, resetting, cleaning, or otherwise destroying pre-existing work.

### Preserved work

At the start of this pass, `Warden/src/bridge.rs` contained pre-existing uncommitted F-009 timestamp work. That work was preserved and expanded rather than overwritten. No destructive git operation was performed, and no commit or push was made.

---

## C. Architecture and trust boundaries

The following architecture is preserved from the existing project:

- **eBPF programs** observe process, file, network, and security events from kernel hooks.
- **BPF maps** carry event data, counters, policy decisions, and enforcement state.
- **Rust agent** loads programs, attaches hooks, reads ring buffers, normalizes events, detects patterns, and emits enforcement decisions.
- **cgroup enforcement** applies policy to supervised workloads.
- **BPF-LSM** supplies kernel-enforced policy decisions where supported and enabled.
- **Event pipeline** fans events into telemetry, SENTINEL, and local reporting paths.
- **SENTINEL backend** ingests host events and kernel-stamped envelope metadata.

### Trust boundary summary

| Boundary | Security relevance | Current limitation |
|---|---|---|
| Kernel to eBPF | Source of kernel event truth. | Verifier/attach/kernel-version behavior requires privileged evidence. |
| BPF maps to Rust agent | State and event transport. | Ring-buffer saturation and map consistency are runtime concerns not proven here. |
| Rust agent to enforcement | Decision path for cgroup/BPF-LSM actions. | Kill and deny effectiveness require live privileged validation. |
| Agent to SENTINEL | Event export and downstream analytics. | Loss/backpressure and authentication properties depend on deployment. |
| Host to containers/workloads | Scope of cgroup and policy coverage. | Container-runtime and namespace coverage are partial and deployment-specific. |
| Agent process to compromised kernel | Outer trust assumption. | WARDEN cannot guarantee integrity once the kernel is compromised. |

The detailed MITRE-mapped trust-boundary analysis is in `Warden/docs/security/warden_threat_model.md`.

---

## D. Mission outcomes

| Mission | Theme | Outcome | Evidence/limitation |
|---|---|---|---|
| M00 | Reconnaissance and preservation | `VALIDATED` | Inspected git state, WARDEN tree, docs, coverage matrix, reports, config, Makefile/toolchain. Only `bridge.rs` was modified under `Warden/` at start. |
| M01 | Full build/Cargo/fmt/test gate | `VALIDATED` | Executed last; formatting was applied to pass `cargo fmt --check`, then `cargo check --all-targets --offline` and the full offline suite passed. Full commands and results are in Appendix E.1. |
| M02 | Threat model | `VALIDATED` for document creation | `warden_threat_model.md` created with adversary profiles, boundaries, MITRE matrix, prevention/limitation/validation columns. |
| M03 | Architecture-preserving hardening | `PARTIAL` | Improvements concentrated in timestamp honesty, analytics, IPv6 volume, docs, and tests; no architectural rewrite. |
| M04 | Network coverage expansion | `IMPLEMENTED_NOT_VALIDATED_LIVE` | IPv6 UDP datagram hooks added; docs and ABI tests validate structure, not live kernel behavior. |
| M05 | Detection-quality hardening | `PARTIAL` | C2 jitter analytics and kernel-time source selection improved; other detectors remain as previously implemented. |
| M06 | Network coverage verification | `VALIDATED` for source/A BI checks | `network_coverage_matrix`, `net_volume_abi`, and coverage docs machine-check current claims. |
| M07 | Jittered beacon analytics | `PARTIAL` / `VALIDATED` deterministic tests | Median/MAD cadence, short-run/burst/gap rejection, capped confidence. Real beacon detection remains unproven without live streams. |
| M08 | Documentation and operator clarity | `VALIDATED` for reconciled files | README, SECURITY, DESIGN, config, doctor, telemetry, capability matrix, coverage matrix, and live-validation §55/§56 updated with C2 guards and SENTINEL clock lineage. Historical docs remain history. |
| M09 | SENTINEL integration evidence | `VALIDATED` for ingest tests | Backend pytest suite passes 65 tests, including kernel-stamped fields and clock-lineage contradiction/wrong-type refusal; end-to-end production transport is not proven. |
| M10 | Kernel-event timestamp propagation | `IMPLEMENTED_NOT_VALIDATED_LIVE` | `Finding.source_ts_ns`, central stamping, envelope fields, Rust/backend tests, and impossible-monotonic rejection. Kernel time source itself requires runtime evidence. |
| M11 | Attached/enabled/proven distinctions | `VALIDATED` for documentation discipline | Status labels and honest caveats added across current-source docs and tests. |
| M12 | Final reporting preparation | `VALIDATED` | This report consolidates claims and limitations. |
| M13 | Final assessment | `VALIDATED` | See Final Assessment and Appendix M. |

M01 is deliberately reported last in execution order. Its evidence appears in the appendix rather than implying it ran before the focused missions.

---

## E. Validation ledger

All commands below were executed in the environment available for this pass unless explicitly marked historical. The privileged environment checks showed the process is unprivileged; therefore no live kernel-hook proof is included.

### Focused implementation checks

| Command | Result |
|---|---|
| `cargo test --bin warden --offline` | `636 passed; 0 failed; 1 ignored` |
| `cargo test --offline --bin warden c2::tests` | `16 passed; 0 failed` |
| `cargo test --offline --bin warden bridge::tests` | `28 passed; 0 failed` |
| Targeted integration tests: `capability_matrix`, `embedded_object_is_the_shipped_object`, `net_volume_abi`, `network_abi`, `network_coverage_matrix` | `4 + 1 + 7 + 7 + 7 = 26 passed; 0 failed` |
| `../.venv/bin/python -m pytest sentinel/tests/test_host_ingest.py -q` | `65 passed, 3 warnings in 144.20s` |
| `../.venv/bin/python -m pytest sentinel/tests/test_host_ingest.py -k 'kernel_stamped or lineage' -q` | `4 passed, 61 deselected` |

The focused checks above were rerun after the final documentation and hardening edits. They cover the C2 zero/rewind timestamp guard, the bridge's impossible-monotonic conversion guard, and SENTINEL clock-lineage validation/refusal. They do not substitute for the MISSION 01 full gate.

### Full gate (MISSION 01, last)

> Historical evidence for MISSION 01 only. The 32-program object and its digest
> below belong to that pass; do not read them as the current development build.

| Command | Result | Status |
|---|---|---|
| `cargo fmt --check` | Clean after applying `cargo fmt`; initial diffs recorded in E.1. | `VALIDATED` |
| `cargo check --all-targets --offline` | Finished with no Warden diagnostics. | `VALIDATED` |
| Full offline Cargo test suite | `698 passed; 0 failed; 1 ignored` across unit and 13 integration binaries. | `VALIDATED` |
| BPF artifact integrity review | `make bpf` rebuilt 32 programs; object size `1_241_040`; FNV-1a `0xe00e94a69a5b44da`; `health.rs` fixture refreshed | `VALIDATED` for artifact consistency |
| Security regression review | Status labels, no false claims, disruptive tests isolated | `VALIDATED` for documentation/test scope |

#### E.1 Full-gate record

MISSION 01 was executed last, after all focused missions and after the final operator-doc reconciliation.

| Command | Result | Evidence |
|---|---|---|
| `cargo fmt --check` (initial) | Failed: formatting diffs in `src/c2.rs`, `src/doctor.rs`, and `src/net_vol.rs`. | Gate caught drift introduced during hardening. |
| `cargo fmt` then `cargo fmt --check` | Clean; second command printed no diffs. | Formatting applied, no semantic change. |
| `cargo check --all-targets --offline` | `Finished dev profile` with no errors or warnings from Warden code. | Checked every target including integration tests. |
| `cargo test --offline` | Unit suite `636 passed; 0 failed; 1 ignored`. Integration suites: `accept_flow_abi` 7, `capability_matrix` 4, `connect_outcome_abi` 6, `embedded_object_is_the_shipped_object` 1, `net_volume_abi` 7, `network_abi` 7, `network_coverage_matrix` 7, `preopened_fd_guard` 3, `ring_size_override` 2, `ringbuf_drop_counter` 3, `shipped_unit_reaches_failed` 7, `signal_delivery_abi` 4, `uplink_identity_gate` 4 — all passed; total `698 passed; 0 failed; 1 ignored`. | No `FAILED`, `panicked`, or `SKIPPED` lines in the captured log. Privileged-only tests that cannot act report their own limitations rather than a false pass. |
| BPF artifact integrity review | `Warden/bpf/warden.bpf.o` size `1_241_040` bytes; independently recomputed FNV-1a `0xe00e94a69a5b44da`; `embedded_object_is_the_shipped_object` passes in the full suite; `.built-from` records the source hashes. | Build fingerprint matches the fixture last refreshed by `make bpf`. |
| Security regression review | No unsupported live/privileged claim was introduced; status labels, `UNKNOWN` caveats, and source-of-truth tests remain intact. Disruptive tests remain confined to isolated-environment paths. | Reviewed the final report, README, SECURITY, DESIGN, config comments, coverage docs, and test assertions. |

The full gate is therefore `VALIDATED` for source, formatting, compilation, offline test behavior, and artifact consistency. It does **not** upgrade kernel verifier, attachment, runtime event generation, cgroup enforcement, or kill-path claims, which remain `UNKNOWN` without privileged evidence.

### Privileged/live checks not executed

| Capability requiring proof | Why not executed | Status |
|---|---|---|
| BPF verifier acceptance for new IPv6 fexit programs | Requires privileged BPF load path. | `UNKNOWN` |
| Attachment of `warden_vol_udp6_out` / `warden_vol_udp6_in` | Requires privileged attach and compatible kernel symbols. | `UNKNOWN` |
| Inbound/outbound IPv6 datagram counter bump | Requires generated traffic and map inspection on live host. | `UNKNOWN` |
| Ring-buffer saturation under load | Requires adversarial load on isolated test host. | `UNKNOWN` |
| cgroup enforcement outcome | Requires configured cgroup and supervised workload. | `UNKNOWN` |
| Kill-path behavior | Requires privileged policy action and live process tree. | `UNKNOWN` |
| SENTINEL end-to-end transport under loss | Requires deployed backend and controlled network conditions. | `UNKNOWN` |

---

## F. Detection capability matrix

The matrix below distinguishes source presence, enabled configuration, and executed proof.

| Family | Capability | Status | Evidence/limitation |
|---|---|---|---|
| Process | exec/process lifecycle telemetry | `PARTIAL` | Existing architecture preserved. Runtime completeness depends on hook attach and kernel support. |
| Process | policy-driven kill/deny | `PARTIAL` | Implementation exists; enforcement outcome is `UNKNOWN` without live privileged test. |
| File | file-open and sensitive-path telemetry | `PARTIAL` | Existing implementation preserved; runtime event completeness not proven here. |
| File | integrity/change detection | `PARTIAL` | Existing detectors remain; coverage is not exhaustive. |
| Network | TCP connect/accept volume | `PARTIAL` | Existing hooks preserved; runtime attach and counters require privileged proof. |
| Network | IPv4 UDP send/receive volume | `PARTIAL` | Existing hooks preserved; runtime behavior not proven in this pass. |
| Network | IPv6 UDP send/receive volume | `IMPLEMENTED_NOT_VALIDATED_LIVE` | New fexit programs and six-hook model added; verifier/attach/map bump not proven. |
| C2 | regular-interval beacon detection | `PARTIAL` | Existing behavior preserved with version `2`; real detection quality unproven. |
| C2 | jittered-cadence beacon analytics | `PARTIAL` | Median/MAD over kernel event times, capped confidence; deterministic tests passed. |
| C2 | burst/gap/short-run rejection | `VALIDATED` for deterministic logic | Unit-test named cases passed; production false-positive rate unknown. |
| Credential | LSASS-like access patterns | `PARTIAL` | Existing detector family retained; Linux-specific behavior and coverage vary. |
| Persistence | autorun/persistence-like events | `PARTIAL` | Existing detector family retained; not exhaustive. |
| Container | workload attribution and cgroup scoping | `PARTIAL` | Deployment-specific; not all runtimes/namespaces are covered. |
| Rootkit | broad rootkit detection | `UNSUPPORTED` as a blanket claim | No claim of full rootkit protection is made. |
| Kernel compromise | integrity after kernel compromise | `UNSUPPORTED` as a blanket claim | Kernel is a trust assumption; BPF-based controls cannot guarantee post-compromise integrity. |

---

## G. Prevention and enforcement matrix

| Control | Current status | Notes |
|---|---|---|
| BPF-LSM policy decisions | `PARTIAL` | Requires supported kernel, enabled LSM, successful load/attach, and correct policy. None proven live here. |
| cgroup-scoped enforcement | `PARTIAL` | Requires configured cgroup and supervised workload. Runtime outcome `UNKNOWN`. |
| Process kill response | `PARTIAL` | Decision logic exists; actual termination and blast radius require isolated live test. |
| Network-volume actions | `PARTIAL` | Volume hooks present; counter and action behavior require runtime proof. |
| Fail-open/degraded behavior | `DEGRADED` | Loader treats non-critical attach failures as degradation where implemented, preserving host operation at reduced coverage. |
| Universal enforcement across workloads | `UNSUPPORTED` | Not claimed. |

All prevention claims are conditional. A source-level deny or kill path is not equivalent to a proven enforcement outcome.

---

## H. Kernel-event timestamp propagation

### Implemented behavior

- `Finding` now carries `source_ts_ns`.
- `Detector::judge` applies central timestamp stamping.
- Envelope fields added:
  - `event_time_unix_ms`
  - `observed_at_unix_ms`
  - `kernel_event_ts_ns`
  - `kernel_event_unix_ms`
  - `kernel_event_clock`
  - `event_time_source`
  - `event_time_clock`
- `kernel_event_unix_ms()` refuses a zero or impossible monotonic value instead of inventing a wall time.
- SENTINEL stores the sealed clock lineage and refuses a whole batch whose `kernel_monotonic` / `agent_observed_at` claim contradicts the raw stamp or the boot-time conversion; legacy envelopes without the fields remain accepted.
- Rust and backend tests verify normalization, impossible-stamp rejection, and ingest behavior.

### Status

| Aspect | Status |
|---|---|
| Source implementation | `IMPLEMENTED` |
| Deterministic Rust/backend tests | `VALIDATED` |
| Clock-lineage contradiction/wrong-type refusal | `VALIDATED` |
| Kernel clock source correctness on live host | `UNKNOWN` |
| Clock skew handling under runtime conditions | `UNKNOWN` |
| Event-time honesty across all event classes | `PARTIAL` |

The new fields are designed to prevent userspace receive time from being silently treated as kernel event time. They do not prove that every producer supplies a correct kernel timestamp, and no NTP or cross-host ordering guarantee is implied.

---

## I. Jittered beacon analytics

### Implemented behavior

- `detector_version` advanced to `2`.
- C2 summaries now expose:
  - `pattern`
  - `median_interval_secs`
  - `mad_interval_secs`
- Analytics use median and MAD over kernel-stamped intervals.
- Short-run, burst-like, and large-gap sequences are rejected.
- A kernel `ts_ns` of zero, or any sample older than that actor's last seen stamp, is discarded so a reordered ring cannot manufacture an interval.
- Confidence is capped at `0.72`.
- A duplicate unused `regularity` field was fixed.

### Status

| Aspect | Status |
|---|---|
| Deterministic logic | `VALIDATED` |
| Detection quality on real traffic | `UNKNOWN` |
| False-positive/false-negative rates | `UNKNOWN` |
| Evasion resistance | `PARTIAL` |

The implementation improves cadence reasoning but remains an analytic heuristic. It is not proof that jittered C2 is reliably detected in production.

---

## J. IPv6 UDP volume coverage

### Implemented behavior

- Added fexit programs:
  - `warden_vol_udp6_out` on `udpv6_sendmsg`
  - `warden_vol_udp6_in` on `udpv6_recvmsg`
- Extended `VolumeHook::ALL` to six hooks.
- Loader attaches all six hooks independently.
- Doctor output lists six attach targets and warns that listed targets do **not** mean traffic was counted.
- Machine-checked coverage and ABI tests include the six-hook model.
- `make bpf` produced a 32-program object.

### Artifact evidence

| Property | Value |
|---|---|
| Program count | `32` |
| Object size | `1_241_040` bytes |
| FNV-1a | `0xe00e94a69a5b44da` |
| `health.rs` fixture | Refreshed to match current embedded object |

### Status

| Aspect | Status |
|---|---|
| Source and embedded object structure | `VALIDATED` |
| ABI/coverage consistency | `VALIDATED` |
| Kernel verifier acceptance | `UNKNOWN` |
| Hook attachment | `UNKNOWN` |
| Map counter bump on IPv6 datagrams | `UNKNOWN` |
| Operational production detection | `UNKNOWN` |

The new hooks are present and structurally checked. They are **not** claimed as live-validated.

---

## K. SENTINEL integration

### Implemented behavior

SENTINEL ingest accepts and tests kernel-stamped envelope metadata. The full pytest file passes `65` tests; focused runs verify the new fields survive ingest, that a kernel-clock label without its lineage is refused, and that contradictory or wrongly typed lineage values are refused for the whole batch. Legacy envelopes with none of the new fields still ingest.

### Status

| Aspect | Status |
|---|---|
| Ingest parsing tests | `VALIDATED` |
| Clock-lineage validation/refusal | `VALIDATED` |
| Schema compatibility for new fields | `VALIDATED` for tested paths |
| End-to-end transport under deployment conditions | `UNKNOWN` |
| Backpressure/loss behavior | `UNKNOWN` |
| Alert fidelity from analytics | `UNKNOWN` |

The backend tests are evidence of ingest compatibility and contract enforcement, not of production delivery guarantees or detection correctness.

---

## L. Operational and deployment limitations

1. **Privilege and kernel compatibility** are prerequisites for BPF behavior. This pass did not run privileged BPF operations.
2. **Verified attach is not proven.** Presence in source or in the embedded object is not equivalent to attachment.
3. **Enabled is not proven.** Default configuration and shipped code must both be checked; status labels distinguish them.
4. **Coverage is partial.** Process, file, network, container, and security-event telemetry are not exhaustive.
5. **Kernel compromise is outside the guarantee.** WARDEN depends on kernel integrity for its observations and enforcement.
6. **Rootkit protection is not blanket.** No full rootkit-protection claim is made.
7. **Protocol visibility is bounded.** No claim is made for complete DNS, SNI, or QUIC visibility.
8. **Container coverage is deployment-specific.** Runtime, namespace, and cgroup layout affect results.
9. **Runtime load behavior is unproven.** Ring saturation, event loss, and performance under adversarial load require isolated testing.
10. **Historical documents may be stale.** Older IPv6-unsupported statements are preserved as history and reconciled by current-source matrices.

---

## M. Current-source evidence index

| Item | Path |
|---|---|
| Threat model | `Warden/docs/security/warden_threat_model.md` |
| Canonical coverage matrix | `Warden/docs/security/warden_coverage_matrix.md` |
| Mirrored coverage matrix | `docs/security/warden_coverage_matrix.md` |
| Current-source live validation sections | `Warden/scripts/LIVE_VALIDATION.md` §55 (current status sources) and §56 (new evidence ledger) |
| Kernel timestamp implementation | `Warden/src/bridge.rs`, `Warden/src/detect.rs`, `Warden/src/telemetry.rs` |
| C2 analytics | `Warden/src/c2.rs` |
| IPv6 UDP volume model | `Warden/src/net_vol.rs`, `Warden/bpf/warden.bpf.c` |
| Loader and doctor | `Warden/src/loader.rs`, `Warden/src/doctor.rs` |
| Embedded object integrity | `Warden/bpf/warden.bpf.o`, `Warden/bpf/.built-from`, `Warden/src/health.rs` |
| Machine-checked tests | `Warden/tests/capability_matrix.rs`, `Warden/tests/net_volume_abi.rs`, `Warden/tests/network_coverage_matrix.rs`, `Warden/tests/embedded_object_is_the_shipped_object.rs` |
| Backend ingest test | `Backend/sentinel/tests/test_host_ingest.py` |
| Operator docs | `Warden/README.md`, `Warden/SECURITY.md`, `Warden/DESIGN.md`, `Warden/config/warden.toml` |
| Artifact build rule | `Warden/Makefile` |

---

## Final assessment

WARDEN in this checkout is a mature, architecture-preserving host-security platform with meaningful kernel telemetry, detection, and conditional enforcement capabilities. The changes in this pass are real but deliberately bounded: they improve timestamp honesty, jittered-cadence analysis, IPv6 UDP volume source coverage, threat-model documentation, and machine-checkable consistency between code and claims.

The final status is:

- **Advanced implementation:** `SUPPORTED` for the maintained architecture and broad telemetry/detection framework.
- **Kernel-time and analytics improvements:** `PARTIAL` with deterministic logic `VALIDATED`, but runtime quality `UNKNOWN`.
- **IPv6 UDP fexit volume hooks:** `IMPLEMENTED_NOT_VALIDATED_LIVE`; structurally present in source and embedded object, not proven to verify, attach, or count traffic.
- **Enforcement and kill paths:** `PARTIAL` and not proven in this pass.
- **Container, rootkit, kernel-compromise, and full-protocol claims:** limited, `PARTIAL`, or explicitly `UNSUPPORTED` as blanket claims.
- **Full build/Cargo/fmt/test gate:** `VALIDATED` for offline source behavior and artifact consistency; executed last and recorded in Appendix E.1. Privileged live behavior remains `UNKNOWN`.

No statement in this report should be read as production certification, complete rootkit protection, complete kernel-compromise protection, universal container coverage, full DNS/SNI/QUIC visibility, or evidence of privileged live validation. Where the source cannot establish truth, the report says `UNKNOWN` rather than inferring success.

The most important residual risk is **claim inflation**: seeing a hook in source, an object, or doctor output does not establish that it verifies, attaches, is enabled, receives events, or enforces policy. The mitigations delivered in this pass are status labels, source-of-truth coverage tests, explicit caveats, and this report. The remaining work is privileged, isolated-environment validation of verifier acceptance, attachment, map updates, event generation, cgroup enforcement, kill outcomes, and SENTINEL delivery under load.

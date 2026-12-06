# WARDEN Advanced Linux Network Intelligence — Final Report

## 1. Executive outcome

This pass implements bounded, metadata-only, detection-only network
intelligence inside the existing WARDEN userspace detector. The source work is
complete and unprivileged verification is complete. It is **not** live-validated,
not soak-qualified and not production-qualified. The change adds focused
`endpoint:network_intel` findings to the existing event pipeline without a new
BPF program, map, event kind, runtime, config engine, socket reader, payload
reader, active probe or enforcement path.

The requested owner decision is deferred to the end of this report, where the
30-point response contains exactly one verdict.

## 2. Mission directive and non-goals

The mission followed Research → Repository Audit → Technical Design →
Implementation → Targeted Validation → Documentation.

Explicit non-goals, none of which were performed:

- no blocking, firewall change, connection termination or process kill;
- no TLS interception or decryption, no payload capture, no content inspection;
- no DNS query-name collection, no SNI or certificate collection;
- no active scanning, probing, listener reachability check or endpoint contact;
- no external C2, remediation, host-config change or policy rewrite;
- no push, merge, tag, release, commit or branch switch;
- no second monitoring engine, event pipeline, socket-identity framework or
  config engine;
- no duplicate beaconing detector; existing `src/c2.rs` remains the only cadence
  engine.

## 3. Source-state protection

| Item | Recorded value |
|---|---|
| Canonical root | `<repo-root>` |
| Starting branch | `warden/privilege-credential-detection-01` |
| Starting HEAD | `dbad50704cf6d60b571edddec9b616ae60ac8e16` |
| Working branch | `feature/warden-deep-network-intelligence-01` |
| HEAD during pass | unchanged: `dbad50704cf6d60b571edddec9b616ae60ac8e16` |
| Commits | none |
| Worktree | none created; `/home` was effectively full |
| Owner WIP | preserved; no destructive Git operation |
| Mirrors | canonical and repository coverage matrices are byte-identical |

No files were reverted, stashed, force-written or cleaned. The full uncommitted
state is recorded in `evidence/network_intelligence/source_state_final.txt`.

## 4. Research method and authority boundary

Research was conducted on 2026-11-28. Each source was treated as context, never
as proof that WARDEN implements a capability. The full ledger is
`evidence/network_intelligence/RESEARCH_SOURCE_LEDGER.md`.

Representative verified records:

| Source | URL | Version/date | Claim supported | Boundary |
|---|---|---|---|---|
| MITRE T1046 | https://attack.mitre.org/techniques/T1046/ | 3.2, modified 03 Nov 2026 | Network service discovery doctrine | Dial shape only; no scan or response inspection |
| MITRE T1090 | https://attack.mitre.org/techniques/T1090/ | 3.2, modified 08 Sep 2026 | Proxy/bridge relevance | Co-occurrence only; no forwarding proof |
| MITRE T1071.004 | https://attack.mitre.org/techniques/T1071/004/ | 1.4, modified 03 Sep 2026 | DNS/application-layer abuse context | WARDEN publishes DNS names and SNI as unsupported |
| MITRE T1041 | https://attack.mitre.org/techniques/T1041/ | 2.4, modified 11 Sep 2026 | Exfil-over-C2 relevance | No byte counts, payload or transmission proof |
| eBPF Docs cgroup sock-addr | https://docs.ebpf.io/linux/program-type/BPF_PROG_TYPE_CGROUP_SOCK_ADDR/ | retrieved 2026-11-28 | Existing cgroup connect/sendmsg hook context | No BPF object rebuild/load/attach in this pass |
| RFC 7011 | https://www.rfc-editor.org/rfc/rfc7011 | STD 77, Sep 2013 | Flow metadata as a vocabulary concept | WARDEN does not export IPFIX |

Detection IDs were verified from parent technique pages because the direct
`https://attack.mitre.org/detections/DETxxxx/` URLs returned HTTP 404 in this
pass. `DET0444`, `DET0400`, `DET0445` and `DET0376` are reference doctrine only.
The Linux `prog-type.html` URL also returned 404 and supports no claim.

## 5. Repository audit and reuse boundary

The audit confirmed that WARDEN already had:

- a ring-buffer event decoder and a single userspace `Detector::judge` path;
- existing CONNECT, CONNECT_RESULT, FLOW and LISTEN telemetry;
- existing `/proc` enrichment with kernel start time;
- a `Finding` type, delivery pipeline, explain path and telemetry health view;
- a bounded beaconing detector in `src/c2.rs`;
- an optional, already-gated cgroup egress engine;
- no `correlate.rs` and no second event loop.

Therefore the new work is a detector extension, not a parallel subsystem. It
consumes `Event` values after decoding and reuses resolution already performed
by `Detector::enrich`.

## 6. Architecture overview

```text
 eBPF ring buffer (unchanged object, unchanged ABI)
              |
              v
 existing Event decoder / Event struct (unchanged)
              |
              v
 Detector::judge(e) ------------------------> ordinary findings
              |
              +--> observe_network_intel(e)
              |         |
              |         v
              |  NetworkIntelTracker (bounded, TTL, loss counters)
              |         |
              |         v
              |  drain_network_intel() -> Finding{NetworkIntel}
              |
              v
 event-loop delivery: judge -> persistence drain -> network drain -> responder
```

The tracker is a `RefCell<NetworkIntelTracker>` field on `Detector`. No thread,
async task, socket, interval timer or second loop was added.

## 7. Event inputs and semantic separation

| Input kind | Source in tracker | Use | Explicitly not claimed |
|---|---|---|---|
| `Connect` | `connect` | Dial attempt; discovery shape; shell egress; relay overlap | Establishment, payload, service identity |
| `ConnectResult` | `connect_result` | Pair verdict to prior attempt by identity and endpoint | TCP teardown, duration, byte count |
| `Flow` | `flow` | Accepted inbound observation, peer/local port, netns inode | Forwarded packets or proxy proof |
| `Listen` | `listen` | Bind/listen scope observation | Off-box reachability or accepted flow |
| `Exec` | `exec` | Shell-exec preparation marker | Command output or transmitted content |
| `File` / `Service` | `file` / `service` | Persistence-shaped artifact marker | Unit/file contents |
| `Access` | `access_observed` | Sensitive-file metadata marker | File content or actual exfiltration |

The module never reads argv, file content, packets, DNS answers, TLS records or
sockets. Rendered findings always set `process.cmdline = None`.

## 8. Identity semantics

Every cross-event join requires the pair `(pid, kernel starttime)`.

```text
join_key(pid, starttime) -> Some((pid, starttime))   -> may join
join_key(pid, None)      -> None                    -> no join, loss counted
identity_key             -> "pid=<pid>@starttime=<st>" only when both exist
```

A repeated PID is never an identity. A basename is only a path normaliser from
the existing detector, never a join key. Where one socket could be shared by
tasks, the finding carries `shared_socket_ambiguity` and the relay claim remains
co-occurrence.

## 9. Connection lifecycle state machine

```text
 CONNECT attempt
   |  within 30 s
   |  same endpoint + (pid, starttime)
   v
 CONNECT_RESULT
   |
   +-- established -> paired; no routine second finding
   +-- refused/timeout/unreachable/blocked -> low finding with dial timestamp
   +-- no verdict after 30 s -> "unconfirmed"; verdict = null
   +-- verdict with no paired dial -> orphan finding, no PID-only join
```

The finding says transport outcome at connect time. It does not claim a TCP
teardown, session duration, data transfer or successful payload delivery.

## 10. Focused signal set

| Signal | Meaning | Severity | Confidence |
|---|---|---:|---|
| `connect_lifecycle` | attempt/verdict outcome or orphan/unpaired report | Info/Low | low |
| `horizontal_discovery` | many addresses on one port | Low | low |
| `vertical_discovery` | many ports on one address | Low | low |
| `shell_egress` | shell/interpreter identity dialed | Medium | medium |
| `exposed_listener` | listener outside allowlist, scoped by bind address | Medium | medium |
| `possible_relay` | inbound and outbound overlap for one anchored identity | Low | low |
| `preparation_to_egress` | local marker then later dial from same identity | Medium | medium |
| `attribution_gap` | bounded-state or identity visibility degradation | Info | low |

Every variant is an observation. None is an incident verdict or response
trigger.

## 11. Discovery-shape rules

- 60-second window.
- Horizontal: at least five distinct addresses on one port.
- Vertical: at least five distinct ports on one address.
- Shell/interpreter actors use a lower threshold of three.
- Common client ports suppress bulk-client noise; a shell actor is not exempt.
- Operator port and destination allowlists are honoured.
- Loopback follows existing `allow_loopback`; unspecified, multicast, broadcast,
  link-local and unparsable addresses are excluded from discovery shape.
- Reported addresses are sampled and capped; no probes or responses are used.

The claim is always "dial pattern only; no packets, probes, or responses were
inspected."

## 12. Shell egress and listener exposure

A shell/interpreter dial is reported with the detector's existing identity-match
label (`comm`, `exe` or another detector source). It is a possible interactive
egress observation, not proof of a reverse shell. No argv or command output is
included.

A LISTEN event outside allowlist is classified as `wildcard`, `specific`,
`loopback` or `undecoded`. Undecoded and loopback listens are suppressed when
loopback is allowed; other scopes produce a bind observation. Off-box
reachability is described as possible but was never probed.

## 13. Relay, proxy and preparation correlation

```text
 FLOW accept (peer P, local port A)  ---+
 LISTEN wildcard/specific (port A)  ---+-- within 300 s, same (pid, starttime)
 CONNECT dial (peer P, port B)      ---+
                                      |
                                      v
                         possible_relay finding
                         "co-occurrence only, not proof of forwarding"
```

Preparation-to-egress uses the same five-minute window and identity anchor for a
sensitive-file metadata marker, a persistence-shaped artifact marker or a shell
exec marker followed by a dial. It does not claim that the observed file,
artifact or command output was transmitted.

## 14. Attribution gaps and loss accounting

Shipped with every finding:

- `loss.actors_evicted`, `loss.state_expired`, `loss.history_dropped`;
- `loss.pending_dropped`, `loss.reports_suppressed`;
- `loss.unresolved_identity_events`, `loss.orphan_verdicts`;
- `loss.unconfirmed_attempts`, `loss.undecodable_endpoints`,
  `loss.netns_unreadable`.

A gap report is rate-limited and states that the counters mean observability
degradation, not attacker action. A quiet tracker emits no "all clear" claim.

## 15. Bounded state

| State | Bound | Policy |
|---|---:|---|
| Anchored actors | 512 | least-recently-seen eviction, counted |
| Connect attempts per actor | 32 | FIFO drop, counted |
| Accepts per actor | 16 | FIFO drop, counted |
| Listeners per actor | 8 | FIFO drop, counted |
| Preparation markers per actor | 8 | FIFO drop, counted |
| Pending findings | 64 | front drop, counted |
| Cooldowns per actor | 64 | FIFO drop |

Windows: actor TTL 15 min, lifecycle pairing 30 s, discovery 60 s, correlation
5 min, normal cooldown 60 s, gap-report cooldown 10 min. Counters saturate and
are carried by the next emitted finding.

## 16. Privacy and metadata-only invariant

`AttributionLimits::default()` is attached to every event and declares these
inputs unsupported:

```text
dns_query_names
tls_sni_and_certificates
application_payloads
encrypted_content
per_flow_byte_counts
full_linux_socket_coverage
```

No field carries an argv, command line, file body, packet body, DNS name, SNI,
certificate, user-created query or packet capture. The serialization test
asserts the absence of `cmdline`, `payload_bytes`, `payload_content`,
`sni_value` and DNS-name fields while asserting the unsupported names are
present.

## 17. Detection-only response boundary

`Detector::network_intel_finding` always sets `wants_kill = false`,
`target_pid = None` and `process.cmdline = None`. `explain.rs` reports the class
gate as "report-only: bounded network correlation; no payload, DNS, TLS, or kill
claim". Delivery through `responder.act` cannot acquire kill intent from these
findings. No firewall, cgroup, policy, process or host configuration is changed.

## 18. Detector and event-loop integration

| Location | Change |
|---|---|
| `src/detect.rs:21-22` | imports the tracker and observation types |
| `src/detect.rs:103-125` | `FindingType::NetworkIntel` / `endpoint:network_intel` |
| `src/detect.rs:444`, `713` | tracker field and construction |
| `src/detect.rs:1082` | `observe_network_intel(e)` inside `judge` |
| `src/detect.rs:1154-1225` | event-to-observation adapter using existing enrichment/config |
| `src/detect.rs:1230-1282` | drain and finding renderer |
| `src/main.rs:34`, `1820` | module declaration and drain after persistence drain |
| `src/explain.rs:1725-1727` | report-only explanation wording |

## 19. Delivery flow diagram

```text
 Event e
   |
   v
 Detector::judge(e) -> Option<Finding>        ordinary rule
   |
   +-- persistence drain -> Finding(s)        existing chain logic
   |
   +-- network drain -> Finding(s)            NEW, report-only
   |
   v
 Vec<Finding> -> stats -> responder.act() -> log/delivery
```

The network drain is additive. It cannot suppress, reorder or alter the ordinary
judge result, and it does not acquire a kill decision.

## 20. Telemetry honesty

Both `TelemetryReport::cap_less()` and `TelemetryReport::live()` now publish the
stable unsupported claims:

```text
network_intel_dns_query_names
network_intel_tls_sni_and_certificates
network_intel_application_payloads
network_intel_encrypted_content
network_intel_per_flow_byte_counts
network_intel_full_linux_socket_coverage
```

Both also publish operator wording covering distinct event semantics,
co-occurrence-only correlation, missing-starttime joins and shared-socket
ambiguity. The focused test proves all six claims reduce aggregate health to
`PARTIALLY_BLIND` and that both JSON views carry the wording.

## 21. Configuration boundary

No config key, schema, profile, reload path or default was added. Existing
`network_rules.allow_ports`, `egress_allow` and `allow_loopback` values are read
to suppress known-benign observations. No host setting is written. The cgroup
egress engine remains shadow-by-default and independently gated; this work does
not arm it.

## 22. Verification method

All checks were unprivileged source checks from
`<repo-root>/Warden` with:

```sh
CARGO_TARGET_DIR=/var/tmp/opencode/warden-target
CARGO_INCREMENTAL=0
TMPDIR=/var/tmp
```

The roomy target/temp paths were necessary because `/home` was near full.
Exact commands, raw outputs and the recurring user-level Cargo `net.timeout`
config warning are recorded in
`evidence/network_intelligence/COMMANDS_AND_RESULTS.md`.

## 23. Verification results

| Gate | Command filter | Result | Evidence log |
|---|---|---|---|
| Format | `cargo fmt --all -- --check` | exit 0 | `fmt_check_final.log` |
| Clippy | `cargo clippy --locked --bin warden --tests` | exit 0, no source warnings | `clippy_final.log` |
| Network intel | `cargo test --locked --bin warden network_intel` | 15 passed, 0 failed | `targeted_network_intel_final.log` |
| Detector wiring | `cargo test --locked --bin warden detect::tests::verdict_and_dial_are_correlated` | 1 passed, 0 failed | `targeted_detector_wiring_final.log` |
| Telemetry | `cargo test --locked --bin warden telemetry::tests` | 13 passed, 0 failed | `telemetry_honesty_final.log` |
| Coverage docs/object | `cargo test --locked --test network_coverage_matrix` | 7 passed, 0 failed | `coverage_matrix_final.log` |
| Full suite | `cargo test --locked` | 698 passed, 3 failed, 1 ignored, exit 101 | `full_suite_final.log` |

## 24. Full-suite failure attribution

The three full-suite failures are in pre-existing owner WIP executable-path
staging tests, not in network code:

1. `detect::tests::a_binary_executed_from_its_installed_path_is_not_staged`
2. `detect::tests::a_renamed_copy_from_tmp_is_flagged_by_where_it_came_from`
3. `detect::tests::non_shell_exec_in_the_app_cgroup_is_silent`

No network-intel test failed in the full run. These owner fixtures were not
patched. The failure output is preserved verbatim in
`evidence/network_intelligence/full_suite_final.log`.

## 25. Coverage and ATT&CK relevance matrix

| Relevance | WARDEN signal | What is supported | What is not supported |
|---|---|---|---|
| T1046 discovery | horizontal/vertical shape | repeated dial geometry | active scan, probe response, service identity |
| T1090 proxy | possible_relay | inbound/outbound overlap by anchored identity | forwarded-packet proof, socket-inode attribution |
| T1071 / T1572 C2 protocols | shell egress, lifecycle, existing `c2.rs` cadence | metadata and timing observations | application-layer parsing, TLS/QUIC inspection, tunnel content |
| T1041 / T1020 / T1048 exfil | preparation_to_egress | temporal local-marker/dial correlation | byte counts, file content, transmission proof |
| T1018 / T1049 discovery | dial fan-out shape | local dial geometry | OS discovery command semantics, remote host inventory |
| T1571 non-standard port | uncommon port dials | endpoint/port metadata with allowlist suppression | maliciousness verdict from port alone |
| T1030 transfer size limits | none | per-flow byte counts are unsupported | volume-shape detection |

ATT&CK IDs are relevance references only. They do not establish WARDEN
coverage, detection efficacy or empirical live performance.

## 26. Positive / negative / edge / privacy test matrix

| Class | Test | Proof |
|---|---|---|
| Positive | `established_verdict_pairs_without_a_second_finding` | paired verdict emits no duplicate routine finding |
| Positive | `failed_verdict_is_reported_with_the_dial_timestamp` | non-success outcome carries original dial time and identity key |
| Positive | `horizontal_discovery_ignores_common_client_ports_and_single_dials` | five non-common-address dials fire; browser-like 443 fan-out does not |
| Positive | `vertical_discovery_counts_ports_on_one_address` | port fan-out on one address fires |
| Positive | `wildcard_listener_is_exposed_but_loopback_is_not` | bind scope classification |
| Positive | `shell_dial_is_reported_with_the_identity_source` | shell label retained without argv |
| Positive | `relay_finding_is_explicitly_ambiguous` | accept/dial overlap says "not proof" and keeps netns provenance |
| Positive | `sensitive_file_then_dial_is_a_temporal_correlation_only` | no transmission claim |
| Negative | `horizontal_discovery_ignores_common_client_ports_and_single_dials` | common client ports suppressed |
| Negative | `wildcard_listener_is_exposed_but_loopback_is_not` | allowed loopback listener suppressed |
| Edge | `pid_without_starttime_is_never_joined_to_an_earlier_task` | PID reuse produces orphan verdict; two unresolved counts |
| Edge | `missing_verdict_is_unconfirmed_not_established` | null verdict after window; no establishment upgrade |
| Edge | `basename_reuse_keeps_paths_out_of_identity_claims` | shell label without starttime produces no identity key |
| Edge | `hard_caps_and_pending_overflow_are_counted` | actor and pending caps hold and evictions are counted |
| Privacy | `serialized_findings_are_metadata_only_and_name_the_gaps` | unsupported inputs named; cmdline/payload/SNI values absent |
| Privacy | `network_intelligence_limits_are_named_and_published_in_both_views` | cap-less and live health views publish every limit |
| Wiring | `network_intel_is_drained_from_the_existing_judge_path` | same `Finding` family and report-only shape |
| Wiring | `verdict_and_dial_are_correlated_by_the_detector_not_by_a_second_engine` | no separate correlation engine |

## 27. Security and abuse review

- The tracker cannot be used to scan: it opens no socket and makes no request.
- The tracker cannot decrypt or inspect content: it receives decoded metadata.
- Findings cannot kill: `wants_kill = false` is set at construction.
- State cannot grow without bound: all maps/queues have hard caps and TTLs.
- A full cache degrades honestly: eviction/drop counters are emitted.
- A missing start time fails closed: no cross-event join.
- Operator allowlists reduce false positives without changing enforcement.
- No new privileged capability is requested; the BPF object is untouched.
- The code does not patch, hide or suppress ordinary findings.

## 28. Limitations and unsupported claims

The following remain unsupported and are stated in README, the coverage matrix,
the findings and telemetry:

- DNS query names, DNS tunneling detection and DNS payload inspection;
- TLS SNI, certificate inspection, QUIC content and encrypted-content claims;
- application payloads, file contents, command output or transmitted bytes;
- per-flow byte counts and transfer-size shaping;
- full Linux socket coverage, socket close/duration and cross-namespace sockets;
- active scanning, listener reachability, probe responses and service identity;
- proof of forwarding, exfiltration completion or reverse-shell establishment;
- live verifier acceptance, attach, controlled network transitions, soak and
  production qualification for this delta;
- any change to firewall/cgroup/process state.

Empirical source claims from earlier missions remain history and do not validate
this delta.

## 29. Evidence bundle

Directory: `Warden/evidence/network_intelligence/`

| File | Purpose |
|---|---|
| `COMMANDS_AND_RESULTS.md` | exact commands, environment and interpreted results |
| `RESEARCH_SOURCE_LEDGER.md` | date, URL, version, authority and claim boundaries |
| `targeted_network_intel_final.log` | 15-test focused run |
| `targeted_detector_wiring_final.log` | single-test detector wiring run |
| `telemetry_honesty_final.log` | 13-test telemetry run |
| `coverage_matrix_final.log` | 7-test structural doc/object parity run |
| `fmt_check_final.log` | `cargo fmt --check` result |
| `clippy_final.log` | Clippy result |
| `full_suite_final.log` | complete suite output |
| `full_suite_final_summary.txt` | full-suite result lines |
| `environment.txt` | host/kernel/capability and branch record |
| `source_state_final.txt` | final Git status, HEAD, branch and diff-stat |
| `SHA256SUMS` | hashes of source, docs and final evidence artifacts |
| `MANIFEST.md` | index and retention notes |

## 30. File ledger

| Path | Role in this pass |
|---|---|
| `Warden/src/network_intel.rs` | new bounded tracker, signals, limits and 13 unit tests (1499 lines) |
| `Warden/src/detect.rs` | new finding type, tracker field, observation adapter, drain/renderer and 2 integration tests |
| `Warden/src/main.rs` | module declaration and event-loop drain |
| `Warden/src/explain.rs` | report-only explanation arm |
| `Warden/src/telemetry.rs` | six stable unsupported claims, four blind-spot strings, focused honesty test |
| `Warden/README.md` | capability row and explicit boundary paragraph |
| `Warden/docs/security/warden_coverage_matrix.md` | canonical Section 13 network-intel delta and extended relevance rows |
| `docs/security/warden_coverage_matrix.md` | byte-identical repository mirror |
| `Warden/docs/security/WARDEN_DEEP_NETWORK_INTELLIGENCE_FINAL_REPORT.md` | this report |
| `Warden/evidence/network_intelligence/` | command, research, verification and source-state evidence |

Unchanged by design: `Warden/bpf/warden.bpf.c`, `Warden/bpf/warden.h`,
`Warden/bpf/warden.bpf.o`, `Warden/src/events.rs`, `Warden/src/c2.rs`,
`Warden/src/config.rs`, `Warden/src/config_engine.rs`, `Warden/src/guard.rs`,
and all network ABI tests.

## 31. Open work and owner review boundary

Before any production consideration, an owner would still need to schedule an
isolated privileged validation plan covering verifier acceptance, attach,
controlled CONNECT/CONNECT_RESULT/FLOW/LISTEN events, shared-socket ambiguity,
noise/allowlist tuning, loss-counter behaviour under load, soak, performance and
documentation sign-off. None of that work was performed in this pass. The three
unrelated owner-WIP test failures also need separate owner resolution.

## 32. Final 30-point owner response

1. Advanced network intelligence is implemented in the existing WARDEN detector.
2. The work stays on `feature/warden-deep-network-intelligence-01`.
3. HEAD remains `dbad50704cf6d60b571edddec9b616ae60ac8e16`.
4. No commit, push, merge, tag or release was performed.
5. No worktree was created because `/home` was effectively full.
6. All pre-existing owner changes remain uncommitted and preserved.
7. `src/network_intel.rs` is the new bounded detection-only module.
8. It adds no second runtime, event loop, config engine or sensor.
9. It adds no BPF program, map, event kind or ABI field.
10. Existing connect, verdict, flow, listen and enrichment data are reused.
11. Existing `src/c2.rs` remains the sole beaconing/cadence detector.
12. Findings use the existing `Finding` type as `endpoint:network_intel`.
13. Every network-intelligence finding is report-only with `wants_kill=false`.
14. Every rendered finding carries `process.cmdline=None`.
15. Every cross-event join requires `pid` plus kernel start time.
16. PID-only joins and basename-derived identities are rejected.
17. Missing start time increments a loss counter and prevents the join.
18. Shared-socket and attribution ambiguity is published on findings.
19. Connect attempts, verdicts, flows and listeners remain distinct observations.
20. Missing verdicts are unconfirmed; orphan verdicts are never invented dials.
21. Discovery findings describe dial shape and send no probes.
22. Relay and preparation findings state co-occurrence, not forwarded content.
23. DNS names, TLS SNI/certificates, payloads, encrypted content and byte counts are unsupported.
24. All new state is hard-capped, TTL-bounded and loss-accounted.
25. README, both coverage matrices and telemetry name the unsupported claims.
26. Formatting and Clippy checks passed with no source warnings.
27. Focused network, wiring, telemetry and coverage checks passed.
28. The full suite has 698 passes and three pre-existing owner-WIP failures.
29. Live kernel/network validation and production qualification are deferred.
30. Evidence, commands, hashes and source state are in `evidence/network_intelligence/`.

VERDICT: Source implementation and unprivileged verification are complete for owner review; live validation and production qualification are explicitly deferred.

# Warden Network & Attack Coverage Matrix

This is the authoritative, machine-checked statement of what the shipped Warden
build can see, detect and prevent. `Warden/tests/network_coverage_matrix.rs`
reads the embedded eBPF object, the C/header source and the two documents under
`Warden/docs/security/`, then fails the build if the structural claims drift.
The canonical copies of these two documents live inside the standalone `Warden/`
source tree; the repository-level `docs/security/` copies are mirrored for the
mission report and checked for byte-for-byte parity when present.

Empirical claims (a packet actually produced an event, or a syscall was refused
on a given kernel) require the isolated privileged VM. Historical sections that
did not run are still labelled **NOT EXECUTED IN THIS PASS**, and historical live
evidence from earlier phases is history, not a current-source proof. M15's own
live claims are labelled **Live verified (M15)** and name the evidence file
under `Warden/evidence/m15/`; they do not retroactively validate older sections.

Legend: **Implemented** = code ships; **Verified** = unprivileged structural
test passes; **Live verified** = seen on an isolated privileged kernel in the
current pass; **Live verified (M15)** = verifier acceptance, attach and a landed
map bump were recorded for this exact object on the isolated `debian13` VM in
M15; **Implemented, NOT validated live** = built and structurally checked, but
no verifier/attach/bump evidence was collected in that pass; **Partial** = some
cases covered; **Unsupported** = deliberately absent; **Unknown** = no evidence
available. A BTF preflight result alone is never a live bump.

## 1. Address families and transports

| Dimension | Status | What the hook actually sees | Evidence / limitation |
|---|---|---|---|
| IPv4 TCP connect intent | Implemented, Verified | `security_socket_connect` kprobe: family, address, port, protocol, actor pid/uid/comm | `kprobe/security_socket_connect` in embedded object |
| IPv6 TCP connect intent | Implemented, Verified | Same hook, `AF_INET6` in family bits | `WARDEN_NET_FAMILY_MASK` in `warden.h` |
| IPv4-mapped IPv6 | Partial | Decoded by the family field; treated as v6 by the producer | No mapping to a v4 policy key is performed |
| Loopback | Implemented, Verified | Included in connect/listen and in volume counters | `warden.h:595-599` |
| Link-local / multicast | Partial | Represented as addresses; no dedicated policy semantics | — |
| TCP connect result | Partial | `kretprobe __inet_stream_connect` emits a terminal verdict only | Non-blocking dials return `-EINPROGRESS`: 116/128 (91%) of historical live dials had no verdict record |
| TCP accepted flow | Partial | `kretprobe inet_accept` emits inbound FLOW with socket netns inum | No close, duration, or byte count; stream-only |
| Connected UDP | Partial | Datagram dial stamps family+`IPPROTO_UDP`, but reaches no verdict hook | `inet_stream_connect` is TCP-only |
| Unconnected UDP flow | Partial / Optional | By default there is no flow finding. When Phase 7 is explicitly enabled, `cgroup/sendmsg4` and `cgroup/sendmsg6` see the destination before the datagram is sent; the six volume counters see payload but no destination | Denial needs a named isolated cgroup, `enabled = true`, `arm = true` and an exact rule. The observe-only `sendto`/`sendmsg` finding path is still absent |
| ICMP / ICMPv6 | Unsupported | No specific sensor | Would require a different hook family |
| Raw sockets | Partial | Protocol byte may be 0 = "no claim"; never truncated | A zero is rendered absent, never relabelled |
| IPv4 datagram volume | **Live verified (M15)** | `fexit/udp_sendmsg|udp_recvmsg` counters by cgroup | Bytes/ops, not wire bytes; `MSG_PEEK` inflates ingress. M15: 5000B/5 ops each way, and a 1000B send into a 64B receive buffer charged 64B on ingress (`M15_11_traffic_deltas_v2.md`) |
| IPv6 datagram volume | **Live verified (M15)** (`LIVE_VALIDATED_M15`) | `fexit/udpv6_sendmsg`/`fexit/udpv6_recvmsg` ship, pass target-BTF prototype preflight, and are attempted like the four original hooks | Historical §23 proved the v4 hooks missed `[::1]`; M15 recorded all six prototypes `COMPATIBLE` on target BTF `ccdf5d7e…`, verifier accept and six attached programs, plus `[::1]` bumps of 2800B/4 ops each way and IPv4-mapped +3/+3 (`M15_09_vm_btf_parser_fixed.txt`, `M15_11_vm_fixed_parser_clean_traffic.txt`, `M15_11_traffic_deltas_v2.md`). This is IPv6-socket-path accounting, not pure IPv6 wire traffic |
| Fragmented traffic | Unknown | No packet-level hook | — |

## 2. Hook inventory (structural, from the embedded object)

| Hook | Sees | Prevention | Family/transport |
|---|---|---|---|
| `kprobe/security_socket_connect` | Socket operation (intent) | No | v4/v6, TCP/UDP dials |
| `kprobe`+`kretprobe __inet_stream_connect` | Connect terminal verdict | No | blocking TCP only |
| `kprobe`+`kretprobe inet_accept` | Accepted inbound socket | No | TCP only |
| `kprobe/security_socket_listen` | Listen call | No | v4/v6 |
| `fexit/tcp_sendmsg`, `fexit/tcp_cleanup_rbuf` | Byte/op counters | No | TCP (all families via the socket) |
| `fexit/udp_sendmsg`, `fexit/udp_recvmsg` | Byte/op counters | No | IPv4 datagrams — live bumps in M15 |
| `fexit/udpv6_sendmsg`, `fexit/udpv6_recvmsg` | Byte/op counters | No | IPv6-socket-path datagrams — live bumps in M15, not pure IPv6 wire bytes |
| `cgroup/connect4`, `cgroup/connect6` | Destination of an outbound connect | Yes, only when Phase 7 is enabled and armed | IPv4/IPv6 TCP |
| `cgroup/sendmsg4`, `cgroup/sendmsg6` | Destination of an unconnected sendmsg | Yes, only when Phase 7 is enabled and armed | IPv4/IPv6 UDP |
| `cgroup_skb/egress` | Outbound L3/L4 packet on already-established connections + DNS/TLS/QUIC wire headers | Yes, only when `enabled`, `arm`, and `pkt_arm` are true | IPv4/IPv6 L3+L4 |
| `cgroup_skb/ingress` | Inbound DNS answer records for `wire_meta_ring` + FQDN->IP TTL pinning | Optional DNS-pinned LPM (gated by `dns_pin_enforce` + `egress.arm`) | IPv4/IPv6 port 53 |
| `xdp` | Line-rate L2/VLAN/L3/TCP wire headers (`warden_xdp_shield`) | Optional, disabled by default (`CFG_XDP_MODE`, shadow/armed, anti-lockout LPM, TTL shun, LRU flood RL, IPv4 SYNPROXY) | IPv4/IPv6 + Ethernet/VLAN |
| 8 × `lsm/*` file/inode guards (incl. `lsm/file_mprotect` and `lsm/file_permission`) | File/inode access & mprotect escalation | Yes (`-EPERM`), only when `enforce.arm` is true and the inode is in the configured guard set | Not network |
| `lsm/socket_create` | Socket creation family/type | Yes (`-EPERM`), containment-armed only | `AF_PACKET`, `AF_XDP`, `AF_VSOCK`, IPv4/IPv6 `SOCK_RAW` |
| `lsm/socket_sendmsg` | Already-open socket sendmsg family/type | Yes (`-EPERM`), containment-armed only | Same raw/packet/XDP/VSOCK families opened before arming |
| `lsm/netlink_send` | Route-netlink `RTM_NEWLINK`/`RTM_SETLINK` message attributes | Yes (`-EPERM`), enforcement-armed only | `IFLA_XDP` shield-detach attempts |

The four `cgroup/` programs, `cgroup_skb/*`, and `xdp` are **optional and disabled by default**. No TC, `sock_ops`, or packet/payload-level `lsm/socket_*` filter ships. Three containment-only anti-bypass guards ship beside them: `lsm/socket_create` denies non-Warden `AF_PACKET`, `AF_XDP`, `AF_VSOCK`, and IPv4/IPv6 `SOCK_RAW` socket creation while `egress_containment_armed()` is true; `lsm/socket_sendmsg` re-checks already-open sockets of those families on sendmsg so a socket created before arming cannot keep bypassing cgroup egress enforcement; and `lsm/netlink_send` blocks route-netlink `RTM_NEWLINK`/`RTM_SETLINK` requests carrying `IFLA_XDP` while enforcement is armed, preventing shield detachment through rtnetlink. These guards inspect socket metadata and netlink attributes only — they do not inspect, filter, or modify packet payloads. The structural test pins both the presence of these documented hooks and the absence of every forbidden family.

## 3. Egress enforcement

Egress enforcement is **implemented in the tree but disabled by default**. It is
not a full-host firewall: it applies only to explicitly named, validated cgroup2
subtrees (`cgroup_path` and optional `extra_cgroups`), backed by exact rules
(`egress_policy`) and `BPF_MAP_TYPE_LPM_TRIE` CIDR rules (`egress_lpm_v4`/`v6`)
with optional in-kernel TTL expiry.

| Gate | Requirement | Failure behaviour |
|---|---|---|
| Attachment | `[egress] enabled = true` plus a validated isolated cgroup path | With defaults, no cgroup program is attached; `EgressHooks` is all false |
| Arming | `CFG_EGRESS_ARM = 1`, written and read back from the kernel | Default is 0; a matching rule is counted as SHADOW and allowed |
| Policy | An exact key in `egress_policy`, with `port = 0` as the only wildcard | No name, CIDR, process name or hostname wildcard exists |

Cgroup validation opens the path one component at a time with `O_NOFOLLOW`,
rejects `.`/`..`/prefix and symlink aliases, requires `fstatfs` to report the
cgroup2 super-magic at the opened fd, compares the opened directory's `(dev,ino)`
against the cgroup2 root visible in this process's mount namespace, refuses the
root or an alias of it, and fails closed when more than one cgroup2 mount could
own the path. The loader attaches from that same validated fd, reducing the
TOCTOU window between validation and `bpf_link_create`. No test in this tree
attaches hooks to the host cgroup root.

SIGHUP reload is transactional and classified A–E:

- **A** enabled → disabled: disarm, read back 0, clear and verify the map, report
  that startup hooks remain attached but cannot deny; a restart detaches them.
- **B** enabled → enabled: disarm and read back, sync the new generation, verify
  the live map, then re-arm only on full success and read back 1.
- **C** `cgroup_path` changed: same disarm/clear as A, plus an explicit
  restart-required report; no claim that the new cgroup is covered.
- **D** disabled → enabled: no arm write, no rule write, restart required;
  startup attachment cannot be manufactured by a reload.
- **E** config load failure: no kernel write, old arm bit, map and generation are
  preserved and reported as the live state.

Map insert/remove/enumeration failures and failed arm writes roll back the old
map and arm bit; an unconfirmed rollback is marked DEGRADED in the report and
fed into `policy::Preflight`. `network_rules.deny_destinations` stays an
observe-only decision and never becomes `traffic_blocked: true`.

## 4. DNS, TLS/QUIC and application layer

| Capability | Status | Honest statement |
|---|---|---|
| Traffic to a DNS resolver | Partial | A dial to port 53 is recorded as a connection with an address and port |
| DNS protocol transaction | Unsupported | No DNS event kind, resolver integration or payload inspection in the host pipeline |
| DNS payload **metadata** (name, type, rcode, entropy) | Unsupported | No source exists locally. A C2 finding must list `dns_query` as an unsupported input, never infer one from a port |
| Port-53 C2 evidence | Partial, capped | A cadenced port-53 dial remains beaconing evidence, but is labelled `T1095` with evidence "DNS-like port-53 CONNECT activity only; no DNS query metadata was observed" and confidence capped at 0.65. Port 53 alone never becomes `T1071.004` |
| DoH / DoT / DoQ | Unsupported | Encrypted; ordinary metadata cannot reveal query contents |
| TLS version / SNI / ALPN from network hooks | Unsupported | Not collected by any shipped network sensor |
| TLS 1.3 / Encrypted Client Hello | Unsupported | SNI is not reliably visible even where TLS metadata exists |
| QUIC metadata | Unsupported | No QUIC-aware collector |
| HTTP/application payload | Unsupported | No payload interception; no invasive decryption |

The optional bridge mTLS transport (`src/tls.rs`) authenticates the WardenCloud
server and presents a per-agent client certificate. It protects the delivery
hop; it is not network telemetry and does not give Warden SNI, ALPN or DNS
payload visibility. Its TLS handshake has no insecure fallback: DNS names are
matched with `X509_VERIFY_PARAM_set1_host` and sent as SNI, IP literals are
matched with `X509_VERIFY_PARAM_set1_ip_asc` and send no SNI, verification
parameters are set on the per-connection `SSL` object, and a failed handshake
sends no request bytes.

The backend NDR `dns_tunnel` and `dga` detectors consume `DnsQuery` rows from a
separate external NDR telemetry path. They are not fed by Warden host
ingest and must not be described as Warden DNS detection.

## 5. Namespaces and containers

| Dimension | Status | Note |
|---|---|---|
| Host network namespace | Implemented | `/proc/net` snapshot reads Warden's own namespace |
| Non-host network namespace | Partial / Unsupported | The kprobe is global and sees accepts from container netns (FLOW stamps netns inum), but the `/proc/net` pull path is host-namespace only and cannot enumerate those sockets |
| Docker bridge / veth | Unknown | Not measured; no runtime metadata binding |
| Host networking mode | Partial | Looks like host traffic; no container identity from this source |
| cgroup identity | Implemented, Verified | Volume counters keyed by `bpf_get_current_cgroup_id()` (monotone, non-recycled) |
| cgroup v1 vs v2 | Partial | Phase 7 requires cgroup2; config/loader validation reads this process's mount namespace and rejects an unrecognised or ambiguous root |
| Container restart / identity reuse | Partial | cgroup id is the stable key; container name is never used as a security identity |

## 6. Network event schema (what is on the wire)

CONNECT / CONNECT_RESULT / LISTEN / FLOW carry: kind, actor pid/tid/ppid/uid,
comm, timestamp, destination address, family, transport protocol, connect
outcome where provable, and (FLOW) socket netns inum. Missing data is encoded
as an explicit zero meaning "no claim" and rendered as absent — never
fabricated as a protocol or a verdict. Finding envelopes additionally carry the
F-009 clock lineage (`observed_at_unix_ms`, `kernel_event_ts_ns`,
`kernel_event_unix_ms`, `kernel_event_clock`, `event_time_clock`); the backend
stores it in the sealed record and refuses a `kernel_monotonic` label that
contradicts it. FLOW does not carry bytes, duration or listener socket inode.
The fixed 360-byte `RawEvent` is ABI-pinned by
`tests/network_abi.rs`, `connect_outcome_abi.rs`, `accept_flow_abi.rs` and
`net_volume_abi.rs`.

## 7. ATT&CK relevance of the *telemetry* (not detection claims)

These mappings describe what evidence exists for a local or backend analytics
engine; they are not statements that Warden detects the technique.

| Technique | Supporting telemetry | Gap |
|---|---|---|
| T1071.001 Web protocols | Destination, port, timing, process | No payload/SNI from network sensors; can look like any TLS traffic |
| T1071.004 DNS | No definitive support in Warden host telemetry | Port 53 alone is not a DNS transaction. Evidence stays "DNS-like" under T1095 and cannot support DNS analytics |
| T1095 Non-app-layer protocol | Family, protocol byte, destination, cadence | No payload classification; port-53 confidence is capped and `dns_query` is declared unsupported |
| T1571 Non-standard port | Destination port + process | Port alone is not malicious |
| T1572 Protocol tunneling | Connection timing/volume metadata | No payload; no per-flow byte counts |
| T1041 Exfiltration over C2 | cgroup volume counters | Not per-process/per-flow; no universal threshold |
| T1046 Network Service Discovery | Bounded horizontal/vertical dial shape from existing CONNECT events | Dial pattern only; no active scan, probe response, packet or service identity |
| T1090 Proxy | Inbound accept and outbound dial co-occurrence from the same `(pid, kernel starttime)` identity | Not proof of forwarded packets; a socket can be shared by tasks |
| T1041 / T1020 / T1048 Exfiltration | Sensitive-file, persistence-artifact or shell marker followed by a dial from the same identity | Temporal correlation only; no per-flow bytes, payload, file content or transmission proof |
| T1018 / T1049 Remote-system / network discovery | Repeated dial fan-out shape | No OS discovery-command semantics, host response or network enumeration visibility |

## 8. Verification status

- Structural: `cargo test --offline --all-targets` (includes
  `--test network_coverage_matrix`) — local, unprivileged.
- Format/lint: `cargo fmt --check` and
  `cargo clippy --offline --all-targets -- -D warnings`.
- Release build: locked/offline `cargo build --release --locked --offline` when
  the vendored dependency set is complete.
- Empirical network visibility and armed `-EPERM` on an isolated privileged
  kernel: **NOT EXECUTED IN THIS PASS** on this host (`CapEff=0x0`). Earlier VM
  runs are historical evidence only and are not reused as current-source proof.
- Resource doctor reads only `memory.max`, `pids.max` and `cpu.max`; open-file
  limits and IO weight are declared in the shipped budget but are explicitly
  NOT measured by `--doctor`.

## 9. Packaging contract

The standalone `Warden/` source tree carries its own
`docs/security/warden_coverage_matrix.md` and
`docs/security/warden_phase7_egress_enforcement.md`, so
`tests/network_coverage_matrix.rs` uses paths under `CARGO_MANIFEST_DIR` and an
extracted archive can build without the surrounding repository. Packaging and
release notes must ship those two files alongside the source; an archive that
omits them is incomplete even if compilation succeeds elsewhere.

## 10. Mission 16 delta

The coverage facts above are unchanged: M16 did not alter the BPF object, the
event schema, the six network hooks or the WardenCloud wire contract. It added the
configuration UX and evidence around them.

- `schema_version = 1` is now an explicit document anchor; legacy version 0
  still loads. The config engine serializes/reparses the same `Config` used by
  the daemon, with profiles that are observe-only and capability-aware.
- Additional structural gates: 9 config-engine unit tests plus the shell
  regressions `scripts/tests/test_config_engine_cli.sh` and
  `scripts/tests/test_install_wizard.sh`.
- Isolated VM `debian13`, kernel `6.12.107+deb13-amd64`: a throwaway observer
  with `net_volume.enabled = true` attached six `warden_vol_*` programs and two
  volume maps while the installed four-hook service stayed active with
  `NRestarts=0`. Controlled loopback traffic produced non-zero per-hook
  invocation deltas on all six hooks and a cgroup volume row (evidence
  `M16_09_vm_privileged_live_validation.txt`); cleanup returned the VM to four
  volume programs and two maps.
- A 60 s observe-only load measurement on the same VM produced 32,797 ring
  submissions and 0 drops for that workload, 3.400 s agent CPU and a 732 KiB
  RSS increase. These are one-VM observations, not throughput limits, universal
  thresholds or a long-duration soak. Long-duration soak remains `UNKNOWN`.
- Live WardenCloud platform boundary remains `BLOCKED`; stored-event ingest
  evidence from M15 is historical and is not relabelled as live delivery.

## 11. Persistence lifecycle delta (bounded, detection-only)

This pass adds a bounded path-shape lifecycle tracker in
`src/persistence.rs` and the finding family
`endpoint:persistence_chain`. It reuses the existing decoded SERVICE, FILE and
EXEC events; it adds no BPF program, no polling, no file walker and no content
reader. It distinguishes artifact creation, leaf-only wiring/drop-in evidence,
activation-daemon execution and execution of a tracked artifact path.

This is **not** full Linux persistence coverage. File contents, unit/crontab/
PAM/profile bodies, symlink targets, rename-into-path installs, Python 3.15
`name.start` hooks, in-memory-only persistence, and non-Linux mechanisms remain
out of scope. The telemetry surface publishes
`full_linux_persistence_coverage` as `unsupported`. The mechanism-by-mechanism
claim is in `evidence/persistence/coverage_matrix.txt`, and the source-grounded
verdict is in `docs/security/WARDEN_PERSISTENCE_FINAL_REPORT.md`.

## 12. Credential and sensitive-file observation delta (source complete, not live-qualified)

This pass adds two append-only event kinds without changing the fixed 360-byte
`RawEvent` ABI: `WARDEN_CRED_STATE` (15) carries a 192-byte full credential
snapshot in `filename`, and `WARDEN_CRED_ATTEMPT` (16) carries a 64-byte
before/commit LSM attempt record. The legacy `WARDEN_CREDS` tripwire and its
`respond.kill_privilege_escalation` gate are unchanged; the new stream is
report-only (`wants_kill=false`, `process.cmdline=None`).

| Capability | Status | What the source claims | Explicit boundary |
|---|---|---|---|
| Committed credential state | Implemented, NOT validated live | `kprobe/commit_creds` emits real before/after UID, GID, filesystem IDs, five 64-bit capability sets, securebits, supplementary-group count, user-namespace inums and kernel thread id | UID 0 is reported numerically with namespace scope; a different namespace never becomes a `host_root_claim` |
| Set*id attempts | Partial, NOT validated live | Six optional static-symbol `kprobe`/`kretprobe` pairs on `security_task_fix_setuid`, `security_task_fix_setgid` and `security_task_fix_setgroups`; loader reports missing targets as DEGRADED | Entry, rejection and approval are attempts only; an LSM approval is never a committed transition |
| Attempt/state correlation | Implemented, NOT validated live | Correlates only on `(actor pid, kernel thread id)` carried in the records | A thread is never inferred from a pid; an unmatched attempt stays an attempt |
| Sensitive-file observation | Implemented, NOT validated live | Operator-named exact paths with `observe_intents`, flags `WARDEN_ACCESS_OBSERVED`/`WARDEN_ACCESS_ALLOW_ROOT`, and finding `endpoint:sensitive_file_observed` | Metadata only: no file contents, hashes, protected values, sudo I/O, environment secrets or xattr values; sensitive entries use `deny_intents=0` |
| Coverage honesty | Implemented, Verified | Telemetry publishes `no_new_privs_observation`, `setid_probe_coverage` and `standalone_mode_change_observation` as `unsupported` | `no_new_privs` has no field in the available BTF; SUID/SGID and file-capability xattr presence are context on a committed transition, not a standalone chmod/setattr sensor |

The embedded object now ships 84 program sections / 90 program symbols (75
logical programs plus 6 cross-kernel ABI variants and 9 `fentry` fast-path
trampolines, including the optional `lsm/inode_link`, `lsm/sb_pivotroot`,
`lsm/task_kill`, dual-arity `lsm/bpf`, xattr, `lsm/file_ioctl`,
`lsm/socket_sendmsg` and `lsm/netlink_send` hooks) and the
per-sensor counters have 20 slots. Neither number is
live-attached evidence on this host; structural checks validate the object and
ABI only. No privileged verifier/attach, controlled
transition, sensitive-access or soak evidence was collected for this delta.

## 13. Advanced network-intelligence delta (bounded, detection-only)

This pass adds `src/network_intel.rs` and the finding family
`endpoint:network_intel`. It reuses the existing decoded CONNECT,
CONNECT_RESULT, FLOW, LISTEN, EXEC, FILE, SERVICE and ACCESS events and the
`Detector`'s existing `/proc` identity cache. It adds no BPF program, no map, no
event kind, no second event loop, no config engine, no socket reader, no active
probe and no enforcement path. Cadence/beaconing remains owned by `src/c2.rs`;
the new module does not duplicate it. Every finding is report-only
(`wants_kill=false`) and metadata-only (`process.cmdline=None`).

| Signal | Status | What the source claims | Explicit boundary |
|---|---|---|---|
| `connect_lifecycle` | Implemented, Verified | A CONNECT attempt is paired to a CONNECT_RESULT verdict by endpoint and `(pid, kernel starttime)` inside 30 s; non-success verdicts and unpaired verdicts are reported | An established verdict does not emit a second routine finding; a missing verdict after 30 s is `unconfirmed`, never `established`; an orphan verdict is not joined to an invented dial |
| `horizontal_discovery` / `vertical_discovery` | Implemented, Verified | Repeated dials to ≥5 distinct addresses on one port, or ≥5 ports on one address, inside 60 s; shell/interpreter actors use ≥3; common client ports and allowlisted destinations are excluded | Dial shape only; no packets, probes, responses, service identity or scan confirmation; loopback, multicast, link-local and unspecified addresses are excluded from discovery shape |
| `shell_egress` | Implemented, Verified | A shell/interpreter identity match on the dial event emits a possible interactive-egress observation, naming the match source | Not proof of a reverse shell; no argv, payload, TLS or SNI claim |
| `exposed_listener` | Implemented, Verified | A LISTEN outside allowlist is classified by bind scope: `wildcard`, `specific`, `loopback` or `undecoded` | Off-box reachability is possible but was never probed; no accepted flow, payload or bind-to-process socket inode claim |
| `possible_relay` | Implemented, Verified | Inbound FLOW/LISTEN and outbound CONNECT overlap for the same anchored identity and peer/port shape within 5 min | Co-occurrence only; no forwarded-packet proof; one socket can be shared by tasks, so attribution ambiguity is published with the finding |
| `preparation_to_egress` | Implemented, Verified | A recent sensitive-file observation, persistence-shaped artifact or shell exec from the same anchored identity precedes a dial within 5 min | Temporal correlation only; no proof the observed file, artifact or command output was transmitted |
| `attribution_gap` | Implemented, Verified | Missing start time, unreadable flow netns, undecodable endpoints, TTL expiry, cap eviction, pending-drop and suppressed-report counters are emitted rate-limited with the next finding | A quiet tracker is not full coverage; loss counters are observability degradation, not an attacker action |

Identity rule: every cross-event join uses `pid + kernel starttime`. A record
without a kernel start time increments `unresolved_identity_events` and is not
joined; basename or comm reuse is never treated as an identity. Hard bounds are
512 anchored actors, 32 connect attempts/actor, 16 accepts/actor, 8
listeners/actor, 8 preparation markers/actor, 64 pending findings and 64
per-actor cooldowns. Actor TTL is 15 min, lifecycle pairing window 30 s,
discovery window 60 s, correlation window 5 min, normal cooldown 60 s and gap
report cooldown 10 min. Expiry and capacity eviction increment counters carried
in the next finding; no state is silently reset.

The telemetry surface publishes `network_intel_dns_query_names`,
`network_intel_tls_sni_and_certificates`, `network_intel_application_payloads`,
`network_intel_encrypted_content`, `network_intel_per_flow_byte_counts` and
`network_intel_full_linux_socket_coverage` as `unsupported` in both cap-less and
live health views. No DNS query names, TLS SNI/certificates, application
payloads, encrypted content, per-flow byte counts, full Linux socket coverage,
socket close/duration, listener reachability, packet payload or external
endpoint contact are claimed.

Verification in this pass is source/unprivileged only: focused `network_intel`
unit tests, detector wiring tests, telemetry honesty tests, `cargo fmt --check`
and `cargo clippy --bin warden --tests` passed; the eBPF/C object and event ABI
were not changed. Verifier acceptance, attach, controlled network events,
relay/proxy simulation and soak are **NOT EXECUTED IN THIS PASS** on this host
(`CapEff=0x0`). See
`docs/security/WARDEN_DEEP_NETWORK_INTELLIGENCE_FINAL_REPORT.md` and
`evidence/network_intelligence/` for exact commands, results and file hashes.

## `0.1.0-rc.2` (`warden_v9.1`) eBPF Hook & Map Reconciliation Addendum

- **Program Count:** 54 embedded eBPF programs (51 logical hooks + 3 cross-kernel ABI compatibility variants), including `kprobe/wake_up_new_task`, `kprobe/security_inode_link`, `kprobe/security_inode_symlink`, and `lsm/inode_rmdir` (`warden_guard_inode_rmdir`).
- **BPF Map Hardening:** Migrated `accept_pending` and `net_volume` to `BPF_MAP_TYPE_LRU_HASH` (`WARDEN_NET_VOLUME_MAX = 4096`, mirrored in `loader::NET_VOLUME_MAX`) to bound kernel memory under churn without silent denial-of-insertion.
- **Wire Metadata ABI:** Raised `WARDEN_WIRE_MAX_PAYLOAD` to `1024` bytes (`struct warden_wire_meta` = `1088` bytes) with `wire_len` and `WARDEN_WIRE_FLAG_TRUNCATED` telemetry.

# WARDEN — Release Candidate 6 Authoritative Known Limitations

This is the consolidated public limitation record for WARDEN `v0.1.0-rc.6`.
It preserves the narrow proof boundaries from the FINAL-02 qualification work;
subsequent source and CI changes do not promote an untested kernel, enforcement
path, or integration to `PASS`. Only explicitly evidenced cases may be claimed.
Historical Alpha/PRQ records remain historical and do not override this Release Candidate 6 status.

Release Candidate 1 shipped with BPF object `253dc6f1…` (1,534,688 bytes, FNV-1a `2ee7d3726011fb4f`; from `bpf/.built-from`), and the published Release Candidate 2 artifact carried object `1343ce72…` (1,672,728 bytes, FNV-1a `e11c42ed061bc706`). The current working-tree object (`0.1.0-rc.6`) is 1,744,440 bytes, SHA-256 `241dd44b84be807368ced6506830f4f0f5bbcaddec13a093eca7c948222554d0`, FNV-1a `242f69259ab6f9b3`.

The rc.2 object was executed on seven of the seven planned rows (Debian 12, Debian 13, Rocky Linux 9.9, Rocky Linux 10.3, Ubuntu 22.04, Ubuntu 24.04, and the Ubuntu 26.04.1 host; `PRQ_05` §2). Rocky Linux 10.3 cannot boot on the lab host because its CPU lacks AVX2, so that row was executed on a rented AVX2 host and is recorded as an explicit host substitution, not as a lab-host pass.

**The rc.6 artifact has run the five guest-kernel rows, including the eight-hook armed matrix, and the bare-host row, but it has not been requalified for production.** Artifact `80828fb0…` passed **655 checks with 655 PASS / 0 FAIL / 0 BLOCKED** (131 per guest) across Debian 13, Debian 12, Rocky Linux 9.9, Ubuntu 22.04.5 and Ubuntu 24.04.5, including a 14/14 armed egress matrix and a 74/74 eight-hook per-hook armed matrix on each of the five kernels (`PRQ_05` §1, `PRQ_06` §1.3). The bare-host row on Ubuntu 26.04.1 (`7.0.0-15-generic`) passed **57 PASS / 0 FAIL / 0 BLOCKED** in clean-config isolation; the initial run against the host's pre-existing invalid `/etc/warden/warden.toml` was 57 PASS / 1 FAIL (`selftest.exit`) and is preserved, not counted as PASS (`PRQ_05` §1.2.1); the eight-hook matrix was not run on the bare host. The live cross-process control-plane, posture and signed cloud `freeze_cgroup`/`thaw_cgroup` round-trip tests also passed on the Debian 13 guest. That evidence is newer and narrower at the same time: rc.5 could not attach a cgroup egress hook at all (aya forwarded `CgroupAttachMode` as `bpf_link_create.flags`, and the kernel rejected every non-zero value with `EINVAL`), so **rc.5's armed egress row was a failure and its 98-PASS row applies only to artifact `890af731…`**. The eight-hook per-hook matrix is PASS on the five guest kernels, and real host containment passed **168 PASS / 0 FAIL / 0 BLOCKED** on one Debian 13 disposable VM (`6.12.121+deb13-amd64`) through `scripts/qualification/containment_live.py` with real cgroup v2 egress hooks and native XDP on a throwaway veth pair; the remaining exhaustive egress and kill-responder matrices, the 24 h soak, and containment outside that single-VM scope remain open (`PRQ_05` §1.4; §2 below). The rc.3 object's five *guest* rows (95 checks: 93 PASS / 0 FAIL / 2 SKIP), its `BLOCKED` bare-host row and its 6 h short soak (15 of 16 criteria, `soak.ring_drops` FAIL with 329 startup events lost) are evidence for that previous object only and do not transfer. The last completed 24 h soak belongs to the rc.2 object and **failed** the pre-registered CPU bound (18.45 % > 15 %). Production remains **NOT QUALIFIED**.

## 1. Mandatory capability limits

| Limitation | Why it matters | Claim boundary |
|---|---|---|
| IPv6 volume accounting is socket-path based, not wire traffic | BPF hooks observe socket operations, not every packet on the wire | No IPv6 bandwidth/packet-capture equivalence claim |
| C2 cadence is not malice detection | Periodic reporting shows activity/risk indicators, not intent | No \"malware detected\" claim from cadence alone |
| Egress DENY is scoped to the attached cgroup | It is not a host firewall and does not cover all processes | No host-wide containment claim |
| Guarded files require explicit policy | Only paths in the configured guard set are protected | No whole-filesystem immutability claim |
| A temporary observer is not every installation | Coverage depends on runtime attachment and configuration | No coverage claim for unattached or unconfigured hosts |
| Local collector self-test is not real backend delivery | `SELFTEST PASS` proves only the local contract, not a live SENTINEL endpoint | No integration or delivery claim |
| `CAP_SYS_ADMIN` is required when `perf_event_paranoid > 1` | `kprobe`/`tracepoint` attachment uses `perf_event_open`, which rejects `CAP_PERFMON`-only callers on hardened defaults (e.g. Debian 13 `paranoid=3`); no loader/daemon privilege split exists in any release candidate to date | Do not claim unprivileged or `CAP_BPF`-only execution; see `docs/release/RC2_PRE_FREEZE_ANALYSIS.md` |

## 2. Current-candidate proof gaps

| Item | Status | Boundary |
|---|---|---|
| Host containment (`contain_host` / `lift_containment`) | `PASS` on one Debian 13 disposable VM (`6.12.121+deb13-amd64`): 168 PASS / 0 FAIL / 0 BLOCKED; controller state machine `PASS` on Debian 13; `NOT_RUN` on the bare host | `scripts/qualification/containment_live.py` drove the shipped daemon, a real cgroup v2 leaf, native XDP on a throwaway veth pair and the real WardenCloud binary over loopback mTLS/SSE. It covered baseline traffic; signed `contain_host` ACK/node state/state file; lifeline TCP4/TCP6 and cloud reachability; non-lifeline TCP4/UDP4/TCP6/UDP6 egress `EPERM`; lifeline allow vs non-lifeline XDP ingress drop; real `bpftool` map catchalls; signed findings ingest (26 accepted); `collect_diagnostics` while contained; the kernel `armed_denied` counter; `kill_sessions` severing one PTY holder while daemon and non-PTY control survived; `lift_containment` restoration and map/state cleanup; restart rehydration and fail-open detach; `SIGHUP` reapply; `auto_lift_secs=60` deadline log, state removal and traffic restoration; `emergency_disarm` cloud node clear, sticky `SIGHUP` latch and re-contain/lift; and no-hooks `contain_host` refusal ACKed `FAILED` with no state file. Boundary: one disposable VM, kernel, profile and veth pair — not a soak, not production proof, and not run on the bare host; an operator path outside the lifeline can still be locked out. After a local `auto_lift_secs` deadline, WardenCloud still reports the node `contained=true` because the agent has no command to ACK for a deadline-driven lift; local kernel state and traffic are restored, but the cloud flag stays stale until an operator sends `lift_containment` |
| Deep remote actions (`kill_process`, `freeze_cgroup`, `thaw_cgroup`, `quarantine_file`, `fetch_forensics`) | `PASS` live on Debian 13 (kill/quarantine/forensics/freezer round-trip); freezer kernel path `PASS` on five guests | On Debian 13, a real signed `kill_process` terminated a live process, `quarantine_file` moved a staged file, and `fetch_forensics` returned a snapshot with ACKs observed on WardenCloud. The signed `freeze_cgroup` command set `cgroup.freeze=1` on a real disposable cgroup v2 leaf and stalled its workload while WardenCloud recorded the ACK with the read-back summary; the signed `thaw_cgroup` command restored `0` and resumed the workload; a signed reserved `init.scope` target was ACKed `FAILED` with kernel state unchanged. `tests/freeze_thaw_privileged.rs` drove a real cgroup v2 freeze/thaw through `remote_control::set_cgroup_freeze` on all five guest kernels. Boundary: the live cloud tests execute the shipped executors and ACK path in the test process against the real WardenCloud server, not a long-running daemon deployment, and freezer interaction with the armed matrix and soak is unmeasured |
| Realtime SSE control plane and live WardenCloud delivery | SSE/commands `PASS` live on Debian 13; production delivery `NOT_RUN` | A live cross-process test against the local WardenCloud binary passed on Debian 13 (mTLS, TOFU Ed25519 pinning, persistent stream, commands and ACKs), but no authorized production endpoint, tenant, credential, or long-running stream soak exists. The agent opens an outbound stream only when `[cloud_control]` is enabled |
| Phase 2 posture upload and CIS audit | `PASS` live on Debian 13; deployment/soak `NOT_RUN` | The live cross-process test uploaded posture, computed CVE/drift and completed a `scan_posture` command round-trip on Debian 13. No qualified deployment, no CPU/IO cost soak, and no production endpoint has received posture uploads. Posture collection runs only when `[cloud_control]` is enabled |
| Bare-host row | `PASS` on Ubuntu 26.04.1, `7.0.0-15-generic` (57 PASS / 0 FAIL / 0 BLOCKED with host config isolated); raw host-config run 57 PASS / 1 FAIL (`selftest.exit`) preserved | The live host-config attempt failed only because the host's pre-existing `/etc/warden/warden.toml` is rejected by `--config-validate` (`enforce.guarded_files[0]` names `authorized_uid = 0` with `allow_root = false`, legacy schema); the clean-config execution ran `guest_row.sh` in a private mount namespace with `/etc/warden` masked and the host file was verified unchanged. Compatibility evidence for one host kernel, not production qualification (`PRQ_05` §1.2.1) |
| Full eight-hook BPF-LSM armed matrix | `PASS` on five guest kernels (74/74 each); `NOT_RUN` on the bare host | On all five guest kernels the rc.6 artifact passed `scripts/qualification/eight_hook_matrix.py` 74/74: each of the eight LSM hooks (`file_open`, `mmap_file`, `inode_unlink`, `inode_rename`, `inode_setattr`, `file_permission`, `file_mprotect`, and the optional `inode_rmdir`, reported as `unlink` by design) was individually exercised for shadow allow + medium finding, armed `-EPERM` + HIGH finding, authorised uid 65534 allow, unrelated control allow, and `SIGHUP` disarm allow + shadow finding; plus artifact SHA-256 identity, both config checks, loader hook attachment rows, `SIGHUP` reload arm=true/arm=false, and pre-opened `file_permission` fd content intactness. The bare-host row did not include this matrix. Not a soak or real-environment proof |
| Test-only SYN-cookie mirror is not kernel-path evidence | `compute_syn_cookie`/`verify_syn_cookie` are `#[cfg(test)]` mirrors, and the BPF `xdp_syn_cookie()` helper is unused while the shipped path calls `bpf_tcp_gen_syncookie()` | No claim that SYNPROXY cookie generation matches the kernel; the rc.2 object has no live SYNPROXY qualification. Removing the dead helper changes the BPF object and therefore remains open for rc.6 |
| No measured false-positive rate in real environments | Enforcement (armed guards and kill responders) is off by default and has not been exercised long enough to measure it | No production false-positive or availability claim; `enforce` stays lab-only until a soak measures it. This is why production remains `NOT QUALIFIED` |
| Full cgroup egress test matrix | `NOT_RUN` on current Release Candidate 6 object | What ran on rc.6: a live `ARMED` attach reporting `hooks 4/4`, armed TCP4 connect / UDP4 send / TCP6 connect `EPERM`, an armed denial counter, and an allowed non-blocked port, 14/14 on each of five kernels. Historical FINAL-02 object: four hooks attached and ARMED read-back; TCP4/UDP4/TCP6 denial and non-match allow passed. **rc.5 attached nothing at all** (`bpf_link_create` `EINVAL`), so its egress row is a failure, not evidence. Direct UDP6 datagram traffic, exhaustive reload/disarm and scope cases remain open |
| Armed kill responder matrix | `NOT_RUN` on current Release Candidate 6 object | What ran on rc.6 (9/9 per kernel, five kernels): an anchored uid-65534 victim survived an outside `SIGTERM`, the responder killed the sender through `pidfd_send_signal`, and an unprotected control victim still died. Historical FINAL-02 object: one throwaway takedown case passed with `action=killed`. PID reuse, exclusions, other `kill_*` flags, repeated events and disarm remain open |
| Default safety after an armed reload/reboot or disarm | `NOT_RUN` on current Release Candidate 6 object | The eight-hook matrix exercises guarded-file `SIGHUP` arm/disarm only. Egress reload to `ARMED`, post-arm reboot and egress/kill disarm were not exercised on the current object; the historical FINAL-02 VM observed egress SIGHUP reload to `ARMED` on a prior object. Current-object behavior requires requalification |
| Fresh disposable-VM snapshot | `PASS` (historical FINAL-02 snapshot) | The snapshot was created, reverted and verified for the FINAL-02 object. It is not a qualification result for the current Release Candidate 6 BPF object |
| E-09 live insert-refusal telemetry | `NOT_RUN` | Three regressions pass; no VM run forced an insert refusal, so `map_full` remains code-proven only |
| Rename-into-persistence staging-origin escalation | `PARTIAL` | The live `Kind::File` rename record carries only the destination ladder, so userspace cannot see the source directory. The live finding is `High`; the `Critical` staging-origin branch is reachable only from a caller that already knows the old path (e.g. direct classification), not from the kernel rename event |
| Additional kernels/distributions | `PARTIAL` | Seven kernels were exercised with release-candidate harness evidence on the **previous** rc.2 artifact (5.14 to 7.0, `PRQ_05` §2), five on the rc.1 object, five on the rc.3 object and five on the rc.6 artifact (5.14 to 6.12; including the eight-hook matrix on the five guests but not the bare host); other distributions and the bare-host eight-hook matrix remain `UNKNOWN` |
| Long-duration soak | `FAIL` / `NOT_RUN` | The 24 h run finished 2026-12-13 on Rocky Linux 10.3 under pre-registered criteria. 14 criteria passed, but `soak.cpu` averaged 18.45 % of one vCPU against a 15 % bound after excluding one impossible post-restart sample (−13,814.08 %) that made the raw analyzer print PASS. The original dmesg capture was empty; an intact ring-buffer recapture found no kernel warning. The rc.3 24 h soak is `NOT_RUN`; only a 6 h short soak (a deviation) ran. The rc.6 24 h soak is `NOT_RUN`; no soak has run on the rc.6 object. That short soak passed 15 of 16 criteria (including `soak.cpu` at 14.28 %) and **FAILED `soak.ring_drops`**: 329 events were lost in the first start's attach window with the shipped 256 KiB ring. See `PRQ_07` §3.2. One kernel, one host, one synthetic sink: not production qualification |
| Startup event loss with the default 256 KiB ring | `FAIL` (observed in the rc.3 short soak) | With ~300 records/s and a ~7.6 s attach/setup window before the first drain, the 256 KiB events ring overflowed and lost 329 events (about 11 % of the first window). Steady state lost none, and the planned restart's ~5.4 s attach window lost none. A post-run supplementary probe with `ring_size_kib = 4096` lost none in the same window. The rc.4/rc.5/rc.6 object bakes the 4 MiB ring as the default (`ring_size_kib = 4096`) and counts every reservation failure; the rc.6 five-guest rows exercised the object but no soak has run on it, so the loss-free claim remains `NOT_RUN` for it |
| Real SENTINEL integration | `BLOCKED` / `NOT_RUN` | No authorized endpoint, tenant, credential, CA, egress permission or test-data permission; none invented |
| Clean-host install/service/reload/deadman | `NOT_RUN` | Installer CLI tests and historical reports only |
| Hosted CI on public `main` | `PASS` (latest observed push `7314184`, 2026-12-05) | Four workflow runs completed successfully; hosted CI is unprivileged and does not prove live kernel enforcement or privileged qualification |
| `cargo deny` policy gate | `PASS` (hosted `warden-ci` dependency-audit and license-policy job at `7314184`) | The workflow runs `cargo deny check licenses bans`; this does not resolve the separately documented native-library `NOASSERTION` inventory/legal review |
| GitHub Private Vulnerability Reporting enabled | `PASS` (API-verified 2026-12-02) | Enablement is verified; maintainer notification monitoring and one harmless end-to-end report remain `NOT_TESTED` and are release gates |

## 3. Historical FINAL-02 hardening register (current dispositions not re-audited)

The entries below preserve the FINAL-02 risk register. Subsequent release-candidate source changes may have altered individual dispositions; this section does not assert that every item remains open or has been fixed. Re-audit each item against current source and tests before changing its status.

| ID | Severity | Summary |
|---|---|---|
| R-06 | High, conditional | `Config::load()` does not enforce the validator's mode/symlink checks |
| R-07 | Medium | Spool open and permission repair can follow symlinks |
| R-08 | Medium | Predictable `<spool>.tmp` without `O_EXCL` |
| R-09 | Medium, conditional | `kill(2)` fallback TOCTOU when pidfd is unavailable |
| R-10 | Medium | Raw control characters can reach bridge request headers |
| R-11 | Medium, bounded | Inode-key guard lags atomic file replacement until refresh |
| R-12 | Low | DNS resolution has no deadline |
| R-13 | Low | `RLIMIT_MEMLOCK` failure only debug-logged |
| R-14 | Low | Ring-loss ratio is not reset after a clean/unreadable tick |
| R-15 | Low | Ring-drop counter measures reserve failures only, not end-to-end loss |
| E-02 / E-03 | Documented | Remaining eBPF risk-register items, including partial LSM attach behavior |
| E-04 / E-05 / E-06 / E-07 / E-08 | Documented | Return-convention prose inversion in docs, UDP per-operation accounting, IPv6 socket-path accounting, reserve-only drop counter, internal kprobe limits |
| E-09 | Fixed in code, live insert refusal `NOT_RUN` | `WARDEN_EGRESS_MAP_FULL` was never written; now counted once per refused insert with three regressions. The VM run exercised armed egress denial but did not force a refused insert, so no live `map_full` observation exists |

## 4. Explicit non-claims

WARDEN does **not** claim:

- production qualification or certification of any kind;
- production-grade, multi-kernel or full-matrix verified live denial; only
  representative lab cases on one Debian 13 kernel are proven;
- host-wide firewall or filesystem lockdown;
- real SENTINEL delivery or backend acceptance;
- zero vulnerabilities, zero event loss, or a defined performance envelope;
- protection against an unrestricted local root attacker;
- that `SKIP`, `NOT_RUN` or `UNKNOWN` is a pass;
- that a fresh private repository, reporting channel or CI run already exists.

## 5. Review rule

Whenever a gate above changes, update `WARDEN_FINAL_PRODUCTION_QUALIFICATION.md`,
`WARDEN_FINAL_RELEASE_DECISION.md`, `PRQ_FINAL_EVIDENCE_INDEX.md` and the public
release readiness record in the same change. A single document must not move a
status without its evidence.

## Wire Tap Payload Privacy Contract (WZ-14)

- Optional `cgroup_skb` Wire Tap is **disabled by default** (`dpi.wire_tap_enabled = false`).
- When explicitly enabled by the operator, the eBPF sensor copies at most `WARDEN_WIRE_MAX_PAYLOAD = 1024` bytes of initial packet payload (bounded to DNS headers/questions/answers, TLS ClientHello SNI/JA4, and QUIC Initial headers) into the ring buffer for local in-memory parsing.
- Raw packet payloads are **never** persisted to disk or forwarded verbatim to Warden Cloud; only derived metadata (queried domain, SNI, JA4 fingerprint, QUIC version/ALPN) is surfaced in telemetry. Operators deploying in regulated environments must still account for transient 1,024-byte in-memory inspection in their data-governance contract.

## TLS Server Certificate Inspection (`Detector::inspect_cert_metadata`, W8-L17)

- `Detector::inspect_cert_metadata` and `dpi_meta::parse_cert_metadata` are implemented and unit-tested as library-level primitives for evaluating TLS server certificates (self-signed, weak keys, expired/throwaway validity, default C2 CNs, and SNI-vs-SAN mismatches).
- **Current runtime status**: **Unwired** in the live `wire_tap` capture path. The current passive wire tap extracts outbound TLS `ClientHello` headers (SNI, ALPN, JA4) and DNS queries/responses (up to 1,024 bytes per frame since `0.1.0-rc.2`), and does not yet reassemble inbound server-side TLS `Certificate` handshake records across TCP segments.
- Operators should treat server-side TLS certificate anomaly detection as planned/library-only until inbound TLS handshake reassembly is enabled.

## `lsm/inode_rmdir` Guard (`warden_guard_inode_rmdir`, W8-L01 / V9-M04)

- Since `0.1.0-rc.2` (`warden_v9.1`), `bpf/warden.bpf.o` carries `SEC("lsm/inode_rmdir") warden_guard_inode_rmdir` and attaches it via `OPTIONAL_LSM_PROGRAMS` on supporting kernels. The rc.2 published object had 54 entries; the rc.3 object has 63 entries (51 logical hooks + 3 cross-kernel ABI variants + 9 `fentry` fast-path trampolines).

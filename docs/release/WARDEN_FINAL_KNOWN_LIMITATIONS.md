# WARDEN — Beta 2 Authoritative Known Limitations

This is the consolidated public limitation record for WARDEN `v0.1.0-beta.2`.
It preserves the narrow proof boundaries from the FINAL-02 qualification work;
subsequent source and CI changes do not promote an untested kernel, enforcement
path, or integration to `PASS`. Only explicitly evidenced cases may be claimed.
Historical Alpha/PRQ records remain historical and do not override this Beta 2 status.

Current Beta 2 BPF object identity: `ef3ca2a7f33a018fec338203711b9a8aadede6af166c402be76c28d392f8f608` (from `bpf/.built-from`). The armed VM results below were recorded against the earlier FINAL-02 object. Because the BPF source/object changed afterward, those results are historical and do not qualify the current Beta 2 object; current-object privileged requalification remains `NOT_RUN`.

## 1. Mandatory capability limits

| Limitation | Why it matters | Claim boundary |
|---|---|---|
| IPv6 volume accounting is socket-path based, not wire traffic | BPF hooks observe socket operations, not every packet on the wire | No IPv6 bandwidth/packet-capture equivalence claim |
| C2 cadence is not malice detection | Periodic reporting shows activity/risk indicators, not intent | No \"malware detected\" claim from cadence alone |
| Egress DENY is scoped to the attached cgroup | It is not a host firewall and does not cover all processes | No host-wide containment claim |
| Guarded files require explicit policy | Only paths in the configured guard set are protected | No whole-filesystem immutability claim |
| A temporary observer is not every installation | Coverage depends on runtime attachment and configuration | No coverage claim for unattached or unconfigured hosts |
| Local collector self-test is not real backend delivery | `SELFTEST PASS` proves only the local contract, not a live SENTINEL endpoint | No integration or delivery claim |

## 2. Current-candidate proof gaps

| Item | Status | Boundary |
|---|---|---|
| Full seven-hook BPF-LSM armed matrix | `NOT_RUN` on current Beta 2 object | Historical FINAL-02 object: one pre-opened-fd case returned `-EPERM` (`read`/`write`/`ftruncate`/`fchmod`, two programs attached). The current Beta 2 object has not been re-qualified; other hooks, allowed-action, event, unrelated-denial, reload and disarm cases remain open |
| Full cgroup egress test matrix | `NOT_RUN` on current Beta 2 object | Historical FINAL-02 object: four hooks attached and ARMED read-back; TCP4/UDP4/TCP6 denial and non-match allow passed. The current Beta 2 object has not been re-qualified; direct UDP6 datagram traffic, exhaustive reload/disarm and scope cases remain open |
| Armed kill responder matrix | `NOT_RUN` on current Beta 2 object | Historical FINAL-02 object: one throwaway takedown case passed with `pidfd_send_signal` and `action=killed`. The current Beta 2 object has not been re-qualified; PID reuse, exclusions, other `kill_*` flags, repeated events and disarm remain open |
| Default safety after an armed reload/reboot or disarm | `NOT_RUN` on current Beta 2 object | The historical FINAL-02 VM observed egress SIGHUP reload to `ARMED`; post-arm reboot and disarm were not exercised. Current-object behavior requires requalification |
| Fresh disposable-VM snapshot | `PASS` (historical FINAL-02 snapshot) | The snapshot was created, reverted and verified for the FINAL-02 object. It is not a qualification result for the current Beta 2 BPF object |
| E-09 live insert-refusal telemetry | `NOT_RUN` | Three regressions pass; no VM run forced an insert refusal, so `map_full` remains code-proven only |
| Additional kernels/distributions | `UNKNOWN` | Only historical Debian 13 / `6.12.107+deb13-amd64` is lab-validated for the old object |
| Long-duration soak | `UNKNOWN` | No 24-hour or 48–72-hour test; bounded 60 s historical workload only |
| Real SENTINEL integration | `BLOCKED` / `NOT_RUN` | No authorized endpoint, tenant, credential, CA, egress permission or test-data permission; none invented |
| Clean-host install/service/reload/deadman | `NOT_RUN` | Installer CLI tests and historical reports only |
| Hosted CI on public `main` | `PASS` (latest observed push `7314184`, 2026-12-05) | Four workflow runs completed successfully; hosted CI is unprivileged and does not prove live kernel enforcement or privileged qualification |
| `cargo deny` policy gate | `PASS` (hosted `warden-ci` dependency-audit and license-policy job at `7314184`) | The workflow runs `cargo deny check licenses bans`; this does not resolve the separately documented native-library `NOASSERTION` inventory/legal review |
| GitHub Private Vulnerability Reporting enabled | `PASS` (API-verified 2026-12-02) | Enablement is verified; maintainer notification monitoring and one harmless end-to-end report remain `NOT_TESTED` and are release gates |

## 3. Historical FINAL-02 hardening register (current dispositions not re-audited)

The entries below preserve the FINAL-02 risk register. Subsequent Beta 2 source changes may have altered individual dispositions; this section does not assert that every item remains open or has been fixed. Re-audit each item against current source and tests before changing its status.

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

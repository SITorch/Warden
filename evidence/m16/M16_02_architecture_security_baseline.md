# WARDEN MISSION 16 — architecture and security baseline

Scope: read-only inspection of the current tree before M16 edits. Historical M15
evidence remains authoritative for the VM run of 2026-11-23.

## Actual data flow

Observed implementation (not every event visits every stage):

`kernel probes / LSM hooks / cgroup hooks → eBPF maps + ring buffer → aya loader + Rust event loop → decode/normalize → Detector::judge + C2 statistics → policy posture / responders → journal telemetry + persistent spool → Deliverer bridge → SENTINEL API`

Additional paths that do **not** use the ring:
- `net_snap` periodically reads `/proc/net/*` (unprivileged pull path).
- `net_vol` reads six per-cgroup cumulative BPF maps (fexit programs).
- `--health` reads `/proc` of the running agent; it opens no map.
- `--doctor` reads procfs/sysfs and raw BTF; it loads nothing.
- `enforce`/`egress` are in-kernel policy layers whose default is shadow/off.

## Component map

| Component | Responsibility | Input → output | Privilege | Failure behavior | Health visibility | Boundary / verification |
|---|---|---|---|---|---|---|
| Agent (`main.rs`) | startup, SIGHUP reload, signal shutdown, loop | config + ring → findings | root/CAP_BPF+PERFMON+PTRACE | refuses start on perf gate; reload keeps old config on error | `--health`, journal | M15 source/gate; live one VM |
| Rust runtime | decode, enrich, judge, threads | raw events → decisions | same process | ring drop counters, per-sensor counters | doctor/health lines | unit tests 707 |
| eBPF programs | six hooks + security kprobes/tracepoints | kernel args → ring/maps | kernel | verifier/attach errors are explicit | doctor target states | M15 live verifier/attach |
| BPF-LSM guard | optional in-kernel denial of guarded file operations | policy map → allow/deny | kernel LSM | shadow default; contradictory config refused | check/doctor | source + tests, no live denial test in M16 baseline |
| BTF compat | raw BTF prototype preflight | `/sys/kernel/btf/vmlinux` → COMPATIBLE/INCOMPATIBLE/UNKNOWN | unprivileged read | unknown is never pass | doctor line | M15 VM FIXED result |
| Sensors | exec/network/file/module/mount/etc. | kernel state → events | kernel+agent | each has drop/invocation counters | doctor/coverage matrix | M15 six-hook evidence |
| Event collection | ring buffer + drop counters | BPF ring → `RawEvent` | agent | lossy by design, counted | journal counters | ABI tests |
| Normalization | `/proc` enrichment, identity resolution | raw fields → actor identity | agent | unknown/incomplete identity states | detail.reason | parser property tests |
| Network telemetry | CONNECT/FLOW/verdict + snapshot + volume | socket events, /proc/net, maps | agent | app-cgroup empty ⇒ egress/listen judged OFF | check/coverage lines | M15 IPv6 caveat retained |
| Detection | rules + bounded C2 cadence | events → findings | agent | confidence-bearing, never proof | journal | C2 unit tests |
| Policy | observe/enforce posture | config + finding → posture | agent | unknown policy never arms response | check line | policy tests |
| Response | only individually opted responders | finding → log/kill/deny | agent/kernel | observe default; anchored identity gate | journal | source + ABI tests |
| Persistent spool | JSONL spool + dead letter | envelope → disk | agent | append/replay, 0600 dead letter | bridge check | deliver tests |
| Health/diagnostics | check/doctor/health/explain | files/proc → statuses | unprivileged | UNVERIFIED where map/journal needed | JSON for health | M15 report |
| SENTINEL bridge | auth, TLS, batch, clock lineage, retry | spool → HTTP API | agent + secret | whole-batch rejection, quarantine | bridge tests/doctor | live platform UNKNOWN |
| Config/install | TOML + Makefile + systemd | operator input → deployed service | root install | safe defaults, config survives uninstall | check/install smoke | CI install/uninstall test |
| systemd integration | unit limits/capabilities/restart | unit → process | systemd | `ExecStartPre=--check`, restart policy | installed unit | CI structural test |

## Baseline findings that M16 must address

1. No version field in `Config`; migration and drift have no declared state anchor.
2. No named profiles or capability-aware profile generation in the binary.
3. `--check` is a strong validator but is not exposed as a dedicated config operation with
   machine-readable output; `--explain` is an event dry run, not a config change plan.
4. No config baseline/rollback/drift commands exist.
5. Installer is idempotent at the file-copy level (keeps existing config) but has no guided
   profile flow, preview, or installation self-test command.
6. CI's Warden job runs clippy with `-D warnings`; current rustc 1.95 reveals five
   pre-existing clippy errors (evidence `M16_01_baseline_clippy.txt`).
7. Live SENTINEL platform, additional kernels, and authorised soak window remain external
   prerequisites; M16 must not manufacture results for them.

No undocumented dual configuration system, health system, or telemetry system was found.

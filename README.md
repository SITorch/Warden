<p align="left">
  <a href="https://github.com/SITorch/Warden">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="docs/assets/brand/warden-readme-dark.svg" />
      <source media="(prefers-color-scheme: light)" srcset="docs/assets/brand/warden-readme-light.svg" />
      <img alt="WARDEN" src="docs/assets/brand/warden-readme-fallback.svg" height="58" />
    </picture>
  </a>
</p>

[![GitHub](https://img.shields.io/badge/GitHub-SITorch%2FWarden-181717?logo=github)](https://github.com/SITorch/Warden)
[![Language](https://img.shields.io/badge/Rust-eBPF-orange)](https://github.com/SITorch/Warden)
[![License](https://img.shields.io/badge/License-GPL--2.0--only-blue)](LICENSE)

---

**Linux Host Security, Built for Deeper Visibility.**

WARDEN is an open-source Linux host security agent built with **Rust and CO-RE eBPF**. Its embedded ELF object contains **54 program entries**: 51 programs representing the logical sensors and hooks documented below, plus three cross-kernel ABI compatibility variants (`warden_guard_inode_setattr_legacy`, `warden_vol_udp_in_legacy`, and `warden_vol_udp6_in_legacy`). WARDEN collects selected host-level telemetry across process execution, privilege changes, persistence, file integrity, taint lineage, and network behavior. Sensor availability depends on kernel support and runtime configuration; optional enforcement hooks are not attached by default.

> [!IMPORTANT]
> **EXPERIMENTAL RELEASE CANDIDATE 2 — NOT PRODUCTION QUALIFIED**
>
> Current source candidate: **`v0.1.0-rc.2`**; publication status is recorded in
> [`docs/release/RELEASE_LEDGER.md`](docs/release/RELEASE_LEDGER.md).
> WARDEN is an observe-first Linux host security agent. The five-kernel
> compatibility result was produced against the previous `v0.1.0-rc.1` object
> and is release-candidate evidence only; it does not qualify every sensor,
> armed enforcement path, or the current `v0.1.0-rc.2` object. Soak testing and
> production qualification remain open. WARDEN is not a production-ready
> EDR/XDR replacement. Review the
> [Release Candidate 2 release notes](docs/release/WARDEN_ALPHA_RELEASE_NOTES.md) and
> [authoritative known limitations](docs/release/WARDEN_FINAL_KNOWN_LIMITATIONS.md)
> before evaluating it. The legacy release-notes filename is retained for
> historical link compatibility.

<p align="center">
  <img src="docs/assets/warden-architecture.jpg" alt="WARDEN architecture diagram showing Linux CO-RE eBPF kernel sensors feeding the Rust agent, host and container-related telemetry, and optional Cloud, SIEM, and metrics integration paths." width="100%" />
</p>
<p align="center">
  <sub>Conceptual architecture: the diagram is not a claim that every sensor is attached or every external integration is production-qualified. See the capability reference and release limitations for the exact boundaries.</sub>
</p>

## Explore WARDEN

- **[Understand its capabilities](#what-warden-focuses-on)** — a concise overview of the areas WARDEN currently observes.
- **[Quick start](#quick-start)** — build the agent and run read-only preflight checks without installing or starting a service.
- **[Contribute](CONTRIBUTING.md)** — help improve code, tests, documentation, and compatibility.
- **[Review the architecture](README_TECHNICAL_REFERENCE.md#layout)** — inspect the implementation and component map.
- **[Read the security boundaries](SECURITY.md)** — understand responsible reporting and security limitations.
- **[Discuss evaluation or collaboration](#evaluation-and-collaboration)** — use the project’s public GitHub channels.

## Quick start

This source-build path ends with read-only checks. It does **not** install a system service, start the agent, load or attach eBPF programs, or enable response/enforcement.

**Prerequisites:** Rust/Cargo 1.88 or newer, GNU Make, Clang with a BPF target, and OpenSSL 3 development libraries. `bpftool` is needed only when regenerating `bpf/vmlinux.h`. The resulting agent dynamically links to the host OpenSSL 3 libraries; it is not a fully static binary. See the [complete build reference](README_TECHNICAL_REFERENCE.md#build) for platform details.

```sh
git clone https://github.com/SITorch/Warden.git
cd Warden
make
make check
./target/release/warden --version
./target/release/warden --doctor
```

- `make` builds the CO-RE object and Rust agent.
- `make check` validates the checked-in configuration and toolchain wiring without loading BPF programs or requiring kernel privileges.
- `--doctor` reports host capability presence; it does **not** prove that sensors attached or are collecting events.

To run the standard test suite after building, use `make test`. Tests that require privileged kernel access are separately gated; a skipped or unexecuted privileged case is not a pass and the suite is not a substitute for live qualification.

For any live evaluation, use an isolated, disposable VM with recovery access. Read the [Release Candidate 2 release notes](docs/release/WARDEN_ALPHA_RELEASE_NOTES.md), [authoritative known limitations](docs/release/WARDEN_FINAL_KNOWN_LIMITATIONS.md), [public live runbook](docs/release/WARDEN_PUBLIC_LIVE_RUNBOOK.md), and [operator handoff](docs/release/WARDEN_FINAL_OPERATOR_HANDOFF.md) first. Do not enable response or enforcement on a production host.

## What WARDEN focuses on

WARDEN is designed around host-level visibility and detection. Its current source includes work in these areas:

| Area | Focus |
|---|---|
| Process activity | Process execution and selected interactions with protected processes |
| Privilege activity | Credential and privilege changes |
| Network behavior | Connection attempts, listeners, and selected network telemetry |
| Persistence | Writes to selected persistence-related locations |
| Host integrity | Selected file operations and tampering signals |
| Kernel activity | Kernel module and eBPF program loading |
| Container-related activity | Selected mount events and host/container boundaries |

This is an overview, not a promise of complete coverage. Individual sensors have different validation levels and limitations. See the [detailed capability reference](README_TECHNICAL_REFERENCE.md#capability-status) and [security coverage documentation](docs/security/).


<details>
<summary><strong>Advanced: kernel sensor inventory and capability boundaries</strong></summary>

The table below documents the 51 logical programs. The embedded ELF object contains 54 program entries because it also includes three cross-kernel ABI compatibility variants: `warden_guard_inode_setattr_legacy`, `warden_vol_udp_in_legacy`, and `warden_vol_udp6_in_legacy`. These variants preserve compatibility across kernel ABI differences; they are not three additional logical sensors. This inventory is intentionally kept separate from the introductory overview; the linked [technical reference](README_TECHNICAL_REFERENCE.md#what-it-detects-today) explains each program behavior and limitation.

| eBPF program | Output / finding |
|---|---|
| `tp/sched/sched_process_exec` | `endpoint:process_creation` |
| `kprobe/wake_up_new_task` | Real-time parent-to-child process lifecycle edge (TGID-leader filtered, excludes `CLONE_THREAD` worker threads) |
| `tp/sched/sched_process_exit` | Thread-group-leader exit marker (internal lifecycle state) |
| `tp/io_uring/io_uring_create` | `endpoint:bpf_load` (unexpected io_uring ring creation, `T1014`/`T1106`; common runtimes are cleared only by a verified executable, not by `comm`) |
| `kprobe/security_file_mprotect` | `endpoint:process_creation` (anonymous `PROT_EXEC` / `W^X` guard, `T1055`/`T1620`) |
| `kprobe/security_mmap_file` | `endpoint:process_creation` (anonymous `mmap(PROT_WRITE\|PROT_EXEC)` staging guard, `T1055`/`T1620`) |
| `kprobe/security_task_kill` | `endpoint:self_tamper` |
| `kprobe/security_ptrace_access_check` | `endpoint:self_tamper` |
| `kprobe/security_socket_connect` | `endpoint:network_connect` |
| `kprobe/security_socket_listen` | `endpoint:listen` |
| `kprobe/__inet_stream_connect` | Feeds the connect-outcome pair; emits no record by itself |
| `kretprobe/__inet_stream_connect` | Egress-verdict journal record; no `endpoint:*` finding |
| `kprobe/inet_accept` | Feeds the accepted-flow pair; emits no record by itself |
| `kretprobe/inet_accept` | Accepted-flow journal record; no `endpoint:*` finding |
| `fexit/tcp_sendmsg` | Periodic network-volume journal record |
| `fexit/tcp_cleanup_rbuf` | Periodic network-volume journal record |
| `fexit/udp_sendmsg` | Periodic network-volume journal record |
| `fexit/udp_recvmsg` | Periodic network-volume journal record |
| `fexit/udpv6_sendmsg` | Periodic network-volume journal record |
| `fexit/udpv6_recvmsg` | Periodic network-volume journal record |
| `cgroup/connect4` | Optional egress gate; journal and kernel statistics, no `endpoint:*` finding |
| `cgroup/connect6` | Optional egress gate; journal and kernel statistics, no `endpoint:*` finding |
| `cgroup/sendmsg4` | Optional egress gate; journal and kernel statistics, no `endpoint:*` finding |
| `cgroup/sendmsg6` | Optional egress gate; journal and kernel statistics, no `endpoint:*` finding |
| `cgroup_skb/egress` | Optional packet cutoff on established connections (`LPM_TRIE` CIDR + exact policy; double-gated by `arm = true` and `pkt_arm = true`) + outbound DNS/TLS/QUIC wire-header tap |
| `cgroup_skb/ingress` | Optional inbound DNS response capture (`wire_meta_ring`) with `socket_cookie` process correlation and TTL-scoped DNS-pinned egress |
| `xdp` | Optional line-rate XDP ingress shield (`warden_xdp_shield`, **disabled by default** via `[xdp] enabled = false` / `CFG_XDP_MODE = 0`): anti-lockout LPM allowlist, monotonic-TTL IPv4/IPv6 CIDR shun, LRU per-IP flood rate limiter, and dual-generation stateless IPv4 TCP SYNPROXY (`XDP_TX`) |
| `kprobe/commit_creds` | `endpoint:privilege_change` |
| `kprobe/security_task_fix_setuid` | `endpoint:privilege_change` (`set*id` LSM check entry — `WARDEN_CRED_ATTEMPT`) |
| `kretprobe/security_task_fix_setuid` | `endpoint:privilege_change` (`set*id` LSM check verdict — `WARDEN_CRED_ATTEMPT`) |
| `kprobe/security_task_fix_setgid` | `endpoint:privilege_change` (`setgid` LSM check entry — `WARDEN_CRED_ATTEMPT`) |
| `kretprobe/security_task_fix_setgid` | `endpoint:privilege_change` (`setgid` LSM check verdict — `WARDEN_CRED_ATTEMPT`) |
| `kprobe/security_task_fix_setgroups` | `endpoint:privilege_change` (`setgroups` LSM check entry — `WARDEN_CRED_ATTEMPT`) |
| `kretprobe/security_task_fix_setgroups` | `endpoint:privilege_change` (`setgroups` LSM check verdict — `WARDEN_CRED_ATTEMPT`) |
| `tp/module/module_load` | `endpoint:module_load` |
| `kprobe/security_bpf` | `endpoint:bpf_load` |
| `kprobe/security_sb_mount` | `endpoint:mount` |
| `kprobe/security_move_mount` | `endpoint:mount` (Linux 5.2+ `open_tree`/`move_mount` new mount API) |
| `kprobe/security_inode_create` | `endpoint:new_service` |
| `kprobe/security_inode_link` | `endpoint:new_service` |
| `kprobe/security_inode_symlink` | `endpoint:new_service` |
| `kprobe/security_inode_rename` | `endpoint:file_tamper` |
| `kprobe/security_inode_unlink` | `endpoint:file_tamper` |
| `lsm/file_open` | `endpoint:access_denied` |
| `lsm/file_permission` | `endpoint:access_denied` |
| `lsm/mmap_file` | `endpoint:access_denied` (guarded file-backed mappings) |
| `lsm/file_mprotect` | `endpoint:access_denied` (`mprotect()` privilege escalation on guarded mappings) |
| `lsm/inode_unlink` | `endpoint:access_denied` |
| `lsm/inode_rename` | `endpoint:access_denied` |
| `lsm/inode_setattr` | `endpoint:access_denied` |
| `lsm/inode_rmdir` | `endpoint:access_denied` (optional LSM guard protecting guarded directories from removal) |

**Important egress boundary:** WARDEN includes optional egress blocking hooks, but they are **disabled by default**. They attach only when `[egress] enabled = true` names an **isolated cgroup**. With `arm = false`, they operate in shadow mode and count what they would deny. Traffic is denied only when `arm = true` and an exact rule matches. Do not interpret the presence of these programs as an always-on network blocker.

Not every sensor produces an `endpoint:*` finding: some feed paired sensors, and others produce journal or statistics output only. The detailed technical reference describes these distinctions and the validation boundaries.

</details>

## How it is built

- **Rust userspace agent** for event processing, enrichment, detection, configuration, and reporting.
- **eBPF instrumentation** for selected kernel-level telemetry.
- **Observe-first approach** with response and enforcement features disabled or opt-in by default, subject to their individual configuration and limitations.

WARDEN is a standalone Linux **Agent**. The public repository contains the
Agent only; WARDEN Cloud is a separate proprietary product (`WardenCloud`, the
control-plane/console) and is not included in this source tree. The Agent
contains an integrated WARDEN Cloud client
for host-finding ingestion, dead-man's-switch heartbeats, signed policy/IoC synchronization, and a narrowly allowlisted set of
defensive commands over the configured bridge transport. **Live WARDEN Cloud delivery is
not production-qualified in this release candidate.** Keep external integrations
disabled unless you are conducting an explicitly authorized, isolated
integration test. Cloud deployment and availability will be communicated
separately.

## Get involved

WARDEN benefits from careful review and practical feedback. Contributions are welcome in areas such as:

- Rust and eBPF implementation
- Linux kernel compatibility and testing
- Detection quality and false-positive analysis
- Documentation, reproducible testing, and deployment ergonomics

Start with **[CONTRIBUTING.md](CONTRIBUTING.md)**. For focused technical feedback or proposed improvements, use [GitHub Issues](https://github.com/SITorch/Warden/issues). Please include the relevant kernel version, environment, reproduction steps, and logs with sensitive information removed.

## Evaluation and collaboration

If you are evaluating WARDEN for research, testing, or a potential future integration, open a GitHub Discussion or Issue with your use case and technical requirements.

The public WARDEN repository contains the GPL-2.0-only Agent; it does not contain the proprietary WARDEN Cloud service. Cloud availability, deployment status, commercial terms, and support commitments are separate from this repository and must not be inferred from the Agent source. The Release Candidate 2 Agent remains experimental and is not production-qualified.

See [SUPPORT.md](SUPPORT.md) for the current support boundaries.

## Project status and security

- **Release stage:** Experimental Release Candidate 2 (`v0.1.0-rc.2`), published only as a GitHub pre-release with unsigned packages; not a production release
- **Production qualification:** Not achieved
- **Kernel compatibility evidence:** One unchanged RC.1 artifact completed the five-kernel compatibility harness: **80 checks, 78 PASS, 0 FAIL, 2 SKIP**. Both skips are the `io_uring` environment/sensor checks on Rocky Linux 9.9 because the kernel sets `io_uring_disabled=2`; a SKIP is not a PASS. That evidence belongs to the previous RC.1 object; the current RC.2 object has not been run. See the [PRQ_05 kernel compatibility matrix](docs/release/PRQ_05_KERNEL_COMPATIBILITY_MATRIX.md) for per-kernel results and artifact identity.
- **Qualification boundary:** This is release-candidate compatibility evidence, not a full armed-enforcement matrix, a soak result, complete sensor-coverage proof, or production qualification. See the [authoritative known limitations](docs/release/WARDEN_FINAL_KNOWN_LIMITATIONS.md).
- **License:** GPL-2.0-only

For vulnerability reporting and the project's security policy, see [SECURITY.md](SECURITY.md). For operational limitations, see the [known limitations](docs/release/WARDEN_FINAL_KNOWN_LIMITATIONS.md).

---

**WARDEN** — open-source Linux host security research and engineering.

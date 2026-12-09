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

WARDEN is an open-source Linux host security agent built with **Rust and CO-RE eBPF** (48 embedded kernel programs). It collects host-level telemetry and analyzes activity across process execution, privileges, persistence, file integrity, taint lineage, and network behavior.

> [!IMPORTANT]
> **EXPERIMENTAL RELEASE CANDIDATE 1 — NOT PRODUCTION QUALIFIED**
>
> Current pre-release: [`v0.1.0-rc.1`](https://github.com/SITorch/Warden/releases/tag/v0.1.0-rc.1),
> published as a GitHub pre-release with a Linux binary, `SHA256SUMS` and an
> SPDX SBOM. WARDEN is an observe-first
> Linux host security agent; kernel compatibility and enforcement qualification
> remain limited. It is not a production-ready EDR/XDR replacement. Review the
> [Release Candidate 1 release notes](docs/release/WARDEN_ALPHA_RELEASE_NOTES.md) and
> [authoritative known limitations](docs/release/WARDEN_FINAL_KNOWN_LIMITATIONS.md)
> before evaluating it. The legacy release-notes filename is retained for
> historical link compatibility.

<p align="center">
  <img src="docs/assets/warden-architecture.jpg" alt="WARDEN Architecture" width="100%" />
</p>

## Explore WARDEN

- **[Understand its capabilities](#what-warden-focuses-on)** — a concise overview of the areas WARDEN currently observes.
- **[Build and evaluate](#getting-started)** — start with the documented build and validation workflow.
- **[Contribute](CONTRIBUTING.md)** — help improve code, tests, documentation, and compatibility.
- **[Review the architecture](README_TECHNICAL_REFERENCE.md#layout)** — inspect the implementation and component map.
- **[Read the security boundaries](SECURITY.md)** — understand responsible reporting and security limitations.
- **[Discuss evaluation or collaboration](#evaluation-and-collaboration)** — use the project’s public GitHub channels.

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

The following inventory names the 48 programs in the embedded eBPF object. It is intentionally kept separate from the introductory overview; the linked [technical reference](README_TECHNICAL_REFERENCE.md#what-it-detects-today) explains their behavior and limitations in detail.

| eBPF program | Output / finding |
|---|---|
| `tp/sched/sched_process_exec` | `endpoint:process_creation` |
| `tp/sched/sched_process_fork` | Real-time parent-to-child process lifecycle edge (internal lineage state) |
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
| `kprobe/security_inode_rename` | `endpoint:file_tamper` |
| `kprobe/security_inode_unlink` | `endpoint:file_tamper` |
| `lsm/file_open` | `endpoint:access_denied` |
| `lsm/file_permission` | `endpoint:access_denied` |
| `lsm/mmap_file` | `endpoint:access_denied` (guarded file-backed mappings) |
| `lsm/file_mprotect` | `endpoint:access_denied` (`mprotect()` privilege escalation on guarded mappings) |
| `lsm/inode_unlink` | `endpoint:access_denied` |
| `lsm/inode_rename` | `endpoint:access_denied` |
| `lsm/inode_setattr` | `endpoint:access_denied` |

**Important egress boundary:** WARDEN includes optional egress blocking hooks, but they are **disabled by default**. They attach only when `[egress] enabled = true` names an **isolated cgroup**. With `arm = false`, they operate in shadow mode and count what they would deny. Traffic is denied only when `arm = true` and an exact rule matches. Do not interpret the presence of these programs as an always-on network blocker.

Not every sensor produces an `endpoint:*` finding: some feed paired sensors, and others produce journal or statistics output only. The detailed technical reference describes these distinctions and the validation boundaries.

</details>

## How it is built

- **Rust userspace agent** for event processing, enrichment, detection, configuration, and reporting.
- **eBPF instrumentation** for selected kernel-level telemetry.
- **Observe-first approach** with response and enforcement features disabled or opt-in by default, subject to their individual configuration and limitations.

WARDEN is a standalone Linux **Agent**. The public repository contains the
Agent only; WARDEN Cloud is a separate proprietary product and is not included
in this source tree. The Agent contains an optional WARDEN Cloud control-plane
client for signed policy/IoC synchronization and a narrowly allowlisted set of
defensive commands, as well as a separate SENTINEL-compatible
event-delivery interface; both use the configured bridge transport. **Neither live WARDEN Cloud nor SENTINEL delivery is
production-qualified in this release candidate.** Keep external integrations
disabled unless you are conducting an explicitly authorized, isolated
integration test. Cloud deployment and availability will be communicated
separately.

## Getting started

WARDEN is intended for Linux environments. Before building or running it, review the platform requirements and operational boundaries in the documentation.

1. Read the [Release Candidate 1 release notes](docs/release/WARDEN_ALPHA_RELEASE_NOTES.md).
2. Review the [known limitations](docs/release/WARDEN_FINAL_KNOWN_LIMITATIONS.md).
3. Follow the build and run instructions in the [technical reference](README_TECHNICAL_REFERENCE.md).
4. Use an isolated, disposable lab environment for evaluation. Do not enable response or enforcement on a production host.

The detailed reference preserves the previous README’s build, run, configuration, sensor, and operational material: **[WARDEN technical reference](README_TECHNICAL_REFERENCE.md)**.

## Get involved

WARDEN benefits from careful review and practical feedback. Contributions are welcome in areas such as:

- Rust and eBPF implementation
- Linux kernel compatibility and testing
- Detection quality and false-positive analysis
- Documentation, reproducible testing, and deployment ergonomics

Start with **[CONTRIBUTING.md](CONTRIBUTING.md)**. For focused technical feedback or proposed improvements, use [GitHub Issues](https://github.com/SITorch/Warden/issues). Please include the relevant kernel version, environment, reproduction steps, and logs with sensitive information removed.

## Evaluation and collaboration

If you are evaluating WARDEN for research, testing, or a potential future integration, open a GitHub Discussion or Issue with your use case and technical requirements.

The public WARDEN repository contains the GPL-2.0-only Agent; it does not contain the proprietary WARDEN Cloud service. Cloud availability, deployment status, commercial terms, and support commitments are separate from this repository and must not be inferred from the Agent source. The Release Candidate 1 Agent remains experimental and is not production-qualified.

See [SUPPORT.md](SUPPORT.md) for the current support boundaries.

## Project status and security

- **Release stage:** Experimental Release Candidate 1 (`v0.1.0-rc.1`)
- **Production qualification:** Not achieved
- **Kernel/live validation:** Limited; the five-kernel compatibility matrix and
  its per-kernel evidence are recorded in the
  [PRQ_05 kernel compatibility matrix](docs/release/PRQ_05_KERNEL_COMPATIBILITY_MATRIX.md)
- **License:** GPL-2.0-only

For vulnerability reporting and the project's security policy, see [SECURITY.md](SECURITY.md). For operational limitations, see the [known limitations](docs/release/WARDEN_FINAL_KNOWN_LIMITATIONS.md).

---

**WARDEN** — open-source Linux host security research and engineering.

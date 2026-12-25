<p align="left">
  <a href="https://github.com/SITorch/Warden">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="docs/assets/brand/warden-readme-dark.svg" />
      <source media="(prefers-color-scheme: light)" srcset="docs/assets/brand/warden-readme-light.svg" />
      <img alt="WARDEN" src="docs/assets/brand/warden-readme-fallback.svg" height="58" />
    </picture>
  </a>
</p>

[![Release](https://img.shields.io/badge/Release-v0.1.0--rc.10-orange)](https://github.com/SITorch/Warden/releases)
[![Stack](https://img.shields.io/badge/Rust-CO--RE%20eBPF-181717?logo=rust)](https://github.com/SITorch/Warden)
[![Kernel](https://img.shields.io/badge/Linux-5.14%2B%20(7%20distros%20tested)-informational)](#qualification-evidence)
[![License](https://img.shields.io/badge/License-GPL--2.0--only-blue)](LICENSE)

**Linux Host Security, Built for Deeper Visibility.**

**WARDEN** is an open-source, observe-first Linux host security agent written in **Rust** and **CO-RE eBPF**. Its embedded object (`2,249,120` bytes) contains **90 program entries** across 84 sections—**75 logical programs**, 6 cross-kernel ABI variants, and 9 fentry fast-path trampolines—covering process lineage, privilege transitions, persistence, file integrity, kernel/eBPF tampering, container boundaries, and network telemetry. Optional **BPF-LSM**, **egress**, and **XDP** enforcement hooks are **disabled by default**; sensor attachment depends on host kernel support and runtime configuration.

> [!IMPORTANT]
> **EXPERIMENTAL RELEASE CANDIDATE 10 (`v0.1.0-rc.10`) — NOT QUALIFIED**
>
> Unqualified, unpublished, untagged source candidate; no rc.10 tag, package, or qualification record is claimed. The embedded object has **not been requalified as a whole**. The pre-registered 24 h synthetic soak completed **`FAIL`** solely on `soak.memory` (+27.4% vs the unchanged ≤25% bound), `v0.1.0-rc.10` is frozen, and production qualification remains **`NOT QUALIFIED`**. See [Qualification evidence](#qualification-evidence) and [`docs/release/RC10_TEST_EVIDENCE.md`](docs/release/RC10_TEST_EVIDENCE.md).

<p align="center">
  <img src="docs/assets/warden-architecture.jpg" alt="WARDEN architecture diagram showing Linux CO-RE eBPF kernel sensors feeding the Rust agent, host and container-related telemetry, and optional Cloud, SIEM, and metrics integration paths." width="100%" />
</p>
<p align="center">
  <sub>Conceptual architecture: this diagram is not a claim that every sensor is attached or every external integration is qualified. See the capability reference and known limitations for exact boundaries.</sub>
</p>

## Why WARDEN

- **Portable CO-RE eBPF, zero kernel modules.** One Rust agent embeds a single CO-RE eBPF object—no DKMS, kernel modules, or per-host header compilation. The rc.10 candidate binary is `11,155,672` bytes, max `GLIBC_2.34`, with pinned `rustls`/`ring` and no `libssl`/`libcrypto` linkage.
- **Kernel-level visibility without content reads.** Inode-keyed BPF-LSM file guards, process lineage, privilege transitions, kernel/eBPF tamper signals, and metadata-only ransomware correlation—zero file-content reads.
- **Opt-in network controls.** Off-by-default XDP ingress controls (anti-lockout allowlist, CIDR shun, per-IP rate limiter, stateless IPv4 SYNPROXY) and cgroup egress gates.
- **Tamper-evident telemetry.** Versioned `v2` hash-chained `audit_chain` log plus Prometheus and SIEM exports (Splunk, Elastic, Syslog/JSON).

## Quick start

### Option 1 — Prebuilt packages (isolated evaluation VM)

Unsigned `.deb`, `.rpm`, and portable `.tar.gz` candidate packages—with `SHA256SUMS` and `PROVENANCE.txt`—are published on [GitHub Releases](https://github.com/SITorch/Warden/releases).

```sh
# After downloading the release assets and SHA256SUMS into the same directory:
sha256sum -c --ignore-missing SHA256SUMS
```

Installation creates the `warden` system user/group and installs `/etc/warden/warden.toml` with `mode = "observe"` and `[enforce] arm = false`. **Installation never enables or starts the systemd service automatically.** See [`packaging/README.md`](packaging/README.md) for details.

### Option 2 — Build from source (read-only preflight)

Builds the agent and runs read-only checks; it does **not** install a service, start the agent, load or attach eBPF programs, or enable enforcement.

**Prerequisites:** Rust/Cargo 1.88+, GNU Make, and Clang with a BPF target (`bpftool` only to regenerate `bpf/vmlinux.h`; OpenSSL CLI only for TLS/signature fixtures). The rc.10 build still links glibc and is not fully static; see the [build reference](README_TECHNICAL_REFERENCE.md#build).

```sh
git clone https://github.com/SITorch/Warden.git
cd Warden
make
make check
./target/release/warden --version
./target/release/warden --doctor
```

- `make` compiles the CO-RE eBPF object and Rust agent; `make check` validates configuration and toolchain wiring without loading BPF programs or requiring kernel privileges.
- `--doctor` reports host capability presence; it does **not** prove that sensors attached or are collecting events.
- `make test` runs the standard suite. Privileged kernel tests are separately gated, and the suite is not a substitute for live qualification.

For live evaluation, use an isolated, disposable VM with recovery access and read the [known limitations](docs/release/WARDEN_FINAL_KNOWN_LIMITATIONS.md), [public live runbook](docs/release/WARDEN_PUBLIC_LIVE_RUNBOOK.md), and [operator handoff](docs/release/WARDEN_FINAL_OPERATOR_HANDOFF.md) first. **Enable response or enforcement only in an isolated, disposable evaluation environment.**

## Capabilities

| Area | Focus |
|---|---|
| Process activity | Process execution, `wake_up_new_task` lineage, and protected-process tamper signals |
| Privilege activity | `commit_creds` and `setuid`/`setgid`/`setgroups` LSM checks |
| Network behavior | Connect/listen telemetry, DNS/TLS/QUIC wire headers, C2/network-intel correlation, opt-in egress/XDP controls |
| Persistence | Bounded lifecycle correlation across boot, service, and login-survival locations |
| Host integrity | Inode-keyed BPF-LSM file guards, FIM, and metadata-only ransomware/sensitive-file observation |
| Kernel activity | `module_load`, `security_bpf`, `io_uring_create`, and anonymous `W^X` guards |
| Container boundaries | `security_sb_mount` / `move_mount` and host/container namespace boundaries |

This is an overview, not a promise of complete coverage. Individual sensors have different validation levels and limitations; see the [capability reference](README_TECHNICAL_REFERENCE.md#capability-status) and [security coverage docs](docs/security/).

<details>
<summary><strong>Advanced: kernel sensor inventory (75 logical programs + 6 ABI variants + 9 fentry fast-paths)</strong></summary>

The embedded ELF object contains **90 program entries** across 84 program sections: the 75 logical programs below, six cross-kernel ABI variants (`warden_guard_inode_setattr_legacy`, `warden_vol_udp_in_legacy`, `warden_vol_udp6_in_legacy`, `warden_guard_inode_setxattr_legacy`, `warden_guard_inode_removexattr_legacy`, `warden_guard_bpf_kernel`), and nine `fentry` fast-path trampolines (`commit_creds`, `security_file_mprotect`, `security_inode_create`, `security_inode_rename`, `security_inode_unlink`, `security_ptrace_access_check`, `security_socket_connect`, `security_task_kill`, `wake_up_new_task`). ABI variants preserve compatibility across kernel differences; `fentry` entries are alternate attach paths for existing hook bodies. Neither group is an additional logical sensor. See the [technical reference](README_TECHNICAL_REFERENCE.md#what-it-detects-today) for per-program behavior and limitations.

Program names (ELF section names):

- **Tracepoints, kprobes, fexit and fentry (47):**
  `kprobe/commit_creds`, `kprobe/__inet_stream_connect`, `kprobe/inet_accept`, `kprobe/security_bpf`, `kprobe/security_inode_create`, `kprobe/security_inode_rename`, `kprobe/security_inode_unlink`, `kprobe/security_ptrace_access_check`, `kprobe/security_sb_mount`, `kprobe/security_move_mount`, `kprobe/security_sb_pivotroot`, `kprobe/security_sb_umount`, `kprobe/security_socket_connect`, `kprobe/security_socket_listen`, `kprobe/security_task_kill`, `kretprobe/__inet_stream_connect`, `kretprobe/inet_accept`, `tp/module/module_load`, `tp/io_uring/io_uring_create`, `kprobe/security_file_mprotect`, `kprobe/security_mmap_file`, `kprobe/security_task_fix_setuid`, `kretprobe/security_task_fix_setuid`, `kprobe/security_task_fix_setgid`, `kretprobe/security_task_fix_setgid`, `kprobe/security_task_fix_setgroups`, `kretprobe/security_task_fix_setgroups`, `tp/sched/sched_process_exec`, `tp/sched/sched_process_exit`, `kprobe/wake_up_new_task`, `kprobe/security_inode_link`, `kprobe/security_inode_symlink`, `fentry/commit_creds`, `fentry/security_file_mprotect`, `fentry/security_inode_create`, `fentry/security_inode_rename`, `fentry/security_inode_unlink`, `fentry/security_ptrace_access_check`, `fentry/security_socket_connect`, `fentry/security_task_kill`, `fentry/wake_up_new_task`, `fexit/tcp_cleanup_rbuf`, `fexit/tcp_sendmsg`, `fexit/udp_recvmsg`, `fexit/udp_sendmsg`, `fexit/udpv6_recvmsg`, `fexit/udpv6_sendmsg`
- **BPF-LSM guards (30):**
  `lsm/bpf`, `lsm/bpf_map`, `lsm/bprm_check_security`, `lsm/bprm_committing_creds`, `lsm/file_ioctl`, `lsm/file_mprotect`, `lsm/file_open`, `lsm/file_permission`, `lsm/file_receive`, `lsm/inode_getattr`, `lsm/inode_link`, `lsm/netlink_send`, `lsm/inode_removexattr`, `lsm/inode_rename`, `lsm/inode_rmdir`, `lsm/inode_setattr`, `lsm/inode_setxattr`, `lsm/inode_unlink`, `lsm/mmap_file`, `lsm/move_mount`, `lsm/ptrace_access_check`, `lsm/ptrace_traceme`, `lsm/sb_mount`, `lsm/sb_pivotroot`, `lsm/sb_umount`, `lsm/socket_create`, `lsm/socket_sendmsg`, `lsm/task_alloc`, `lsm/task_kill`, `lsm/task_prctl`
- **Optional egress, wire-tap and XDP controls (7):**
  `cgroup/connect4`, `cgroup/connect6`, `cgroup/sendmsg4`, `cgroup/sendmsg6`, `cgroup_skb/egress`, `cgroup_skb/ingress`, `xdp`

Per-program outputs and behavior are documented in the [technical reference](README_TECHNICAL_REFERENCE.md#what-it-detects-today).

**Egress boundary:** Optional egress blocking hooks are **disabled by default**. They attach only when `[egress] enabled = true` targets an isolated cgroup, operate in shadow mode while `arm = false`, and deny traffic only when `arm = true` and an exact rule matches. Not every sensor emits an `endpoint:*` finding: some feed paired sensors, and others emit journal or statistics output only.

</details>

## Example finding

See the sanitized `endpoint:access_denied` finding emitted by `src/detect.rs` when an armed BPF-LSM guard returns `-EPERM` in the [technical reference](README_TECHNICAL_REFERENCE.md#finding-example). In default shadow/observe mode nothing is blocked; the event records `"severity": "medium"`, `"reason": "guarded_access_shadow"`, and `"denied": false`.

## Qualification evidence

The rc.10 portable candidate binary (`11,155,672` bytes, SHA-256 `9a08ad491601a9ef9000f371316d7ceef47e1136a985f54b502a8607fe561596`) embeds the rebuilt eBPF object (`2,249,120` bytes, SHA-256 `c050b2e61ce9b66f0e5545956398e2cd04d8f245cee4fb4df3adb1da842d4db6`, FNV-1a `c05189a4cf75ef6d`; `bpf/.built-from` source digest `2b64f01cdfd2cd7fd4df3e569d9b9a827b455c0dd144a35455354819714f4be3`). The embedded object has **not been requalified as a whole**; production remains **`NOT QUALIFIED`**.

Executed on this exact artifact/object:

- **Kernel compatibility:** five guest-kernel rows `PASS` (253 PASS / 0 FAIL / 0 BLOCKED each; 1,265 total; 30 BPF-LSM hooks attached); standalone egress matrix 96/96 `PASS`; standalone kill-responder edge matrix 49/49 `PASS`; bare-host row 57/0/0/0 `PASS`; clean-host installer/operator row 84/0/0 `PASS` (preboot 61 + postboot 23). One explicit containment-armed `lsm/socket_create` check per guest is `NOT_RUN` and not counted as `PASS`.
- **Qualification campaign:** Phase 1 live WardenCloud E2E 3/3 rc=0 (harness evidence, not production delivery); Phase 2 containment final `PASS` 163/0/0, cleanup `PASS`, 1 retained note (original 156/0/4 `PARTIAL` preserved); Phase 3 remote actions final `PASS` 51/0, cleanup `PASS` (original 50/1 `PARTIAL` preserved); focused posture/CIS `PASS` 5/5, cleanup `PASS`; Wave-5 OS hardening/tracefs `PASS` 27/27, cleanup `PASS`; Phase 4 FPFN executed 141/141 units, 0 blocked, 0 mismatch (bounded harness evidence only).
- **24 h synthetic soak:** completed **`FAIL`** solely on `soak.memory` (+27.4% vs the unchanged ≤25% bound: baseline 56,484 KB → final 71,964 KB, max 73,184 KB, tail slope 478.28 KB/h; 1,441 samples, 86,499 s). The other 14 pre-registered criteria `PASS`; no threshold changed; rc.10 is frozen. Raw evidence: `evidence/rc10-qualification-campaign/rc10-soak-24h/result/` (16 files, `SHA256SUMS.txt` verified).

**`NOT_RUN` on rc.10:** live production WardenCloud/SENTINEL delivery, E-09 forced `map_full` insert refusal, official Phase 4 TP/FN/TN/FP adjudication, and 24 h real-environment false-positive/availability measurement. Bounded rows apply only to their recorded disposable VM(s), loopback fixtures, and kernel(s); preserved failed attempts are excluded from `PASS` totals.

Full tables, soak details, evidence links, exclusions, and historical boundaries are in **[`docs/release/RC10_TEST_EVIDENCE.md`](docs/release/RC10_TEST_EVIDENCE.md)** and [PRQ_05](docs/release/PRQ_05_KERNEL_COMPATIBILITY_MATRIX.md).

## Documentation

| Document | Purpose |
| :--- | :--- |
| [`docs/release/RC10_TEST_EVIDENCE.md`](docs/release/RC10_TEST_EVIDENCE.md) | rc.10 test, qualification, and 24 h soak evidence summary |
| [`docs/release/WARDEN_FINAL_KNOWN_LIMITATIONS.md`](docs/release/WARDEN_FINAL_KNOWN_LIMITATIONS.md) | Authoritative proof boundaries and known limitations |
| [`README_TECHNICAL_REFERENCE.md`](README_TECHNICAL_REFERENCE.md) | Architecture, sensors, configuration, and operations |
| [`docs/release/WARDEN_PUBLIC_LIVE_RUNBOOK.md`](docs/release/WARDEN_PUBLIC_LIVE_RUNBOOK.md) | Live evaluation runbook and safety boundaries |
| [`docs/release/RELEASE_LEDGER.md`](docs/release/RELEASE_LEDGER.md) | Build, artifact, and evidence ledger |
| [`SECURITY.md`](SECURITY.md) · [`CONTRIBUTING.md`](CONTRIBUTING.md) · [`SUPPORT.md`](SUPPORT.md) | Security reporting, contribution, and support |

## Architecture & ecosystem

- **Standalone GPL-2.0 Agent (this repository):** Rust userspace engine + embedded CO-RE eBPF sensors, runnable standalone with local JSON/SIEM/Prometheus outputs and observe-first defaults.
- **WARDEN Cloud is a separate proprietary product** (`WardenCloud`), not included in this source tree. The Agent includes an integrated client for finding ingestion, dead-man's-switch heartbeats, signed policy/IoC synchronization, and narrowly allowlisted defensive commands over the configured bridge transport. **Live WARDEN Cloud delivery is not qualified in this release candidate**—keep external integrations disabled unless conducting an explicitly authorized, isolated integration test.

For component internals, see [`README_TECHNICAL_REFERENCE.md`](README_TECHNICAL_REFERENCE.md#layout) and [`DESIGN.md`](DESIGN.md).

## Project status & security

- **Release stage:** Experimental Release Candidate 10 (`v0.1.0-rc.10`), an unqualified source candidate. Canonical published artifact hashes live in [`docs/release/RELEASE_LEDGER.md`](docs/release/RELEASE_LEDGER.md); the last published pre-release is `v0.1.0-rc.2`.
- **Production qualification:** **`NOT QUALIFIED`**. See [Qualification evidence](#qualification-evidence), [Known Limitations](docs/release/WARDEN_FINAL_KNOWN_LIMITATIONS.md), and [PRQ_05](docs/release/PRQ_05_KERNEL_COMPATIBILITY_MATRIX.md). This is not a production-ready EDR/XDR replacement.
- **Security & contributions:** Report vulnerabilities via [**SECURITY.md**](SECURITY.md) (GitHub Private Vulnerability Reporting is enabled). Contributions are welcome—start with [**CONTRIBUTING.md**](CONTRIBUTING.md), and open a [GitHub Issue](https://github.com/SITorch/Warden/issues) for bug reports or kernel compatibility feedback (include kernel version, environment, reproduction steps, and sanitized logs).
- **License:** `GPL-2.0-only` ([`LICENSE`](LICENSE)).

**WARDEN** — open-source Linux host security research and engineering.

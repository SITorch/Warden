<p align="left">
  <a href="https://github.com/SITorch/Warden">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="docs/assets/brand/warden-readme-dark.svg" />
      <source media="(prefers-color-scheme: light)" srcset="docs/assets/brand/warden-readme-light.svg" />
      <img alt="WARDEN" src="docs/assets/brand/warden-readme-fallback.svg" height="58" />
    </picture>
  </a>
</p>

[![Release](https://img.shields.io/badge/Release-v0.1.0--rc.14-orange)](https://github.com/SITorch/Warden/releases)
[![Stack](https://img.shields.io/badge/Rust-CO--RE%20eBPF-181717?logo=rust)](https://github.com/SITorch/Warden)
[![Kernel](https://img.shields.io/badge/Linux-5.14%2B%20(5%20guest%20kernels%20tested)-informational)](#qualification-evidence)
[![License](https://img.shields.io/badge/License-GPL--2.0--only-blue)](LICENSE)

**Linux Host Security, Built for Deeper Visibility.**

**WARDEN** is an open-source Linux host security agent written in **Rust** and **CO-RE eBPF**. It monitors processes, privileges, files, network activity, and container boundaries from the kernel, and reports suspicious activity. It observes by default; enforcement is optional and disabled by default.

> [!WARNING]
> **Experimental, unpublished rc.14 source candidate — NOT QUALIFIED.** The rebuilt artifact/object passed the full five-kernel guest matrix 5/5 (Debian 12/13, Rocky Linux 9.9, Ubuntu 22.04/24.04; 252 PASS / 0 FAIL / 0 BLOCKED each; 1,260 total; `evidence/rc14-kernel-matrix-rebuilt/`). The earlier matrix on the superseded rc.14 artifact/object failed 3 PASS / 2 FAIL and is preserved without transfer (`evidence/rc14-kernel-matrix/`). Remaining privileged, clean-host, real-environment and soak rows are `NOT_RUN`; see [known limitations](docs/release/WARDEN_FINAL_KNOWN_LIMITATIONS.md) and [`PRQ_05`](docs/release/PRQ_05_KERNEL_COMPATIBILITY_MATRIX.md).

<p align="center">
  <img src="docs/assets/warden-architecture.jpg" alt="WARDEN architecture diagram showing Linux CO-RE eBPF kernel sensors feeding the Rust agent, host and container-related telemetry, and optional Cloud, SIEM, and metrics integration paths." width="100%" />
</p>
<p align="center">
  <sub>Conceptual architecture: this diagram is not a claim that every sensor is attached or every external integration is qualified. See the capability reference and known limitations for exact boundaries.</sub>
</p>

## Why WARDEN

- **Portable CO-RE eBPF, zero kernel modules.** One Rust agent embeds a single CO-RE eBPF object—no DKMS, kernel modules, or per-host header compilation. The rc.14 candidate binary is `11,553,136` bytes (Zig 0.14.1, glibc 2.34, linked only to `libc`/`libm`, pinned `rustls`/`ring`, no custom crypto).
- **Kernel-level visibility without content reads.** Inode-keyed BPF-LSM file guards, process lineage, privilege transitions, kernel/eBPF tamper signals, and metadata-only ransomware correlation—zero file-content reads.
- **Opt-in network controls.** Off-by-default XDP ingress controls (anti-lockout allowlist, CIDR shun, per-IP rate limiter, stateless IPv4 SYNPROXY) and cgroup egress gates.
- **Tamper-evident telemetry.** Versioned `v2` hash-chained `audit_chain` log plus Prometheus and SIEM exports (Splunk, Elastic, Syslog/JSON).

## Quick start

### Option 1 — Easy installer and prebuilt packages (latest published: `v0.1.0-rc.2`, not rc.14)

**The latest published pre-release packages are `v0.1.0-rc.2`, not rc.14.** rc.14 has no published package or tag. Unsigned `.deb`, `.rpm`, and portable `.tar.gz` packages—with `SHA256SUMS` and `PROVENANCE.txt`—are available on [GitHub Releases](https://github.com/SITorch/Warden/releases).

`install.sh` is the candidate one-command bootstrapper. It validates Linux/x86_64, glibc ≥ 2.34, kernel ≥ 5.14, BTF, cgroup v2, systemd, required tools, disk, existing installation and SELinux/AppArmor, then prompts from `/dev/tty` with safe defaults (`balanced`, `observe`, bridge/heartbeat off, service not enabled or started). Because rc.14 is unpublished, use the checkout or a local candidate tarball; the installer verifies the pinned tarball SHA-256 and payload before any privileged write:

```sh
./install.sh --dry-run                 # read-only prerequisite preflight and plan
sudo ./install.sh                      # interactive; safe defaults
sudo ./install.sh --non-interactive --profile balanced --no-start
sudo ./install.sh --tarball ./warden-0.1.0-rc.14-linux-x86_64.tar.gz
sudo ./install.sh --uninstall          # keeps /etc/warden policy and state
```

**The service is never enabled or started automatically**; opt in with `--enable-service`. An existing `/etc/warden/warden.toml` is preserved (the generated policy goes to `warden.toml.sample`), and `--replace-config` makes a verified backup first. Secrets are read from `0600` files or environment fallbacks and never printed; `https://` bridge/heartbeat endpoints require mTLS. See [`packaging/README.md`](packaging/README.md) and `./install.sh --help`.

### Option 2 — Build from source (read-only preflight)

Builds the agent and runs read-only checks; it does **not** install a service, start the agent, load or attach eBPF programs, or enable enforcement.

**Prerequisites:** Rust/Cargo 1.88+, GNU Make, and Clang with a BPF target (`bpftool` only to regenerate `bpf/vmlinux.h`; OpenSSL CLI only for TLS/signature fixtures). The rc.14 portable candidate binary requires `GLIBC_2.34` and is not fully static; see the [build reference](README_TECHNICAL_REFERENCE.md#build).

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

rc.14: focused disposable-VM validation (`evidence/rc14-verifier-fix-validation/`, subsumed by the full matrix) and the full five-kernel guest matrix on the rebuilt artifact/object (object `78e64fe5…`, binary `8d7a2ddc…`) passed 5/5 in fresh disposable VMs (all deleted; no protected VM touched): Debian 12, Debian 13, Rocky Linux 9.9, Ubuntu 22.04 and Ubuntu 24.04, each 252 PASS / 0 FAIL / 0 BLOCKED, total 1,260 PASS / 0 FAIL / 0 BLOCKED; evidence `evidence/rc14-kernel-matrix-rebuilt/`. The earlier matrix on superseded artifact `25208d21…` / object `aa3449fd…` failed 3 PASS / 2 FAIL (`privileged.xdp_cgroup` verifier budget) and is preserved without transfer under `evidence/rc14-kernel-matrix/`. Remaining qualification rows and the 24 h soak are `NOT_RUN`; production is `NOT QUALIFIED` (see [known limitations](docs/release/WARDEN_FINAL_KNOWN_LIMITATIONS.md)).

Historical rc.10 only: five guest kernels passed; the 24 h soak failed solely on `soak.memory` (+27.4% vs ≤25%) and applies only to rc.10 (`9a08ad49…` / `c050b2e6…`). [Historical rc.10 summary](docs/release/RC10_TEST_EVIDENCE.md)

## Documentation

| Document | Purpose |
| :--- | :--- |
| [`docs/release/WARDEN_FINAL_KNOWN_LIMITATIONS.md`](docs/release/WARDEN_FINAL_KNOWN_LIMITATIONS.md) | Release Candidate 14 authoritative proof boundaries and known limitations |
| [`docs/release/PRQ_05_KERNEL_COMPATIBILITY_MATRIX.md`](docs/release/PRQ_05_KERNEL_COMPATIBILITY_MATRIX.md) | Current rc.14 identity, full five-kernel matrix PASS 5/5, and historical evidence |
| [`docs/release/RC10_TEST_EVIDENCE.md`](docs/release/RC10_TEST_EVIDENCE.md) | Historical rc.10 test, qualification, and 24 h soak summary (does not transfer) |
| [`README_TECHNICAL_REFERENCE.md`](README_TECHNICAL_REFERENCE.md) | Architecture, sensors, configuration, and operations |
| [`docs/release/WARDEN_PUBLIC_LIVE_RUNBOOK.md`](docs/release/WARDEN_PUBLIC_LIVE_RUNBOOK.md) | Live evaluation runbook and safety boundaries |
| [`docs/release/RELEASE_LEDGER.md`](docs/release/RELEASE_LEDGER.md) | Build, artifact, and evidence ledger |
| [`SECURITY.md`](SECURITY.md) · [`CONTRIBUTING.md`](CONTRIBUTING.md) · [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) · [`SUPPORT.md`](SUPPORT.md) | Security reporting, contribution, conduct, and support |

## Architecture & ecosystem

- **Standalone GPL-2.0 Agent (this repository):** Rust userspace engine + embedded CO-RE eBPF sensors, runnable standalone with local JSON/SIEM/Prometheus outputs and observe-first defaults.
- **WARDEN Cloud is a separate proprietary product** (`WardenCloud`), not included in this source tree. The Agent includes an integrated client for finding ingestion, dead-man's-switch heartbeats, signed policy/IoC synchronization, and narrowly allowlisted defensive commands over the configured bridge transport. Keep external integrations disabled unless conducting an explicitly authorized, isolated integration test.

For component internals, see [`README_TECHNICAL_REFERENCE.md`](README_TECHNICAL_REFERENCE.md#layout) and [`DESIGN.md`](DESIGN.md).

## Project status & security

- **Release stage:** Experimental Release Candidate 14 (`v0.1.0-rc.14`), an unpublished, unqualified source candidate; the last published pre-release is `v0.1.0-rc.2`. Canonical release hashes live in [`docs/release/RELEASE_LEDGER.md`](docs/release/RELEASE_LEDGER.md). See [Qualification evidence](#qualification-evidence) and [Known Limitations](docs/release/WARDEN_FINAL_KNOWN_LIMITATIONS.md) for current boundaries.
- **Security & contributions:** Report vulnerabilities via [**SECURITY.md**](SECURITY.md) (GitHub Private Vulnerability Reporting is enabled). Contributions are welcome—start with [**CONTRIBUTING.md**](CONTRIBUTING.md), and open a [GitHub Issue](https://github.com/SITorch/Warden/issues) for bug reports or kernel compatibility feedback (include kernel version, environment, reproduction steps, and sanitized logs).
- **License:** `GPL-2.0-only` ([`LICENSE`](LICENSE)).

**WARDEN** — open-source Linux host security research and engineering.

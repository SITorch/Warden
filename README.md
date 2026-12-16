<p align="left">
  <a href="https://github.com/SITorch/Warden">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="docs/assets/brand/warden-readme-dark.svg" />
      <source media="(prefers-color-scheme: light)" srcset="docs/assets/brand/warden-readme-light.svg" />
      <img alt="WARDEN" src="docs/assets/brand/warden-readme-fallback.svg" height="58" />
    </picture>
  </a>
</p>

[![Release](https://img.shields.io/badge/Release-v0.1.0--rc.6-orange)](https://github.com/SITorch/Warden/releases)
[![Stack](https://img.shields.io/badge/Rust-CO--RE%20eBPF-181717?logo=rust)](https://github.com/SITorch/Warden)
[![Kernel](https://img.shields.io/badge/Linux-5.14%2B%20(7%20distros%20tested)-informational)](#kernel-compatibility-evidence)
[![License](https://img.shields.io/badge/License-GPL--2.0--only-blue)](LICENSE)

**Linux Host Security, Built for Deeper Visibility.**

**WARDEN** is an open-source, observe-first Linux host security agent written in **Rust** and **CO-RE eBPF**. Its embedded ELF object (`1,744,440` bytes) contains **63 program entries**—51 programs (the logical sensors and hooks), 3 cross-kernel ABI compatibility variants, and 9 `fentry` fast-path trampolines that run the same hook bodies as their kprobe counterparts on kernels with BTF trampoline support and fall back to kprobes—covering process lineage, privilege transitions, persistence, file integrity, kernel/eBPF tampering, container mount boundaries, and network telemetry. Sensor attachment depends on host kernel support and runtime configuration; all optional **BPF-LSM**, **egress**, and **XDP** enforcement hooks are **disabled by default**.

> [!IMPORTANT]
> **EXPERIMENTAL RELEASE CANDIDATE 6 (`v0.1.0-rc.6`) — NOT PUBLISHED, NOT PRODUCTION QUALIFIED**
>
> `v0.1.0-rc.6` is an **unpublished** candidate. Its embedded object `241dd44b…` (1,744,440 bytes) is unchanged from rc.4/rc.5: a 4 MiB events ring with one counted reserve helper, so a full ring cannot lose events silently. rc.6 fixes a real armed-egress failure in rc.5: aya forwarded `CgroupAttachMode` as `bpf_link_create.flags`, the kernel rejected every non-zero flag with `EINVAL`, and the agent could not attach any cgroup hook, so rc.5's armed egress row was a failure. The three attach sites now request flags 0, and armed egress passed **14/14 checks on each of five kernels (5.14, 5.15, 6.1, 6.8, 6.12)** and the eight-hook per-hook matrix passed **74/74 on each kernel**. The five guest rows total **655 checks: 655 PASS, 0 FAIL, 0 BLOCKED** (131 per guest), with the live WardenCloud control-plane, posture, and signed cloud freezer round-trip tests passing on the Debian 13 guest. The bare-host row on Ubuntu 26.04.1 (`7.0.0-15-generic`) passed **57 PASS / 0 FAIL / 0 BLOCKED** with host config isolated; the raw host-config run was 57 PASS / 1 FAIL (`selftest.exit` on the host's pre-existing invalid `/etc/warden/warden.toml`) and is preserved, not counted as PASS; the eight-hook matrix was not run on the bare host. **Real host containment (cgroup egress/XDP), the remaining exhaustive egress and kill-responder edge-case matrices, and the 24 h soak are still `NOT_RUN` or open**, so the candidate is explicitly unqualified. The rc.3 object (`59e6447e…`) completed five guest-kernel rows (93 PASS / 0 FAIL / 2 SKIP) and a 6 h short soak that **FAILED `soak.ring_drops`** (329 startup events lost with the 256 KiB ring), but that evidence belongs to the previous object and does not transfer. The published `v0.1.0-rc.2` artifact (`f170751f…`, object `1343ce72…`) completed seven kernel rows (**119 checks: 115 PASS, 0 FAIL, 4 SKIP**), but its 24 h soak **FAILED** the pre-registered `soak.cpu` bound (mean 18.45 %, p95 20.18 %, against 15 %); that failure is retained in the record, not waived. **WARDEN is not a production-ready EDR/XDR replacement.** Review the [known limitations](docs/release/WARDEN_FINAL_KNOWN_LIMITATIONS.md) and [release notes](docs/release/WARDEN_ALPHA_RELEASE_NOTES.md) before evaluating in an isolated, disposable VM.

<p align="center">
  <img src="docs/assets/warden-architecture.jpg" alt="WARDEN architecture diagram showing Linux CO-RE eBPF kernel sensors feeding the Rust agent, host and container-related telemetry, and optional Cloud, SIEM, and metrics integration paths." width="100%" />
</p>
<p align="center">
  <sub>Conceptual architecture: this diagram is not a claim that every sensor is attached or every external integration is production-qualified. See the capability reference and known limitations for exact boundaries.</sub>
</p>

## Explore WARDEN

- **[Why WARDEN](#why-warden)** — core engineering design and defensive boundaries.
- **[Example finding](#example-finding)** — real JSON schema emitted by the Rust detection engine.
- **[Quick start](#quick-start)** — verify prebuilt packages or build from source for read-only preflight checks.
- **[What WARDEN focuses on](#what-warden-focuses-on)** — detection domains and full 51-program kernel sensor inventory.
- **[Kernel compatibility evidence](#kernel-compatibility-evidence)** — `v0.1.0-rc.6` five-guest-kernel harness matrix (`5.14` to `6.12`; 655 PASS / 0 FAIL / 0 BLOCKED, including eight-hook 74/74 per guest), with the bare-host row 57 PASS / 0 FAIL / 0 BLOCKED in clean-config isolation (eight-hook not run there) and the 24 h soak `NOT_RUN`.
- **[Architecture & ecosystem](#architecture--ecosystem)** — standalone GPL-2.0 Agent vs. optional `WardenCloud` boundary.
- **[Security & contributing](#get-involved)** — reporting vulnerabilities, evaluation, and contributing.

## Why WARDEN

- **Portable CO-RE eBPF, zero kernel modules:** Compiles a single Rust agent (`~8.3 MB` portable binary, max `GLIBC_2.34` / `OPENSSL_3.0.0`, dynamically linked to host OpenSSL 3—not a fully static binary) with an embedded CO-RE eBPF object. No DKMS, kernel modules, or per-host header compilation required.
- **Inode-keyed BPF-LSM & metadata-only ransomware defense:** Guards configured sensitive files by resolved `(dev, ino)` so protections survive symlinks, hardlinks, renames, and bind mounts, while correlating ransomware patterns and sensitive-file observations strictly via kernel metadata (zero file-content reads).
- **Kernel, rootkit & container-boundary visibility:** Instruments `sched_process_exec` / `wake_up_new_task` lineage, `commit_creds` / `set*id` LSM checks, `module_load`, `security_bpf`, `io_uring_create`, anonymous `W^X` (`mmap`/`mprotect`), `ptrace`/`kill` self-tamper signals, and `security_sb_mount` / `move_mount` boundaries.
- **Opt-in network controls & tamper-evident telemetry:** Includes off-by-default XDP ingress controls (anti-lockout allowlist, CIDR shun, per-IP rate limiter, stateless IPv4 SYNPROXY) and cgroup egress gates, plus a versioned `v2` hash-chained `audit_chain` log and exports for Prometheus and SIEMs (Splunk, Elastic, Syslog/JSON).

## Example finding

Below is a sanitized sample matching the exact `Finding` JSON schema serialized by `src/detect.rs` when an armed BPF-LSM guard denies a write (`-EPERM` returned in-kernel). In default shadow/observe mode, nothing is blocked and the event instead records `"severity": "medium"`, `"reason": "guarded_access_shadow"`, and `"denied": false`.

```json
{
  "event_type": "endpoint:access_denied",
  "severity": "high",
  "summary": "guarded-file access DENIED: pid 4821 (sh) tried to open a guarded inode (dev=2049, ino=393218)",
  "process": {
    "pid": 4821,
    "ppid": 4790,
    "uid": 33,
    "comm": "sh",
    "exe": "/usr/bin/dash",
    "cgroup": "/system.slice/nginx.service",
    "starttime": 918442
  },
  "detail": {
    "reason": "guarded_access_denied",
    "hook": "open",
    "intent": "write",
    "denied": true,
    "guarded_dev": 2049,
    "guarded_ino": 393218,
    "authorized_uid": 0,
    "actor_uid": 33
  }
}
```

## Quick start

### Option 1 — Prebuilt packages (isolated evaluation VM)

Unsigned `.deb`, `.rpm`, and portable `.tar.gz` candidate packages—along with `SHA256SUMS` and `PROVENANCE.txt`—are published on [GitHub Releases](https://github.com/SITorch/Warden/releases).

```sh
# After downloading the release assets and SHA256SUMS into the same directory:
sha256sum -c --ignore-missing SHA256SUMS
```

Package installation creates the `warden` system user/group and installs `/etc/warden/warden.toml` with `mode = "observe"` and `[enforce] arm = false`. **Installation never enables or starts the systemd service automatically.** See [`packaging/README.md`](packaging/README.md) for full install paths and notes.

### Option 2 — Build from source (read-only preflight)

This path builds the agent and runs read-only checks. It does **not** install a system service, start the agent, load or attach eBPF programs, or enable enforcement.

**Prerequisites:** Rust/Cargo 1.88+, GNU Make, Clang with a BPF target, and OpenSSL 3 development libraries (`bpftool` is needed only when regenerating `bpf/vmlinux.h`). The resulting binary dynamically links host OpenSSL 3; it is not a fully static binary. See the [build reference](README_TECHNICAL_REFERENCE.md#build) for platform details.

```sh
git clone https://github.com/SITorch/Warden.git
cd Warden
make
make check
./target/release/warden --version
./target/release/warden --doctor
```

- `make` compiles the CO-RE eBPF object and Rust agent.
- `make check` validates the checked-in configuration and toolchain wiring without loading BPF programs or requiring kernel privileges.
- `--doctor` reports host capability presence; it does **not** prove that sensors attached or are collecting events.
- `make test` runs the standard test suite. Privileged kernel tests are separately gated; a skipped or unexecuted privileged case is not a pass, and the suite is not a substitute for live qualification.

For live evaluation, use an isolated, disposable VM with recovery access and read the [known limitations](docs/release/WARDEN_FINAL_KNOWN_LIMITATIONS.md), [public live runbook](docs/release/WARDEN_PUBLIC_LIVE_RUNBOOK.md), and [operator handoff](docs/release/WARDEN_FINAL_OPERATOR_HANDOFF.md) first. **Do not enable response or enforcement on a production host.**

## What WARDEN focuses on

| Area | Focus |
|---|---|
| Process activity | Process execution, `wake_up_new_task` lineage, and protected-process tamper signals |
| Privilege activity | `commit_creds` and `setuid`/`setgid`/`setgroups` LSM checks |
| Network behavior | Connect/listen telemetry, DNS/TLS/QUIC wire headers, C2/network-intel correlation, opt-in egress/XDP controls |
| Persistence | Bounded lifecycle correlation across boot, service, and login-survival locations |
| Host integrity | Inode-keyed BPF-LSM file guards, FIM, and metadata-only ransomware/sensitive-file observation |
| Kernel activity | Kernel module loading (`module_load`), `security_bpf`, `io_uring_create`, and anonymous `W^X` guards |
| Container boundaries | Mount (`security_sb_mount` / `move_mount`) and host/container namespace boundaries |

This is an overview, not a promise of complete coverage. Individual sensors have different validation levels and limitations; see the [capability reference](README_TECHNICAL_REFERENCE.md#capability-status) and [security coverage docs](docs/security/).

<details>
<summary><strong>Advanced: kernel sensor inventory (51 logical programs + 3 ABI variants + 9 fentry fast-paths)</strong></summary>

The embedded ELF object contains **63 program entries**: the 51 logical programs below, three cross-kernel ABI compatibility variants (`warden_guard_inode_setattr_legacy`, `warden_vol_udp_in_legacy`, and `warden_vol_udp6_in_legacy`), and nine `fentry` fast-path trampolines (`commit_creds`, `security_file_mprotect`, `security_inode_create`, `security_inode_rename`, `security_inode_unlink`, `security_ptrace_access_check`, `security_socket_connect`, `security_task_kill`, `wake_up_new_task`). The ABI variants preserve compatibility across kernel differences and the `fentry` entries are alternate attach paths for existing hook bodies; neither group is an additional logical sensor. See the [technical reference](README_TECHNICAL_REFERENCE.md#what-it-detects-today) for per-program behavior and limitations.

| eBPF program | Output / finding |
|---|---|
| `tp/sched/sched_process_exec` | `endpoint:process_creation` |
| `fentry/wake_up_new_task` (fallback `kprobe/wake_up_new_task`) | Real-time parent-to-child process lifecycle edge (TGID-leader filtered, excludes `CLONE_THREAD` worker threads) |
| `tp/sched/sched_process_exit` | Thread-group-leader exit marker (internal lifecycle state) |
| `tp/io_uring/io_uring_create` | `endpoint:bpf_load` (unexpected io_uring ring creation, `T1014`/`T1106`; common runtimes cleared only by verified executable, not `comm`) |
| `fentry/security_file_mprotect` (fallback `kprobe/security_file_mprotect`) | `endpoint:process_creation` (anonymous `PROT_EXEC` / `W^X` guard, `T1055`/`T1620`) |
| `kprobe/security_mmap_file` | `endpoint:process_creation` (anonymous `mmap(PROT_WRITE\|PROT_EXEC)` staging guard, `T1055`/`T1620`) |
| `fentry/security_task_kill` (fallback `kprobe/security_task_kill`) | `endpoint:self_tamper` |
| `fentry/security_ptrace_access_check` (fallback `kprobe/security_ptrace_access_check`) | `endpoint:self_tamper` |
| `fentry/security_socket_connect` (fallback `kprobe/security_socket_connect`) | `endpoint:network_connect` |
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
| `fentry/commit_creds` (fallback `kprobe/commit_creds`) | `endpoint:privilege_change` |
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
| `fentry/security_inode_create` (fallback `kprobe/security_inode_create`) | `endpoint:new_service` |
| `kprobe/security_inode_link` | `endpoint:new_service` |
| `kprobe/security_inode_symlink` | `endpoint:new_service` |
| `fentry/security_inode_rename` (fallback `kprobe/security_inode_rename`) | `endpoint:file_tamper` |
| `fentry/security_inode_unlink` (fallback `kprobe/security_inode_unlink`) | `endpoint:file_tamper` |
| `lsm/file_open` | `endpoint:access_denied` |
| `lsm/file_permission` | `endpoint:access_denied` |
| `lsm/mmap_file` | `endpoint:access_denied` (guarded file-backed mappings) |
| `lsm/file_mprotect` | `endpoint:access_denied` (`mprotect()` privilege escalation on guarded mappings) |
| `lsm/inode_unlink` | `endpoint:access_denied` |
| `lsm/inode_rename` | `endpoint:access_denied` |
| `lsm/inode_setattr` | `endpoint:access_denied` |
| `lsm/inode_rmdir` | `endpoint:access_denied` (optional LSM guard protecting guarded directories from removal) |
| `lsm/inode_link` | `endpoint:access_denied` (optional LSM guard blocking hardlink pinning of guarded inodes) |

**Egress boundary:** Optional egress blocking hooks are **disabled by default**. They attach only when `[egress] enabled = true` targets an isolated cgroup, operate in shadow mode while `arm = false`, and deny traffic only when `arm = true` and an exact rule matches.

Not every sensor emits an `endpoint:*` finding: some feed paired sensors, and others emit journal or statistics output only.

</details>

## Kernel compatibility evidence

One identical `v0.1.0-rc.6` artifact (`SHA-256: 80828fb0...`, embedded eBPF object `241dd44b...`) completed five guest-kernel rows of the qualification harness with **655 checks: 655 PASS, 0 FAIL, 0 BLOCKED** (131 checks per guest, including a 14/14 armed egress matrix and a 74/74 eight-hook per-hook matrix on every kernel; full logs and honesty notes in [`PRQ_05_KERNEL_COMPATIBILITY_MATRIX.md`](docs/release/PRQ_05_KERNEL_COMPATIBILITY_MATRIX.md)):

| Distribution | Kernel | PASS | FAIL | BLOCKED | Notes |
|---|---|---:|---:|---:|---|
| Debian 13 | `6.12.121+deb13-amd64` | 131 | 0 | 0 | Full harness; egress 14/14; eight-hook 74/74; inode guard 16/16; kill responder 9/9 |
| Debian 12 | `6.1.0-58-amd64` | 131 | 0 | 0 | Full harness; egress 14/14; eight-hook 74/74; inode guard 16/16; kill responder 9/9 |
| Rocky Linux 9.9 | `5.14.0-741.34.1.el9_9` | 131 | 0 | 0 | Full harness; egress 14/14; eight-hook 74/74; inode guard 16/16; kill responder 9/9 |
| Ubuntu 22.04.5 | `5.15.0-208-generic` | 131 | 0 | 0 | Full harness after enabling `bpf` in the guest LSM list; egress 14/14; eight-hook 74/74 |
| Ubuntu 24.04.5 | `6.8.0-155-generic` | 131 | 0 | 0 | Full harness after enabling `bpf` in the guest LSM list; egress 14/14; eight-hook 74/74 |

A `BLOCKED` or `SKIP` is never counted as a `PASS`. The bare-host row on Ubuntu 26.04.1 (`7.0.0-15-generic`) passed **57 PASS / 0 FAIL / 0 BLOCKED** in clean-config isolation; the raw host-config attempt was 57 PASS / 1 FAIL (`selftest.exit` on the pre-existing invalid `/etc/warden/warden.toml`) and is preserved, not counted as PASS; the eight-hook matrix was not run on the bare host. Real host containment, the remaining exhaustive egress and kill-responder edge-case matrices, and the 24 h soak remain `NOT_RUN` or open, so the rc.6 guest matrix is compatibility evidence only, not production qualification. Historical rc.1/rc.2/rc.3 tables remain in `PRQ_05`.

## Architecture & ecosystem

- **Standalone GPL-2.0 Agent (this repository):** Rust userspace engine + embedded CO-RE eBPF sensors, runnable standalone with local JSON/SIEM/Prometheus outputs and observe-first defaults.
- **WARDEN Cloud is a separate proprietary product** (`WardenCloud`), not included in this source tree. The Agent includes an integrated client for finding ingestion, dead-man's-switch heartbeats, signed policy/IoC synchronization, and narrowly allowlisted defensive commands over the configured bridge transport. **Live WARDEN Cloud delivery is not production-qualified in this release candidate**—keep external integrations disabled unless conducting an explicitly authorized, isolated integration test.

For component internals, see [`README_TECHNICAL_REFERENCE.md`](README_TECHNICAL_REFERENCE.md#layout) and [`DESIGN.md`](DESIGN.md).

## Get involved

Contributions are welcome across Rust/eBPF engineering, kernel compatibility testing, detection quality, false-positive analysis, reproducible testing, and deployment ergonomics.

- Start with [**CONTRIBUTING.md**](CONTRIBUTING.md).
- Open a [**GitHub Issue**](https://github.com/SITorch/Warden/issues) for bug reports, kernel compatibility feedback, or evaluation discussions (include kernel version, environment, reproduction steps, and sanitized logs).
- See [**SUPPORT.md**](SUPPORT.md) for current support boundaries.

## Project status & security

- **Release stage:** Experimental Release Candidate 6 (`v0.1.0-rc.6`) source candidate—not tagged, not published, and unqualified. The last published pre-release is `v0.1.0-rc.2` (unsigned packages; canonical artifact hashes in [`docs/release/RELEASE_LEDGER.md`](docs/release/RELEASE_LEDGER.md)).
- **Production qualification:** Not achieved (soak testing and full armed-enforcement qualification remain open).
- **Security & limitations:** Report vulnerabilities via [**SECURITY.md**](SECURITY.md) (GitHub Private Vulnerability Reporting is enabled) and review [**Known Limitations**](docs/release/WARDEN_FINAL_KNOWN_LIMITATIONS.md) before live testing.
- **License:** `GPL-2.0-only` ([`LICENSE`](LICENSE)).

**WARDEN** — open-source Linux host security research and engineering.

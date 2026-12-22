<p align="left">
  <a href="https://github.com/SITorch/Warden">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="docs/assets/brand/warden-readme-dark.svg" />
      <source media="(prefers-color-scheme: light)" srcset="docs/assets/brand/warden-readme-light.svg" />
      <img alt="WARDEN" src="docs/assets/brand/warden-readme-fallback.svg" height="58" />
    </picture>
  </a>
</p>

[![Release](https://img.shields.io/badge/Release-v0.1.0--rc.9-orange)](https://github.com/SITorch/Warden/releases)
[![Stack](https://img.shields.io/badge/Rust-CO--RE%20eBPF-181717?logo=rust)](https://github.com/SITorch/Warden)
[![Kernel](https://img.shields.io/badge/Linux-5.14%2B%20(7%20distros%20tested)-informational)](#kernel-compatibility-evidence)
[![License](https://img.shields.io/badge/License-GPL--2.0--only-blue)](LICENSE)

**Linux Host Security, Built for Deeper Visibility.**

**WARDEN** is an open-source, observe-first Linux host security agent written in **Rust** and **CO-RE eBPF**. Its current rebuilt embedded ELF object (`2,249,120` bytes) contains **90 program entries** across 84 program sections—75 programs (the logical sensors and hooks, including 32 observational sensors, 6 `fexit` volume counters and thirty BPF-LSM hooks), 6 cross-kernel ABI compatibility variants, and 9 `fentry` fast-path trampolines that run the same hook bodies as their kprobe counterparts on kernels with BTF trampoline support and fall back to kprobes—covering process lineage, privilege transitions, persistence, file integrity, kernel/eBPF tampering, container mount boundaries, and network telemetry. Sensor attachment depends on host kernel support and runtime configuration; all optional **BPF-LSM**, **egress**, and **XDP** enforcement hooks are **disabled by default**.

> [!IMPORTANT]
> **EXPERIMENTAL RELEASE CANDIDATE 9 (`v0.1.0-rc.9`) — NOT PUBLISHED, NOT QUALIFIED**
>
> `v0.1.0-rc.9` is an **unpublished** candidate; no rc.9 tag, package, published artifact or qualification record is claimed. An unpublished, unqualified portable rc.9 candidate binary was built from this tree with Zig targeting glibc 2.34 (`target/release/warden`, 11,158,400 bytes, SHA-256 `93456cbe186aa904cb8e4177ff5f2efae9b4fe73c9e1dc51ba9feeee27ed46b4`, highest required symbol `GLIBC_2.34`, no `libssl`/`libcrypto` linkage); it is not tagged, packaged, published or recorded as a qualification artifact. The current rebuilt working-tree embedded eBPF object is 2,249,120 bytes, SHA-256 `c050b2e61ce9b66f0e5545956398e2cd04d8f245cee4fb4df3adb1da842d4db6`, FNV-1a `c05189a4cf75ef6d` (`bpf/.built-from` source digest `2b64f01cdfd2cd7fd4df3e569d9b9a827b455c0dd144a35455354819714f4be3`): **84 program sections / 90 program symbols / 75 logical CO-RE eBPF programs** (32 observational sensors, 6 `fexit` counters, thirty BPF-LSM hooks with `lsm/inode_getattr`, `lsm/bpf_map`, `lsm/bprm_committing_creds`, `lsm/task_alloc`, `lsm/sb_mount`, `lsm/move_mount`, `lsm/sb_umount`, `lsm/sb_pivotroot`, `lsm/task_kill`, `lsm/bpf`, `lsm/inode_setxattr`, `lsm/inode_removexattr`, `lsm/file_ioctl` and `lsm/socket_create`, 4 cgroup egress gates, 2 `cgroup_skb` wire taps, 1 optional XDP shield; plus 6 cross-kernel ABI variants and 9 `fentry` trampolines). The working tree integrates the Wave-1 through Wave-8 hardening series, the P0/P1/P2 master-audit fixes, pinned `rustls`/`ring` TLS replacing OpenSSL linkage (no custom crypto), the Phase 1c fixed-verb broker privilege boundary, and the phase-decomposed `warden_egress_pkt` implementation that fixes the kernel-7.0 verifier failure. **This rebuilt object has not been requalified** as a whole, and production remains `NOT QUALIFIED`. On this rc.9 artifact/object the five guest-kernel rows were executed from scratch and all **passed**: **253 PASS / 0 FAIL / 0 BLOCKED each (1,265 PASS / 0 FAIL / 0 BLOCKED total)** on Debian 12 `6.1.0-59-amd64`, Debian 13 `6.12.122+deb13-amd64`, Rocky Linux 9.9 `5.14.0-741.37.1.el9_9.x86_64`, Ubuntu 22.04 `5.15.0-208-generic` and Ubuntu 24.04 `6.8.0-155-generic`; each row comprises 18 guest-row + 14 armed egress + 16 inode-guard + 9 baseline kill-responder + 196 thirty-hook BPF-LSM checks (30 hooks attached; one explicit `NOT_RUN` containment-armed `lsm/socket_create` check per guest is not counted as PASS). The standalone exhaustive egress matrix `PASS` (96/96) and the standalone kill-responder edge matrix `PASS` (49/49) on one Debian 12 guest (`evidence/rc9-kernel-matrix-v3/`; `TOTALS.txt` records `pass=1524 fail=4 blocked=0`), bounded to their own surfaces. The rebuilt object's `warden_egress_pkt` program passed a kernel-7.0 verifier-load diagnostic (`LOAD OK: warden_egress_pkt`, `processed 42774 insns`, under `evidence/rc9-kernel-matrix-v3/verifier-load-kernel7/`; not a qualification row). The bare-host qualification row `PASS`ed 57 PASS / 0 FAIL / 0 BLOCKED / 0 SKIPPED with host config unchanged on Ubuntu 26.04.1 host kernel `7.0.0-15-generic` (`evidence/rc9-kernel-matrix-v3/bare-host-rc9/`). The clean-host installer/operator row `FAIL`ed its pre-reboot phase on a fresh disposable Debian 13 VM (`6.12.122+deb13-amd64`, systemd `257 (257.13-1~deb13u1)`) with 57 PASS / 4 FAIL / 0 BLOCKED / 0 SKIPPED (`verdict=FAIL`, post-reboot `NOT_RUN`): all four `systemctl reload` checks failed because the armed self-cgroup guard blocks systemd's reload helper cgroup attach (`status=219/CGROUP`), and the adjacent nominal reload-adjacent PASS checks do not prove reload handling. Earlier rc.9 v2 bare-host attempts on the superseded rc.9 artifact/object are historical only (`PRQ_05` §0.5) and are not counted. Every remaining unexecuted privileged qualification row on the current Release Candidate 9 object is `NOT_RUN`; the candidate is not qualified.
>
> The frozen Release Candidate 8 artifact is an unpublished, unqualified portable candidate binary built from `main` at `bb90fb6` inside an Ubuntu 22.04.5 container (highest required symbol `GLIBC_2.34`) (`target/release/warden`, 9,897,368 bytes, SHA-256 `034c7517fdcad697bee6bed4d2c3f0c4bf3fce50fb7f3fed00c34eec9f46a10a`, reporting `warden 0.1.0-rc.8 — eBPF object 2321824 bytes (fnv-1a a0bc87a7299d31ab)`). It embeds the historical object `de280808ef456edf68879add280b96d33849f78a151a89bfdc54ffde556d7932` (2,321,824 bytes, FNV-1a `a0bc87a7299d31ab`; 88 program entries / 73 logical programs including 28 BPF-LSM hooks with `lsm/inode_getattr`, `lsm/bpf_map`, `lsm/bprm_committing_creds`, `lsm/task_alloc`, `lsm/sb_mount`, `lsm/move_mount`, `lsm/sb_umount`, `lsm/sb_pivotroot`, `lsm/task_kill`, `lsm/bpf`, `lsm/inode_setxattr`, `lsm/inode_removexattr`, `lsm/file_ioctl`, and `lsm/socket_create`; superseded `bpf/.built-from` source digest `709f8c8c…`) and fixes the Wave 1 through Wave 8 hardening findings across BPF lifecycle authorization, attribute-read LSM guarding (`inode_getattr`), kernel BPF-map write protection (`bpf_map`), taint propagation (`task_alloc`/`bprm_committing_creds`/`ptrace_access_check`), guarded mount/pivot-root boundaries (`sb_mount`/`move_mount`/`sb_umount`/`sb_pivotroot`), self-defense guards (`task_kill`/`bpf` with dual 3-arg/4-arg ABI selection, xattr guards, `file_ioctl` including `FS_IOC_ENABLE_VERITY`), Warden self-cgroup control pinning and drift detection, container `AF_PACKET`/`AF_XDP`/`SOCK_RAW` socket blocking, `file_receive` FD-passing guards, kernelfs mount exemptions, verified sticky-origin and ancestor-name classification, atomic staged quarantine rollback with cleanup, fail-closed kernel executable binding, anonymous executable tainting, canonical XDP allowlist and shun boundaries, isolated priority spool channels, coalesced SIGHUP handling, read-only OS hardening posture, dm-verity fail-closed boundaries, and nested-cgroup protected-PID freeze refusal.
>
> **Five guest-kernel rows were executed on that frozen artifact/object and passed: 253 PASS / 0 FAIL / 0 BLOCKED each (1,265 PASS / 0 FAIL / 0 BLOCKED total)** on Debian 12, Debian 13, Rocky Linux 9.9, Ubuntu 22.04 and Ubuntu 24.04 (18 guest-row + 14 armed egress + 16 inode guard + 9 baseline kill responder + 196 twenty-eight-hook LSM checks per guest; one explicit `NOT_RUN` containment-armed `lsm/socket_create` check per guest is not counted as PASS). That evidence applies only to the frozen artifact/object and must not be carried forward as qualification of the current Release Candidate 9 object. All remaining rows — bare-host row, standalone exhaustive egress matrix, standalone kill-responder edge matrix, real host containment, deep remote actions, Phase 2 posture, live WardenCloud/SENTINEL delivery, E-09 forced insert refusal, clean-host installer/operator row and 24 h soak — remain `NOT_RUN` on the frozen artifact/object, and that evidence does not transfer to the current rebuilt working-tree object (where the five guest rows were separately executed from scratch and passed 253 PASS / 0 FAIL / 0 BLOCKED each, 1,265 PASS total; the standalone egress 96/96 and kill-responder 49/49 matrices `PASS` on one Debian 12 guest; the rebuilt object's `warden_egress_pkt` passed a kernel-7.0 verifier-load diagnostic; the bare-host row passed 57 PASS / 0 FAIL / 0 BLOCKED / 0 SKIPPED with host config unchanged; the clean-host installer/operator row failed its pre-reboot phase 57 PASS / 4 FAIL / 0 BLOCKED / 0 SKIPPED on four `systemctl reload` checks with post-reboot `NOT_RUN`; and every remaining row is `NOT_RUN`), so the candidate is still explicitly not qualified. The frozen portable candidate binary is not tagged, packaged, published or recorded as a qualification artifact. All earlier rc.8 builds and objects — including the Wave-4 local binary `99fcaf4e…` / object `9dab3b20…`, the host-built candidate `a66ac5a5…` (10,050,080 bytes, `GLIBC_2.39`, never qualified), loader-rejected `86608833…`, verifier-rejected `dcf413fb…` / object `1885a842…`, intermediate artifacts `b528f1b9…`, `4fb6df36…`, `4b6ecf7b…` / object `8a420213…`, `eecf464b…` / object `17624b5d…` and verifier-failed object `9a94a653…` — are superseded and must not be paired with the frozen final artifact or object. Historical rc.6 artifact `80828fb0…` / object `241dd44b…` five guest rows (655 PASS / 0 FAIL / 0 BLOCKED, 131 per guest including eight-hook 74/74 each), bare-host row (57 PASS / 0 FAIL / 0 BLOCKED with host config isolated; raw host-config run 57 PASS / 1 FAIL preserved, not counted as PASS), real host containment (168 PASS / 0 FAIL / 0 BLOCKED on one Debian 13 disposable VM), kill-responder edge matrix (49/49 per guest) and exhaustive egress matrix (96/96 per guest) apply **only** to that rc.6 object and must not be carried forward. The rc.2 24 h soak `soak.cpu` FAIL and the rc.3 short-soak `soak.ring_drops` FAIL are preserved for their own objects. Production remains `NOT QUALIFIED`.

<p align="center">
  <img src="docs/assets/warden-architecture.jpg" alt="WARDEN architecture diagram showing Linux CO-RE eBPF kernel sensors feeding the Rust agent, host and container-related telemetry, and optional Cloud, SIEM, and metrics integration paths." width="100%" />
</p>
<p align="center">
  <sub>Conceptual architecture: this diagram is not a claim that every sensor is attached or every external integration is qualified. See the capability reference and known limitations for exact boundaries.</sub>
</p>

## Explore WARDEN

- **[Why WARDEN](#why-warden)** — core engineering design and defensive boundaries.
- **[Example finding](#example-finding)** — real JSON schema emitted by the Rust detection engine.
- **[Quick start](#quick-start)** — verify prebuilt packages or build from source for read-only preflight checks.
- **[What WARDEN focuses on](#what-warden-focuses-on)** — detection domains and full 75-program kernel sensor inventory.
- **[Kernel compatibility evidence](#kernel-compatibility-evidence)** — the current rebuilt working-tree object `c050b2e6…` has not been requalified as a whole: its five executed rc.9 guest-kernel rows passed 253 PASS / 0 FAIL / 0 BLOCKED each (1,265 PASS total), the standalone egress (96/96) and kill-responder (49/49) matrices `PASS` on one Debian 12 guest, the rebuilt object's `warden_egress_pkt` passed a kernel-7.0 verifier-load diagnostic (`LOAD OK`, not a qualification row), the bare-host qualification row `PASS`ed 57/0/0/0 with host config unchanged on host kernel `7.0.0-15-generic`, the clean-host installer/operator row `FAIL`ed its pre-reboot phase 57 PASS / 4 FAIL / 0 BLOCKED / 0 SKIPPED on four `systemctl reload` checks (post-reboot `NOT_RUN`), and every remaining unexecuted privileged row is `NOT_RUN`; the frozen Release Candidate 8 artifact `034c7517…` / historical object `de280808…` has five guest-kernel rows PASS (253/0/0 each; 1,265 PASS total) that apply only to that frozen artifact/object; the historical rc.6 five-guest matrix and bare-host row remain for that prior object only.
- **[Architecture & ecosystem](#architecture--ecosystem)** — standalone GPL-2.0 Agent vs. optional `WardenCloud` boundary.
- **[Security & contributing](#get-involved)** — reporting vulnerabilities, evaluation, and contributing.

## Why WARDEN

- **Portable CO-RE eBPF, zero kernel modules:** Compiles a single Rust agent (the unpublished, unqualified rc.9 candidate binary is `11,158,400` bytes with max `GLIBC_2.34`, pinned `rustls`/`ring` and no `libssl`/`libcrypto` linkage; the frozen rc.8 candidate binary was `~9.8 MB` with max `GLIBC_2.34` and dynamic host OpenSSL 3 linkage) with an embedded CO-RE eBPF object. No DKMS, kernel modules, or per-host header compilation required.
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

**Prerequisites:** Rust/Cargo 1.88+, GNU Make, and Clang with a BPF target (`bpftool` is needed only when regenerating `bpf/vmlinux.h`; the OpenSSL CLI is needed only for TLS/signature test fixtures). The unqualified rc.9 working tree no longer links host OpenSSL 3, though the binary is still not fully static. See the [build reference](README_TECHNICAL_REFERENCE.md#build) for platform details.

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

For live evaluation, use an isolated, disposable VM with recovery access and read the [known limitations](docs/release/WARDEN_FINAL_KNOWN_LIMITATIONS.md), [public live runbook](docs/release/WARDEN_PUBLIC_LIVE_RUNBOOK.md), and [operator handoff](docs/release/WARDEN_FINAL_OPERATOR_HANDOFF.md) first. **Enable response or enforcement only in an isolated, disposable evaluation environment.**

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
<summary><strong>Advanced: kernel sensor inventory (75 logical programs + 6 ABI variants + 9 fentry fast-paths)</strong></summary>

The embedded ELF object contains **90 program entries** across 84 program sections: the 75 logical programs below, six cross-kernel ABI compatibility variants (`warden_guard_inode_setattr_legacy`, `warden_vol_udp_in_legacy`, `warden_vol_udp6_in_legacy`, `warden_guard_inode_setxattr_legacy`, `warden_guard_inode_removexattr_legacy`, and `warden_guard_bpf_kernel`), and nine `fentry` fast-path trampolines (`commit_creds`, `security_file_mprotect`, `security_inode_create`, `security_inode_rename`, `security_inode_unlink`, `security_ptrace_access_check`, `security_socket_connect`, `security_task_kill`, `wake_up_new_task`). The ABI variants preserve compatibility across kernel differences and the `fentry` entries are alternate attach paths for existing hook bodies; neither group is an additional logical sensor. See the [technical reference](README_TECHNICAL_REFERENCE.md#what-it-detects-today) for per-program behavior and limitations.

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
| `kprobe/security_sb_pivotroot` | `endpoint:mount` (`pivot_root(2)` container root swaps) |
| `kprobe/security_sb_umount` | `endpoint:mount` (`umount2(2)` filesystem/tracefs detach) |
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
| `lsm/bprm_check_security` | `endpoint:access_denied` (tracks/taints unsafe exec against `WARDEN_GUARD_REQUIRE_EXE` pinning) |
| `lsm/task_prctl` | `endpoint:access_denied` (taints/denies `PR_SET_MM_EXE_FILE` spoofing against guarded binaries) |
| `lsm/ptrace_access_check` | `endpoint:ptrace` (optional armed `-EPERM` denial for `PTRACE_MODE_ATTACH` against protected PIDs) |
| `lsm/ptrace_traceme` | `endpoint:ptrace` (optional armed `-EPERM` denial for `PTRACE_TRACEME` on protected PIDs) |
| `lsm/file_receive` | `endpoint:bpf_load` (detects cross-process `SCM_RIGHTS` `io_uring` FD transfers) |
| `lsm/bpf_map` | `endpoint:access_denied` (unconditionally denies foreign write-capable access to Warden's own BPF maps and emits a `WARDEN_BPFLOAD` record) |
| `lsm/bprm_committing_creds` | `endpoint:access_denied` (clears or preserves per-task unsafe-exec taint at exec commit; internal taint state, no direct finding) |
| `lsm/task_alloc` | `endpoint:access_denied` (propagates parent per-task taint to a newly allocated child task; internal taint state) |
| `lsm/sb_mount` | `endpoint:access_denied` (denies mounting over a guarded inode or an ancestor directory by non-Warden actors when armed) |
| `lsm/move_mount` | `endpoint:access_denied` (denies `move_mount` onto a guarded inode or ancestor path by non-Warden actors when armed) |
| `lsm/sb_umount` | `endpoint:access_denied` (denies unmounting a mount rooted at a guarded inode or ancestor path by non-Warden actors when armed) |
| `lsm/socket_create` | `endpoint:access_denied` (denies non-Warden `AF_PACKET`, `AF_XDP`, `AF_VSOCK` and `SOCK_RAW` socket creation while containment is armed) |
| `lsm/socket_sendmsg` | `endpoint:access_denied` (containment-only guard that re-checks pre-armed `AF_PACKET`/`AF_XDP`/`AF_VSOCK`/`SOCK_RAW` sockets on sendmsg) |
| `lsm/netlink_send` | `endpoint:access_denied` (containment-only guard blocking route-netlink `RTM_NEWLINK`/`RTM_SETLINK` requests carrying `IFLA_XDP` while armed) |

**Egress boundary:** Optional egress blocking hooks are **disabled by default**. They attach only when `[egress] enabled = true` targets an isolated cgroup, operate in shadow mode while `arm = false`, and deny traffic only when `arm = true` and an exact rule matches.

Not every sensor emits an `endpoint:*` finding: some feed paired sensors, and others emit journal or statistics output only.

</details>

## Kernel compatibility evidence

The frozen Release Candidate 8 artifact is the unpublished, unqualified portable candidate binary `target/release/warden` (9,897,368 bytes, SHA-256 `034c7517fdcad697bee6bed4d2c3f0c4bf3fce50fb7f3fed00c34eec9f46a10a`), built from `main` at `bb90fb6` inside an Ubuntu 22.04.5 container (highest required symbol `GLIBC_2.34`), and embeds the historical object `de280808…` (2,321,824 bytes, FNV-1a `a0bc87a7299d31ab`; superseded `bpf/.built-from` source digest `709f8c8c…`). That frozen artifact/object was executed on five guest-kernel rows and passed **253 PASS / 0 FAIL / 0 BLOCKED on each (1,265 PASS / 0 FAIL / 0 BLOCKED total)** covering Debian 12 `6.1.0-58-amd64`, Debian 13 `6.12.121+deb13-amd64`, Rocky Linux 9.9 `5.14.0-741.34.1.el9_9.x86_64`, Ubuntu 22.04 `5.15.0-208-generic` and Ubuntu 24.04 `6.8.0-155-generic`; each row comprises `guest_row.sh` 18, armed egress 14, inode guard 16, baseline kill responder 9 and the twenty-eight-hook LSM matrix 196, with one explicit `NOT_RUN` containment-armed `lsm/socket_create` line per guest not counted as PASS.

That frozen evidence applies only to the frozen artifact/object and must not be carried forward as qualification of the current Release Candidate 9 object.

The unpublished, unqualified portable rc.9 candidate binary `target/release/warden` (11,158,400 bytes, SHA-256 `93456cbe186aa904cb8e4177ff5f2efae9b4fe73c9e1dc51ba9feeee27ed46b4`, highest required symbol `GLIBC_2.34`, no `libssl`/`libcrypto` linkage) embeds this object and has not been qualified.

The current rebuilt working-tree object is 2,249,120 bytes, SHA-256 `c050b2e61ce9b66f0e5545956398e2cd04d8f245cee4fb4df3adb1da842d4db6`, FNV-1a `c05189a4cf75ef6d` (`bpf/.built-from` source digest `2b64f01cdfd2cd7fd4df3e569d9b9a827b455c0dd144a35455354819714f4be3`; 84 program sections / 90 program symbols / 75 logical programs / thirty BPF-LSM hooks) and has **not been requalified** as a whole. On the current rc.9 artifact/object the five guest-kernel rows were separately executed from scratch and all **passed: 253 PASS / 0 FAIL / 0 BLOCKED each (1,265 PASS / 0 FAIL / 0 BLOCKED total)** on Debian 12 `6.1.0-59-amd64`, Debian 13 `6.12.122+deb13-amd64`, Rocky Linux 9.9 `5.14.0-741.37.1.el9_9.x86_64`, Ubuntu 22.04 `5.15.0-208-generic` and Ubuntu 24.04 `6.8.0-155-generic`; each row comprises 18 guest-row + 14 armed egress + 16 inode guard + 9 baseline kill responder + 196 thirty-hook BPF-LSM checks (30 hooks attached; one explicit `NOT_RUN` containment-armed `lsm/socket_create` line per guest not counted as PASS). The standalone exhaustive egress matrix `PASS` (96/96) and standalone kill-responder edge matrix `PASS` (49/49) on one Debian 12 guest (`evidence/rc9-kernel-matrix-v3/`), bounded to their own surfaces. The rebuilt object's `warden_egress_pkt` program passed a kernel-7.0 verifier-load diagnostic (`LOAD OK: warden_egress_pkt`, `processed 42774 insns`; `evidence/rc9-kernel-matrix-v3/verifier-load-kernel7/`, not a qualification row). The bare-host qualification row `PASS`ed 57 PASS / 0 FAIL / 0 BLOCKED / 0 SKIPPED with host config unchanged on host kernel `7.0.0-15-generic` (`evidence/rc9-kernel-matrix-v3/bare-host-rc9/`). The clean-host installer/operator row `FAIL`ed its pre-reboot phase on a fresh disposable Debian 13 VM with 57 PASS / 4 FAIL / 0 BLOCKED / 0 SKIPPED (`verdict=FAIL`, post-reboot `NOT_RUN`): all four `systemctl reload` checks failed because the armed self-cgroup guard blocks systemd's reload helper cgroup attach (`status=219/CGROUP`), and the adjacent nominal reload-adjacent PASS checks do not prove reload handling; `evidence/rc9-kernel-matrix-v3/TOTALS.txt` records `pass=1524 fail=4 blocked=0`. The earlier rc.9 bare-host attempts on the superseded rc.9 artifact/object are historical only (`PRQ_05` §0.5). Every remaining unexecuted privileged qualification row — real host containment, deep remote actions, Phase 2 posture, live WardenCloud/SENTINEL delivery, E-09 forced insert refusal and 24 h soak — is `NOT_RUN` on the current Release Candidate 9 object. On the frozen artifact/object the bare-host and other remaining rows are also `NOT_RUN`; production remains `NOT QUALIFIED`. All superseded rc.8 builds and objects are listed in `docs/release/PRQ_05_KERNEL_COMPATIBILITY_MATRIX.md` §1.2.1.

### Historical Release Candidate 6 compatibility evidence (not rc.8 qualification)

The following table is the preserved historical record for the rc.6 artifact (`SHA-256: 80828fb0...`, embedded eBPF object `241dd44b...`). It applies only to that prior object and must not be carried forward as qualification of the current Release Candidate 9 object.

| Distribution | Kernel | PASS | FAIL | BLOCKED | Notes |
|---|---|---:|---:|---:|---|
| Debian 13 | `6.12.121+deb13-amd64` | 131 | 0 | 0 | Full harness; egress 14/14; eight-hook 74/74; inode guard 16/16; kill responder 9/9 |
| Debian 12 | `6.1.0-58-amd64` | 131 | 0 | 0 | Full harness; egress 14/14; eight-hook 74/74; inode guard 16/16; kill responder 9/9 |
| Rocky Linux 9.9 | `5.14.0-741.34.1.el9_9` | 131 | 0 | 0 | Full harness; egress 14/14; eight-hook 74/74; inode guard 16/16; kill responder 9/9 |
| Ubuntu 22.04.5 | `5.15.0-208-generic` | 131 | 0 | 0 | Full harness after enabling `bpf` in the guest LSM list; egress 14/14; eight-hook 74/74 |
| Ubuntu 24.04.5 | `6.8.0-155-generic` | 131 | 0 | 0 | Full harness after enabling `bpf` in the guest LSM list; egress 14/14; eight-hook 74/74 |

A `BLOCKED` or `SKIP` is never counted as a `PASS`. When the rc.6 row was run, the bare-host row on Ubuntu 26.04.1 (`7.0.0-15-generic`) passed **57 PASS / 0 FAIL / 0 BLOCKED** in clean-config isolation; the raw host-config attempt was 57 PASS / 1 FAIL (`selftest.exit` on the pre-existing invalid `/etc/warden/warden.toml`) and is preserved, not counted as PASS; the eight-hook matrix was not run on the bare host. Real host containment, the remaining exhaustive egress and kill-responder edge-case matrices, and the 24 h soak remained `NOT_RUN` or open, so the rc.6 guest matrix was compatibility evidence only, not qualification. Historical rc.1/rc.2/rc.3 tables remain in `PRQ_05`.

## Architecture & ecosystem

- **Standalone GPL-2.0 Agent (this repository):** Rust userspace engine + embedded CO-RE eBPF sensors, runnable standalone with local JSON/SIEM/Prometheus outputs and observe-first defaults.
- **WARDEN Cloud is a separate proprietary product** (`WardenCloud`), not included in this source tree. The Agent includes an integrated client for finding ingestion, dead-man's-switch heartbeats, signed policy/IoC synchronization, and narrowly allowlisted defensive commands over the configured bridge transport. **Live WARDEN Cloud delivery is not qualified in this release candidate**—keep external integrations disabled unless conducting an explicitly authorized, isolated integration test.

For component internals, see [`README_TECHNICAL_REFERENCE.md`](README_TECHNICAL_REFERENCE.md#layout) and [`DESIGN.md`](DESIGN.md).

## Get involved

Contributions are welcome across Rust/eBPF engineering, kernel compatibility testing, detection quality, false-positive analysis, reproducible testing, and deployment ergonomics.

- Start with [**CONTRIBUTING.md**](CONTRIBUTING.md).
- Open a [**GitHub Issue**](https://github.com/SITorch/Warden/issues) for bug reports, kernel compatibility feedback, or evaluation discussions (include kernel version, environment, reproduction steps, and sanitized logs).
- See [**SUPPORT.md**](SUPPORT.md) for current support boundaries.

## Project status & security

- **Release stage:** Experimental Release Candidate 9 (`v0.1.0-rc.9`) unpublished source candidate. The frozen artifact `034c7517…` (9,897,368 bytes, built from `main` at `bb90fb6` inside an Ubuntu 22.04.5 container (highest required symbol `GLIBC_2.34`)) passed five guest-kernel rows 253/0/0 each (1,265 PASS total) on the frozen historical object `de280808…` only; that evidence does not transfer. The current rebuilt working-tree object `c050b2e6…` has not been requalified as a whole: on the current Release Candidate 9 object the five guest-kernel rows were separately executed from scratch and all passed 253 PASS / 0 FAIL / 0 BLOCKED each (1,265 PASS total), the standalone egress (96/96) and kill-responder (49/49) matrices `PASS` on one Debian 12 guest, the rebuilt object's `warden_egress_pkt` passed a kernel-7.0 verifier-load diagnostic (`LOAD OK`, not a qualification row), the bare-host qualification row `PASS`ed 57/0/0/0 with host config unchanged on host kernel `7.0.0-15-generic`, the clean-host installer/operator row `FAIL`ed its pre-reboot phase 57 PASS / 4 FAIL / 0 BLOCKED / 0 SKIPPED on four `systemctl reload` checks (post-reboot `NOT_RUN`), and every remaining unexecuted privileged row is `NOT_RUN`; no rc.9 tag, package, published artifact or qualification record is claimed. The unpublished, unqualified rc.9 candidate binary `target/release/warden` (11,158,400 bytes, SHA-256 `93456cbe186aa904cb8e4177ff5f2efae9b4fe73c9e1dc51ba9feeee27ed46b4`, max `GLIBC_2.34`) has not been qualified. The last published pre-release is `v0.1.0-rc.2` (unsigned packages; canonical artifact hashes in [`docs/release/RELEASE_LEDGER.md`](docs/release/RELEASE_LEDGER.md)).
- **Production qualification:** Not achieved (`NOT QUALIFIED`). On the current rebuilt working-tree object `c050b2e6…` the five guest-kernel rows were separately executed from scratch and all passed 253 PASS / 0 FAIL / 0 BLOCKED each (1,265 PASS total; 30 BPF-LSM hooks attached and 196 thirty-hook checks per guest, with one explicit `NOT_RUN` containment-armed `socket_create` check per guest), and standalone egress (96/96) and kill-responder (49/49) matrices `PASS` on one Debian 12 guest only. The rebuilt object's `warden_egress_pkt` passed a kernel-7.0 verifier-load diagnostic (`LOAD OK`, not a qualification row); the bare-host qualification row `PASS`ed 57/0/0/0 with host config unchanged, the clean-host installer/operator row `FAIL`ed its pre-reboot phase 57 PASS / 4 FAIL / 0 BLOCKED / 0 SKIPPED on four `systemctl reload` checks (post-reboot `NOT_RUN`), and the unexecuted rows — real host containment, deep remote actions, Phase 2 posture, live Cloud/SENTINEL delivery, E-09 forced insert refusal and 24 h soak — remain `NOT_RUN` on the current Release Candidate 9 object. Five guest-kernel rows passed on the frozen Release Candidate 8 artifact/object `034c7517…` / `de280808…` only, and that evidence does not transfer. Full armed-enforcement qualification remains open.
- **Security & limitations:** Report vulnerabilities via [**SECURITY.md**](SECURITY.md) (GitHub Private Vulnerability Reporting is enabled) and review [**Known Limitations**](docs/release/WARDEN_FINAL_KNOWN_LIMITATIONS.md) before live testing.
- **License:** `GPL-2.0-only` ([`LICENSE`](LICENSE)).

**WARDEN** — open-source Linux host security research and engineering.

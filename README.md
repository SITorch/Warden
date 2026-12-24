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
[![Kernel](https://img.shields.io/badge/Linux-5.14%2B%20(7%20distros%20tested)-informational)](#kernel-compatibility-evidence)
[![License](https://img.shields.io/badge/License-GPL--2.0--only-blue)](LICENSE)

**Linux Host Security, Built for Deeper Visibility.**

**WARDEN** is an open-source, observe-first Linux host security agent written in **Rust** and **CO-RE eBPF**. Its current rebuilt embedded ELF object (`2,249,120` bytes) contains **90 program entries** across 84 program sections—75 logical programs, 6 cross-kernel ABI compatibility variants, and 9 `fentry` fast-path trampolines that run the same hook bodies as their kprobe counterparts on kernels with BTF trampoline support and fall back to kprobes—covering process lineage, privilege transitions, persistence, file integrity, kernel/eBPF tampering, container mount boundaries, and network telemetry. Sensor attachment depends on host kernel support and runtime configuration; all optional **BPF-LSM**, **egress**, and **XDP** enforcement hooks are **disabled by default**.

> [!IMPORTANT]
> **EXPERIMENTAL RELEASE CANDIDATE 10 (`v0.1.0-rc.10`) — NOT QUALIFIED**
>
> `v0.1.0-rc.10` is an **unqualified** candidate; no rc.10 tag, package, or qualification record is claimed. Its embedded eBPF object (`2,249,120` bytes) has **not been requalified as a whole**. The five rc.10 guest-kernel rows, standalone egress matrix, kill-responder matrix, bare-host row, and clean-host installer/operator row passed on the exact rc.10 artifact/object. The rc.10 qualification campaign closeout (harness-only amendments 4–7, no artifact/object byte changed, raw earlier/failed attempts preserved) recorded Phase 1 E2E (3/3 rc=0); Phase 2 containment original `PARTIAL` retained and final `PASS` (163 PASS / 0 FAIL / 0 BLOCKED, cleanup PASS, 1 retained note); Phase 3 remote actions original `PARTIAL` retained and final `PASS` (51/51, cleanup PASS); focused posture/CIS `PASS` (5/5, cleanup PASS); Wave-5 OS hardening and tracefs lifecycle `PASS` (27/27, cleanup PASS on one disposable UEFI Debian 13 VM); and Phase 4 FPFN metrics (141/141 units; bounded harness evidence only, not official Phase 4 TP/FN/TN/FP evidence). The 24 h synthetic soak is `IN_PROGRESS` (started 2026-12-23T22:43:37Z, sampling epoch 0 `2026-12-23T22:44:14Z`, planned end `2026-12-24T22:44:14Z`; no result yet and no criterion claimed). Live production WardenCloud/SENTINEL delivery, E-09 forced insert refusal, official Phase 4 TP/FN/TN/FP adjudication, and 24 h real-environment false-positive/availability measurement remain `NOT_RUN`, and the closeout `PASS` rows are bounded to their recorded disposable VM(s), local loopback fixture and one-kernel conditions. **Production remains `NOT QUALIFIED`.** See [Known Limitations](docs/release/WARDEN_FINAL_KNOWN_LIMITATIONS.md) and [PRQ_05](docs/release/PRQ_05_KERNEL_COMPATIBILITY_MATRIX.md) for the exact evidence boundary. Frozen rc.9 (`93456cbe…` / `c050b2e6…`) and rc.8 (`034c7517…` / `de280808…`) evidence applies only to those historical artifacts and objects and does not transfer.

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
- **[Kernel compatibility evidence](#kernel-compatibility-evidence)** — rc.10 results and qualification boundary, with historical rows for earlier objects.
- **[Architecture & ecosystem](#architecture--ecosystem)** — standalone GPL-2.0 Agent vs. optional `WardenCloud` boundary.
- **[Security & contributing](#get-involved)** — reporting vulnerabilities, evaluation, and contributing.

## Why WARDEN

- **Portable CO-RE eBPF, zero kernel modules:** Compiles a single Rust agent (the unqualified rc.10 candidate is `11,155,672` bytes, max `GLIBC_2.34`, pinned `rustls`/`ring`, and no `libssl`/`libcrypto` linkage) with an embedded CO-RE eBPF object. No DKMS, kernel modules, or per-host header compilation required.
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

**Prerequisites:** Rust/Cargo 1.88+, GNU Make, and Clang with a BPF target (`bpftool` is needed only when regenerating `bpf/vmlinux.h`; the OpenSSL CLI is needed only for TLS/signature test fixtures). The unqualified rc.10 working tree no longer links host OpenSSL 3, though the binary is still not fully static. See the [build reference](README_TECHNICAL_REFERENCE.md#build) for platform details.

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
| `lsm/inode_getattr` | `endpoint:access_denied` (optional metadata/stat guard covering `O_PATH` + `fstat`/`statx` inspection of guarded non-directory inodes; directories bypass) |
| `lsm/inode_setxattr` | `endpoint:access_denied` (armed guard on extended-attribute writes to guarded inodes; 6-arg/5-arg program selected from host BTF) |
| `lsm/inode_removexattr` | `endpoint:access_denied` (armed guard on extended-attribute removal from guarded inodes; 3-arg/2-arg program selected from host BTF) |
| `lsm/file_ioctl` | `endpoint:access_denied` (armed guard on attribute-mutating, reflink and verity ioctls targeting guarded inodes, including `FS_IOC_SETFLAGS`, `FS_IOC_FSSETXATTR`, `FICLONE`/`FICLONERANGE`/`FIDEDUPERANGE` and `FS_IOC_ENABLE_VERITY`) |
| `lsm/bprm_check_security` | `endpoint:access_denied` (tracks/taints unsafe exec against `WARDEN_GUARD_REQUIRE_EXE` pinning) |
| `lsm/task_prctl` | `endpoint:access_denied` (taints/denies `PR_SET_MM_EXE_FILE` spoofing against guarded binaries) |
| `lsm/task_kill` | `endpoint:access_denied` (armed guard denying non-exempt fatal/stop signals to Warden and protected PIDs; allows `SIGHUP`/`SIGCHLD`/`SIGCONT`/`SIGWINCH`, self/agent/PID-1 signals, and liveness/kernel-generated signals) |
| `lsm/ptrace_access_check` | `endpoint:ptrace` (optional armed `-EPERM` denial for `PTRACE_MODE_ATTACH` against protected PIDs) |
| `lsm/ptrace_traceme` | `endpoint:ptrace` (optional armed `-EPERM` denial for `PTRACE_TRACEME` on protected PIDs) |
| `lsm/file_receive` | `endpoint:bpf_load` (detects cross-process `SCM_RIGHTS` `io_uring` FD transfers) |
| `lsm/bpf_map` | `endpoint:access_denied` (unconditionally denies foreign write-capable access to Warden's own BPF maps and emits a `WARDEN_BPFLOAD` record) |
| `lsm/bprm_committing_creds` | `endpoint:access_denied` (clears or preserves per-task unsafe-exec taint at exec commit; internal taint state, no direct finding) |
| `lsm/task_alloc` | `endpoint:access_denied` (propagates parent per-task taint to a newly allocated child task; internal taint state) |
| `lsm/sb_mount` | `endpoint:access_denied` (denies mounting over a guarded inode or an ancestor directory by non-Warden actors when armed) |
| `lsm/move_mount` | `endpoint:access_denied` (denies `move_mount` onto a guarded inode or ancestor path by non-Warden actors when armed) |
| `lsm/sb_umount` | `endpoint:access_denied` (denies unmounting a mount rooted at a guarded inode or ancestor path by non-Warden actors when armed) |
| `lsm/sb_pivotroot` | `endpoint:access_denied` (denies `pivot_root(2)` when either the old or new root resolves to a guarded inode or ancestor path by non-Warden actors when armed) |
| `lsm/socket_create` | `endpoint:access_denied` (denies non-Warden `AF_PACKET`, `AF_XDP`, `AF_VSOCK` and `SOCK_RAW` socket creation while containment is armed) |
| `lsm/socket_sendmsg` | `endpoint:access_denied` (containment-only guard that re-checks pre-armed `AF_PACKET`/`AF_XDP`/`AF_VSOCK`/`SOCK_RAW` sockets on sendmsg) |
| `lsm/netlink_send` | `endpoint:access_denied` (containment-only guard blocking route-netlink `RTM_NEWLINK`/`RTM_SETLINK` requests carrying `IFLA_XDP` while armed) |

**Egress boundary:** Optional egress blocking hooks are **disabled by default**. They attach only when `[egress] enabled = true` targets an isolated cgroup, operate in shadow mode while `arm = false`, and deny traffic only when `arm = true` and an exact rule matches.

Not every sensor emits an `endpoint:*` finding: some feed paired sensors, and others emit journal or statistics output only.

</details>

## Kernel compatibility evidence

The unqualified rc.10 portable candidate binary is `target/release/warden` (11,155,672 bytes, SHA-256 `9a08ad491601a9ef9000f371316d7ceef47e1136a985f54b502a8607fe561596`, built with Zig targeting glibc 2.34, no `libssl`/`libcrypto` linkage, reporting `warden 0.1.0-rc.10 — eBPF object 2249120 bytes (fnv-1a c05189a4cf75ef6d)`). It embeds the current rebuilt working-tree object: 2,249,120 bytes, SHA-256 `c050b2e61ce9b66f0e5545956398e2cd04d8f245cee4fb4df3adb1da842d4db6`, FNV-1a `c05189a4cf75ef6d`, source digest `2b64f01cdfd2cd7fd4df3e569d9b9a827b455c0dd144a35455354819714f4be3`.

The current object is **not requalified as a whole**. Executed rc.10 rows on this exact artifact/object are:

| Row | Result |
| --- | --- |
| Five guest-kernel rows (Debian 12, Debian 13, Rocky Linux 9.9, Ubuntu 22.04, Ubuntu 24.04) | **PASS** — 253 PASS / 0 FAIL / 0 BLOCKED each (1,265 PASS total), 30 BPF-LSM hooks attached |
| Standalone exhaustive egress matrix (one Debian 13 guest) | **PASS** — 96/96 |
| Standalone kill-responder edge matrix (one Debian 13 guest) | **PASS** — 49/49 |
| Bare-host qualification row (Debian 13 VM, kernel `6.12.122+deb13-amd64`) | **PASS** — 57 PASS / 0 FAIL / 0 BLOCKED / 0 SKIPPED, host config unchanged |
| Clean-host installer/operator row (fresh Debian 13 VM) | **PASS** — 84 PASS / 0 FAIL / 0 BLOCKED / 0 SKIPPED (preboot 61 + postboot 23 across reboot boot IDs `0dc68e70-7e1f-416e-9c09-45f1a9ece01a` → `2f773b37-1ff8-435b-b74f-51d449238642`) |
| Phase 2 containment closeout (deferred `bpftool` map-read denial recognized as PASS) | **PASS** — 163 PASS / 0 FAIL / 0 BLOCKED, cleanup PASS, 1 retained note (original `PARTIAL` 156/0/4 and attempts 1–3 preserved; `AMENDMENT_4_PHASE2_CONTAINMENT_W8_HI_01.md`; bounded to one disposable Debian 13 VM and local loopback fixture) |
| Phase 3 remote actions closeout (private-namespace symlink fixture) | **PASS** — 51 PASS / 0 FAIL, cleanup PASS (original `PARTIAL` 50/1 preserved; `AMENDMENT_5_PHASE3_SYMLINK_FIXTURE.md`; bounded to one disposable Debian 13 VM and local loopback fixture) |
| Focused posture upload / CIS audit live | **PASS** — 5/5, cleanup PASS (failed attempt 1 timing preserved; `AMENDMENT_6_POSTURE_CIS_LIVE.md`; 283 dpkg packages, CIS score 70 / 18 checks, `os_hardening` baseline upload, full/delta scans, `CIS-AGENT-1` drift, HTTP 400 invalid profile, restore Observe; one disposable Debian 13 VM) |
| Wave-5 OS hardening and tracefs grant lifecycle live | **PASS** — 27/27, cleanup PASS on one disposable UEFI Debian 13 VM (`AMENDMENT_7_WAVE5_OS_HARDENING_TRACEFS_LIVE.md`; real Secure Boot enabled, lockdown integrity, IMA count 81 violations 0 weak `sha1` medium issue, dm-verity unsupported; temporary user/group/helper removed, tracefs restored) |

One explicit containment-armed `lsm/socket_create` check per guest is `NOT_RUN` and not counted as PASS. The rc.10 Phase 4 FPFN run is 141/141 units with 0 blocked and 0 mismatch but is bounded harness execution evidence only, not official Phase 4 TP/FN/TN/FP evidence; official adjudication remains unresolved. The 24 h synthetic soak is `IN_PROGRESS` in disposable VM `w-rc10-closeout-deb13`, pre-registered unchanged in `docs/release/RC10_SOAK_PLAN.md`, started 2026-12-23T22:43:37Z (sampling epoch 0 `2026-12-23T22:44:14Z`, planned end `2026-12-24T22:44:14Z`), staged hashes match and config check rc 0; start evidence is under `evidence/rc10-qualification-campaign/rc10-soak-24h/start/`, no `RESULT.txt` exists yet and no soak criterion is claimed. Live production WardenCloud/SENTINEL delivery, E-09 forced insert refusal, official Phase 4 TP/FN/TN/FP adjudication, and 24 h real-environment false-positive/availability measurement remain `NOT_RUN` on the rc.10 object, and the closeout rows above are bounded to their recorded disposable VM(s), local loopback fixture and one-kernel conditions, so production remains **`NOT QUALIFIED`**. Preserved raw failed intermediate attempts are excluded from PASS totals and documented in `evidence/rc10-kernel-matrix/EXCLUDED-ATTEMPTS.md` with qualification-harness-only `AMENDMENT-001`/`AMENDMENT-002`; no artifact/object byte changed. Exact kernel versions, evidence paths, and historical rows are in [PRQ_05](docs/release/PRQ_05_KERNEL_COMPATIBILITY_MATRIX.md) and [Known Limitations](docs/release/WARDEN_FINAL_KNOWN_LIMITATIONS.md).

Historical rc.9 (`93456cbe…` / `c050b2e6…`), rc.8 (`034c7517…` / `de280808…`), and rc.6 (`80828fb0…` / `241dd44b…`) results are preserved in `PRQ_05` and apply only to those historical artifacts and objects; they do not transfer to rc.10.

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

- **Release stage:** Experimental Release Candidate 10 (`v0.1.0-rc.10`), an unqualified source candidate. The portable candidate binary and embedded object are recorded in [Kernel compatibility evidence](#kernel-compatibility-evidence); canonical published artifact hashes live in [`docs/release/RELEASE_LEDGER.md`](docs/release/RELEASE_LEDGER.md). The last published pre-release is `v0.1.0-rc.2`.
- **Production qualification:** Not achieved (`NOT QUALIFIED`). On rc.10, the five guest-kernel rows, standalone egress (96/96), kill-responder (49/49), bare-host (57/0/0/0), and clean-host installer/operator (84/0/0 across reboot) rows passed on one exact artifact/object; the qualification campaign closeout also recorded bounded `PASS` rows for Phase 2 containment (163/0/0, cleanup PASS, 1 retained note), Phase 3 remote actions (51/51, cleanup PASS), focused posture/CIS (5/5), and Wave-5 OS hardening/tracefs (27/27 on one UEFI VM), while Phase 4 is bounded harness evidence only. The 24 h synthetic soak is `IN_PROGRESS` (no result yet); live production WardenCloud/SENTINEL delivery, E-09 forced insert refusal, official Phase 4 TP/FN/TN/FP adjudication, and 24 h real-environment false-positive/availability measurement are `NOT_RUN`. The closeout rows are bounded to their recorded disposable VM(s) and local loopback fixture. This is not a production-ready EDR/XDR replacement. See [Known Limitations](docs/release/WARDEN_FINAL_KNOWN_LIMITATIONS.md) and [PRQ_05](docs/release/PRQ_05_KERNEL_COMPATIBILITY_MATRIX.md).
- **Security & limitations:** Report vulnerabilities via [**SECURITY.md**](SECURITY.md) (GitHub Private Vulnerability Reporting is enabled) and review [**Known Limitations**](docs/release/WARDEN_FINAL_KNOWN_LIMITATIONS.md) before live testing.
- **License:** `GPL-2.0-only` ([`LICENSE`](LICENSE)).

**WARDEN** — open-source Linux host security research and engineering.

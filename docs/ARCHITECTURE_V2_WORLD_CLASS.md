# Warden V2 — World-Class Linux Runtime Security & XDR Architecture

This document summarizes the advanced multi-layer detection, correlation, active containment, and cryptographic audit architecture integrated into Warden without adding a single external Cargo dependency or introducing `unsafe` Rust code in any new module.

## 1. Multi-Layer Detection & Defense Pipeline

Every kernel ring-buffer event flows through a bounded, deterministic, zero-panic pipeline:

1. **Kernel Sensors & Enforcement (`bpf/warden.bpf.c`)**
   - 84 program sections / 90 eBPF object symbols (75 logical CO-RE programs plus 6 cross-kernel ABI variants and 9 `fentry` fast-path trampolines): 32 observational tracepoints/kprobes/kretprobes including `sched_process_fork`, `sched_process_exit`, `io_uring:io_uring_create`, `security_file_mprotect`, the `security_mmap_file` anonymous `mmap(PROT_WRITE|PROT_EXEC)` guard, and the six `set*id` LSM checks; 6 `fexit` volume hooks; 30 BPF-LSM guarded-file/process-hardening hooks including the optional `lsm/inode_link`, `lsm/sb_pivotroot`, `lsm/task_kill`, dual-arity `lsm/bpf`, xattr guards and `lsm/file_ioctl`; 4 optional `cgroup/sock_addr` egress hooks plus 2 `cgroup_skb` wire taps; and 1 optional XDP ingress shield; verified against `bpf/.built-from` SHA-256 stamps.
2. **Deep Execution, Fileless & LOTL Threat Engine (`src/threat_intel.rs`)**
   - Detects `memfd_create` / `/proc/*/fd/*` fileless execution (`T1620`), `/dev/shm` execution, kernel-thread masquerading (`[kworker/...]` with a real userspace `exe` — `T1036.004`), reverse/bind shells (`T1059.004`), staged pipe-to-shell (`T1105`), `LD_PRELOAD` hijacking (`T1574.006`), container escape CLIs (`T1611`), IMDS/shadow harvesting (`T1552.005`), log/audit wiping (`T1070.002`), and cryptominers (`T1496`).
3. **Future-Ready AI/LLM Agent, Cloud-Native & Supply-Chain Defense (`src/cloud_ai_defense.rs`)**
   - Detects AI/LLM agent & MCP server sandbox breakouts (OWASP LLM06 / Prompt-Injection-to-RCE), Kubernetes ServiceAccount token & secret dumps (`T1552.007`), multi-cloud IMDS/IaC credential theft (AWS/Azure/GCP/Alibaba/DigitalOcean/Terraform — `T1552.005`, also judged at the kernel connect layer so a shell-less agent is not invisible), and package-manager post-install hook abuse (`T1195.002`).
4. **Research-Grade Multi-Model C2 Engine (`src/c2.rs`)**
   - Combines **RITA / Active Countermeasures** composite scoring (Bowley quartile skewness, MADM dispersion, IQR tightness, and normalized Shannon entropy), **Harmonic Periodicity** (`T1029` sleep-masked/skipped-beat beacons), **Fast-Flux / Multi-Redirector Rotating C2** (`T1568`), **Port-Hopping C2** (`T1571`), and **Host-Wide Cross-Process C2 Convergence**.
5. **Deep Network Recon, Exfiltration & Active Containment (`src/net_defense.rs` + `src/quarantine.rs`)**
   - Vertical port-scan & horizontal host-sweep detection (`T1046`), high-risk C2/Tor/Docker-API endpoint classification, outbound volume exfiltration asymmetry (`T1041`), and a **closed-loop TTL-bounded `QuarantineController`** (`Shadow` by default, `Armed` opt-in, directly integrated with `src/egress.rs`, rate-limited to 16/min, capped at 256 entries, with anti-self-lockout guardrails and emergency disarm).
6. **Protocol Metadata Intelligence (`src/dpi_meta.rs`)**
   - Pure-Rust, bounds-checked **TLS ClientHello / JA4 Fingerprint** parser (SNI, ALPN, RFC 8701 GREASE filtering, IP-literal SNI detection) and **RFC 1035 DNS Wire Parser** with **DGA (`T1568.002`)** and **DNS Tunneling (`T1071.004`)** detection.
7. **Kernel Rootkit & Integrity Deep Analyzer (`src/rootkit_defense.rs`)**
   - Analyzes eBPF loads from ephemeral/deleted binaries (BPFDoor/Symbiote/VoidLink patterns — `T1014`), known LKM rootkit families & tainted non-kmod loaders (`T1547.006`), host block-device/cgroup mount escapes (`T1611`), high-value daemon `ptrace` injection (`T1055.008`), and ephemeral binary privilege escalation (`T1068`).
8. **Multi-Signal Ransomware & Recovery Protection (`src/ransomware_defense.rs`)**
   - Cross-directory destructive sweep velocity, modern ransomware extension detection, ransom-note drop detection (`T1486`), and backup/snapshot destruction (`zfs destroy`, `lvremove`, `btrfs subvolume delete`, `restic forget --prune`, `borg delete` — `T1490`).
9. **Streaming Behavioral Baseline & Anomaly Engine (`src/anomaly.rs`)**
   - O(1) memory Welford online mean/variance Z-score burst detection and per-service novel-executable baseline alerts (`T1204`).
10. **Multi-Hop Process Lineage (`src/lineage.rs`) + Cross-Domain Kill-Chain Correlator (`src/threat_intel.rs`)**
    - Reconstructs up to 8 ancestor hops (cycle-guarded and PID-reuse-safe), detects web/database-to-shell exploitation chains (`T1190`/`T1059`), feeds full ancestor lineage into `KillChainCorrelator` to escalate multi-tactic intrusions to `Critical`, and groups distinct reconnaissance children per `(uid, immediate parent)` with `ReconBurstTracker`. Taint lineage gives high-confidence sensitivity markers a 24-hour TTL; all three current sources (guarded-key access, RWX staging and ptrace injection) fall in that class, so a low-and-slow actor cannot wash taint by sleeping.
11. **Tamper-Evident Cryptographic Audit Chain (`src/audit_chain.rs`)**
    - Seals every emitted finding into a monotonic SHA-256 / optional HMAC-SHA256 hash chain (`detail["audit_chain"]`) verifiable offline via `verify_chain()`.
12. **Canonical Process Identity, Binary Provenance & Kernel Integrity (`src/process_identity.rs`, `src/binary_provenance.rs`, `src/kernel_integrity.rs`)**
    - Tracks PID-reuse-safe `(pid, starttime)` lifecycles, open-first FD-anchored ELF Build-ID / `dpkg` / `apk` / SUID / file-capability / IMA / `fs-verity` provenance with verified-tier cache retention, and kernel lockdown/taint/LSM/kallsyms integrity drift.
13. **File-Backed Threat Intelligence, Custom TOML Rules & Enterprise SIEM Export (`src/ioc_engine.rs`, `src/rule_engine.rs`, `src/siem_export.rs`, `src/enterprise_guard.rs`, `src/fleet_context.rs`)**
    - Transactional `SIGHUP` hot-reload of SHA-256-provenanced IoC feeds and TOML rule packs with hard `Read::take` caps, alert-storm token-bucket budgeting, Kubernetes/container cgroup attribution, and injection-safe OCSF v1.1 / CEF / Prometheus OpenMetrics exporters.

## 2. Engineering & Safety Invariants

- **Minimal Cargo dependency tree** (`Cargo.lock` locked; 12 direct dependencies: `aya`, `aya-obj`, `anyhow`, `libc`, `serde`, `serde_json`, `toml`, `signal-hook`, `log`, `env_logger`, plus pinned `ring` and `rustls` for the rc.10 crypto boundary).
- **Zero `.unwrap()` calls** in all production Rust code across `src/`.
- **Safe-by-Default:** `mode = "observe"`, `enforce.arm = false`, `QuarantineMode::Shadow`, and heuristic/correlation rules never trigger automatic `SIGKILL`.
- **Hardened Transport & Installer:** TLS 1.2+ floor through pinned `rustls`/`ring` (no dynamic OpenSSL linkage in the rc.10 working tree), explicit CA trust, hostname verification, symlink rejection on TLS keys, HMAC buffer zeroization + constant-time verification, and full `warden-deadman@.service` parity in `scripts/install_wizard.sh`.

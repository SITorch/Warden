# WARDEN

<p align="center">
  <img src="docs/assets/warden-primary.svg" alt="WARDEN" width="360">
</p>

<p align="center">
  <strong>Linux host security through kernel-level visibility.</strong><br>
  Rust userspace · CO-RE eBPF sensors · Observe-first defaults
</p>

<p align="center">
  <a href="https://github.com/SITorch/Warden/actions/workflows/ci.yml"><img src="https://github.com/SITorch/Warden/actions/workflows/ci.yml/badge.svg" alt="WARDEN CI"></a>
  <img src="https://img.shields.io/badge/version-0.1.0--beta.2-e0b748" alt="Version 0.1.0-beta.2">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--2.0--only-blue" alt="GPL-2.0-only"></a>
</p>

> **Experimental Beta 2 · Not production qualified**
>
> The current public source candidate is v0.1.0-beta.2. WARDEN is an experimental, observe-first Linux host security agent. Current-object privileged requalification, the full enforcement matrix, multi-kernel validation, long-duration soak, and production qualification remain incomplete. Do not treat this repository as a production-ready EDR/XDR replacement. Start with the [authoritative Beta 2 limitations](docs/release/WARDEN_FINAL_KNOWN_LIMITATIONS.md).

WARDEN combines selected Linux kernel telemetry with a Rust userspace detection and policy engine. It is intended to help operators understand process, privilege, network, persistence, file-integrity, mount, and kernel-program activity on a Linux host.

## At a glance

- **42 embedded CO-RE eBPF programs** in the current public object:
  - 26 observational tracepoint, kprobe, and kretprobe sensors;
  - 6 fexit network-volume counters;
  - 6 BPF-LSM guarded-file programs;
  - 4 optional cgroup egress hooks, disabled by default.
- **Rust userspace agent** loads the object through Aya, decodes events, evaluates detections, and manages local reporting and explicitly configured response paths.
- **Observe-first defaults:** process-kill response, guarded-file denial, and cgroup egress denial are not armed by the public example configuration.
- **Standalone operation:** local evaluation does not require WARDEN Cloud or SENTINEL.

The inventory is a structural description of the embedded object, not a claim that every hook is attached or live-qualified on every kernel. See the [technical reference](README_TECHNICAL_REFERENCE.md) and [coverage matrix](docs/security/warden_coverage_matrix.md).

## Architecture

<img src="docs/assets/warden-architecture.svg" alt="WARDEN architecture: selected Linux kernel sensors feed the Rust userspace agent; local reporting is available by default and external integrations are optional." width="100%">

The kernel programs emit bounded event records and maintain selected maps/counters. The Rust agent performs decoding, detection, correlation, policy evaluation, and reporting. Some kernel hooks are optional and attach only when explicitly configured.

## What WARDEN observes

| Area | Current focus |
|---|---|
| Process activity | Process execution and selected fork/exit lineage events |
| Privilege activity | Credential changes and selected set*id attempts |
| Network activity | Connect intent, selected connect outcomes, listeners, accepted TCP flows, and optional cgroup-scoped egress policy |
| File and persistence activity | Selected file/inode operations and configured persistence-related paths |
| Host and kernel integrity | Selected mount activity, kernel-module loads, and eBPF-program loads |
| Volume telemetry | Optional per-cgroup socket-operation counters |

These are bounded observation surfaces, not complete coverage of every technique or operating-system event. Findings may be direct observations or bounded correlations; the [advanced detection gap matrix](docs/security/WARDEN_ADVANCED_DETECTION_GAP_MATRIX.md) distinguishes those evidence classes.

## Safety and capability boundaries

WARDEN has three separate response/enforcement axes. They are opt-in and must not be conflated:

- **Userspace response:** process termination requires enforce mode and an explicitly enabled responder. Identity checks and documented limitations still apply.
- **BPF-LSM file/inode guards:** denial requires the relevant BPF-LSM support, explicit guarded-file policy, and arming. This is not whole-filesystem protection.
- **cgroup egress denial:** the optional hooks are disabled by default. They attach only to a validated, named cgroup and deny only when armed and an exact rule matches. This is not a host-wide firewall.

WARDEN does **not** claim full-host firewalling, universal kernel compatibility, complete EDR/XDR coverage, DNS/TLS payload inspection, zero event loss, or production qualification. A green unprivileged test suite does not qualify privileged kernel enforcement.

## Build and evaluate

The safest first evaluation is a disposable Linux lab. The [Getting Started guide](docs/GETTING_STARTED.md) covers prerequisites, build, read-only checks, deterministic simulation, and test boundaries.

    git clone https://github.com/SITorch/Warden.git
    cd Warden

    # Build the CO-RE object and Rust agent.
    make

    # Validate the public example configuration without starting the service.
    ./target/release/warden --config config/warden.example.toml --config-validate --strict

    # Inspect host capability presence; this does not prove that hooks attached.
    ./target/release/warden --config config/warden.example.toml --doctor

The explain command can also run a deterministic, hypothetical event through the same userspace detector used by the agent. It does not create a kernel event, attach eBPF, or prove that a live sensor would deliver that event.

## Documentation

- [Getting Started](docs/GETTING_STARTED.md) — prerequisites and safe first evaluation
- [Technical Reference](README_TECHNICAL_REFERENCE.md) — sensors, configuration, CLI, architecture, and operations
- [Authoritative Beta 2 limitations](docs/release/WARDEN_FINAL_KNOWN_LIMITATIONS.md) — current evidence boundaries and open qualification items
- [Kernel and network coverage matrix](docs/security/warden_coverage_matrix.md) — what the shipped object does and does not observe or prevent
- [Advanced detection gap matrix](docs/security/WARDEN_ADVANCED_DETECTION_GAP_MATRIX.md) — direct observation, correlation, partial coverage, and unsupported areas
- [Security Policy](SECURITY.md) — private vulnerability reporting and supported versions
- [Contributing](CONTRIBUTING.md) — development and review expectations
- [Support boundaries](SUPPORT.md)

## WARDEN Agent and WARDEN Cloud

This public repository contains the **GPL-2.0-only WARDEN Agent**. It includes an optional Agent-side client for a WARDEN Cloud control plane, but **does not contain the WARDEN Cloud service**. WARDEN Cloud is a separate proprietary product; its deployment, availability, commercial terms, and qualification are separate from this repository and will be communicated independently.

The optional SENTINEL-compatible delivery interface is also separate from local Agent operation. Neither live WARDEN Cloud nor SENTINEL delivery is production-qualified in this Beta 2 candidate. Do not infer Cloud features, service availability, or production guarantees from the presence of the Agent-side client.

## Project status

- **Version:** v0.1.0-beta.2
- **Stage:** Experimental Beta 2
- **Production qualification:** Not achieved
- **Current-object privileged requalification:** NOT_RUN
- **License:** GPL-2.0-only

WARDEN is built for careful evaluation and transparent engineering. Contributions that improve detection quality, kernel compatibility, reproducibility, documentation, and operator safety are welcome.

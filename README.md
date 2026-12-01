# WARDEN

**Linux Host Security, Built for Deeper Visibility.**

WARDEN is an open-source Linux host security agent built with **Rust and eBPF**. It collects host-level telemetry and analyzes activity across process execution, privileges, persistence, file integrity, and network behavior.

> **EXPERIMENTAL ALPHA — NOT PRODUCTION QUALIFIED**
>
> WARDEN is under active development. Kernel compatibility, live-environment validation, and production qualification remain limited. It is not a production-ready EDR/XDR replacement. Review the [known limitations](docs/release/WARDEN_FINAL_KNOWN_LIMITATIONS.md) and [Alpha release notes](docs/release/WARDEN_ALPHA_RELEASE_NOTES.md) before evaluating or deploying it.

[![GitHub](https://img.shields.io/badge/GitHub-SITorch%2FWarden-181717?logo=github)](https://github.com/SITorch/Warden)
[![Language](https://img.shields.io/badge/Rust-eBPF-orange)](https://github.com/SITorch/Warden)
[![License](https://img.shields.io/badge/License-GPL--2.0--only-blue)](LICENSE)

---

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

## How it is built

- **Rust userspace agent** for event processing, enrichment, detection, configuration, and reporting.
- **eBPF instrumentation** for selected kernel-level telemetry.
- **Observe-first approach** with response and enforcement features disabled or opt-in by default, subject to their individual configuration and limitations.

WARDEN is a standalone project. It can optionally integrate with a SENTINEL-compatible ingest endpoint, but live SENTINEL delivery is **not qualified** in this Alpha. Local-only reporting is supported; no external platform is required for local checks.

## Getting started

WARDEN is intended for Linux environments. Before building or running it, review the platform requirements and operational boundaries in the documentation.

1. Read the [Alpha release notes](docs/release/WARDEN_ALPHA_RELEASE_NOTES.md).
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

WARDEN is currently an experimental open-source project. **Commercial support, service-level commitments, production deployment guarantees, and enterprise readiness are not currently offered or implied.** Any future collaboration should begin with a scoped technical evaluation.

See [SUPPORT.md](SUPPORT.md) for the current support boundaries.

## Project status and security

- **Release stage:** Experimental Alpha
- **Production qualification:** Not achieved
- **Kernel/live validation:** Limited; consult the current evidence and limitations
- **License:** GPL-2.0-only

For vulnerability reporting and the project's security policy, see [SECURITY.md](SECURITY.md). For operational limitations, see the [known limitations](docs/release/WARDEN_FINAL_KNOWN_LIMITATIONS.md).

---

**WARDEN** — open-source Linux host security research and engineering.

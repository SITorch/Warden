# WARDEN

**Linux Host Security, Built for Deeper Visibility.**

WARDEN is an experimental, open-source Linux host security agent combining a Rust userspace engine with eBPF/BPF-LSM kernel telemetry. It is designed to help security-minded Linux users and engineers understand important host activity through structured, contextual security signals.

[![Experimental Alpha](https://img.shields.io/badge/status-experimental%20alpha-B49A63)](#project-status)
[![Linux](https://img.shields.io/badge/platform-Linux-111111)](#)
[![Rust](https://img.shields.io/badge/userspace-Rust-111111)](#)
[![eBPF](https://img.shields.io/badge/kernel-eBPF-111111)](#)
[![License: GPL v2](https://img.shields.io/badge/license-GPL--2.0--only-111111)](LICENSE)

> **Experimental Alpha — not production-qualified.** WARDEN is not a production-ready EDR/XDR replacement. Kernel compatibility, live-environment coverage, long-duration reliability, and production qualification remain incomplete. Review the [known limitations](docs/release/WARDEN_FINAL_KNOWN_LIMITATIONS.md) before evaluating or deploying it.

---

## Why WARDEN

Host security depends on more than collecting isolated events. Useful security visibility requires context: what a process did, which privileges it used, what changed on the host, and how activity relates across system and network boundaries.

WARDEN is being developed around that idea: **observe first, build context, and make limitations visible.**

## Areas of focus

- **Process and execution activity** — visibility into process execution and related behavior.
- **Credential and privilege activity** — monitoring selected privilege-related changes and operations.
- **Persistence and host integrity** — signals associated with persistence changes and potentially destructive file activity.
- **Network behavior** — connection and listener activity with process attribution where supported.
- **Kernel and security-surface changes** — visibility into selected module, BPF, and other security-relevant activity.
- **Event delivery and analysis** — structured findings, local reporting, and optional integration paths.

Coverage varies by event type and environment. These areas are not a claim of complete detection coverage. See the [detailed capability and validation documentation](docs/technical/WARDEN_TECHNICAL_REFERENCE.md) and [known limitations](docs/release/WARDEN_FINAL_KNOWN_LIMITATIONS.md).

## Explore WARDEN

| I want to… | Start here |
|---|---|
| Understand the design and internals | [Architecture and technical reference](docs/technical/WARDEN_TECHNICAL_REFERENCE.md) |
| Review current detection coverage | [Security coverage matrix](docs/security/warden_coverage_matrix.md) |
| Understand threats and assumptions | [Threat model](docs/security/warden_threat_model.md) |
| Build and run the current source | [Build and run guide](docs/technical/WARDEN_TECHNICAL_REFERENCE.md#build) |
| Configure the agent | [Configuration reference](docs/technical/WARDEN_TECHNICAL_REFERENCE.md#configuration) |
| Review limitations before testing | [Known limitations](docs/release/WARDEN_FINAL_KNOWN_LIMITATIONS.md) |
| Review Alpha status | [Alpha release notes](docs/release/WARDEN_ALPHA_RELEASE_NOTES.md) |
| Understand installation and recovery | [Operator handoff](docs/release/WARDEN_FINAL_OPERATOR_HANDOFF.md) |

## Get involved

WARDEN is an open-source engineering project and welcomes thoughtful technical review and contributions.

- **Developers:** explore the code, architecture, and [contribution guide](CONTRIBUTING.md).
- **Linux and security practitioners:** review the [coverage matrix](docs/security/warden_coverage_matrix.md), test in an isolated lab, and report reproducible findings.
- **Researchers and evaluators:** examine the [threat model](docs/security/warden_threat_model.md), validation evidence, and known limitations.
- **Potential collaborators:** open a GitHub issue for a concrete technical discussion or contribution proposal. Please do not include sensitive vulnerability details in public issues; consult [SECURITY.md](SECURITY.md) first.

Useful starting points:
- [Open issues](https://github.com/SITorch/Warden/issues)
- [Contribution guide](CONTRIBUTING.md)
- [Support boundaries](SUPPORT.md)
- [Security policy](SECURITY.md)

## Project status

WARDEN is currently **Experimental Alpha**. Its default posture is observe-first; enforcement and response capabilities are optional and remain off by default. A passing automated test suite or a successful run in one lab environment does not establish broad kernel compatibility or production readiness.

Before using WARDEN, read:
1. [Known limitations](docs/release/WARDEN_FINAL_KNOWN_LIMITATIONS.md)
2. [Alpha release notes](docs/release/WARDEN_ALPHA_RELEASE_NOTES.md)
3. [Production qualification status](docs/release/WARDEN_FINAL_PRODUCTION_QUALIFICATION.md)

## Technology

- Rust userspace agent
- eBPF and BPF-LSM kernel instrumentation
- Linux host telemetry and event-driven analysis
- GPL-2.0-only — see [LICENSE](LICENSE) and [third-party notices](THIRD_PARTY_NOTICES.md)

## Security

WARDEN runs with elevated privileges and interacts with kernel security mechanisms. Do not deploy it on production systems based solely on this README. For vulnerability reporting instructions and the current private-reporting channel status, read [SECURITY.md](SECURITY.md).

---

**Repository:** [github.com/SITorch/Warden](https://github.com/SITorch/Warden)  
**Status:** Experimental Alpha · Not production-qualified

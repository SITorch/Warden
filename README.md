<p align="center">
  <a href="https://github.com/SITorch/Warden">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="docs/assets/brand/warden-readme-dark.svg" />
      <source media="(prefers-color-scheme: light)" srcset="docs/assets/brand/warden-readme-light.svg" />
      <img alt="WARDEN" src="docs/assets/brand/warden-readme-fallback.svg" height="58" />
    </picture>
  </a>
</p>

<p align="center">
  <a href="https://github.com/SITorch/Warden/releases"><img alt="Pre-release" src="https://img.shields.io/badge/status-pre--release-orange" /></a>
  <a href="https://www.rust-lang.org/"><img alt="Rust" src="https://img.shields.io/badge/Rust-eBPF-181717?logo=rust" /></a>
  <a href="#compatibility"><img alt="Platform" src="https://img.shields.io/badge/platform-Linux-informational" /></a>
  <a href="LICENSE"><img alt="License: GPL-2.0-only" src="https://img.shields.io/badge/License-GPL--2.0--only-blue" /></a>
</p>

<h3 align="center">Deeper visibility. Stronger security for Linux hosts.</h3>

WARDEN is an open-source Linux host security agent built with **Rust** and **CO-RE eBPF**. It observes activity across the kernel and userspace, correlates security-relevant events, and helps identify suspicious behavior involving processes, files, privileges, persistence, and network activity.

Rather than relying on a single source of telemetry, WARDEN combines multiple kernel-level sensors with userspace analysis to build a more useful picture of what is happening on a host. Its design follows an **observe-first** model: monitoring is the default, while response and enforcement features are explicitly opt-in.

<p align="center">
  <img src="docs/assets/warden-architecture.jpg" alt="WARDEN architecture showing eBPF sensors, the Rust agent, and external integrations." width="100%" />
</p>

## Why WARDEN

Linux hosts run workloads with very different security needs, from individual servers to containerized environments. Understanding suspicious activity often requires connecting events that appear unrelated when viewed in isolation.

WARDEN aims to provide that host-level context through a modular security agent:

- **Kernel-aware visibility** into process, file, credential, and network activity.
- **Contextual detection** that correlates related signals instead of treating every event independently.
- **A cautious response model** that keeps observation separate from optional enforcement.
- **A modular architecture** designed to support additional integrations without placing them inside the trusted core.

WARDEN is intended to complement existing security operations and monitoring systems. It is not a replacement for a complete endpoint, network, or cloud security program.

## Core capabilities

| Capability | Description |
| --- | --- |
| **Process monitoring** | Tracks process execution and lineage, with visibility into suspicious execution patterns and activity involving protected processes. |
| **Privilege monitoring** | Observes credential and privilege transitions that may indicate unexpected privilege escalation. |
| **File and integrity signals** | Monitors selected file operations and integrity-related activity, including indicators associated with destructive or ransomware-like behavior. |
| **Network visibility** | Collects host network activity and selected connection metadata to help identify unusual communication patterns. |
| **Persistence monitoring** | Observes selected service, boot, and login-related locations commonly used to maintain access. |
| **Kernel security telemetry** | Tracks selected module, BPF, and other kernel-level security events. |
| **Container awareness** | Includes visibility into selected mount and namespace-related activity. |
| **Event correlation and reporting** | Processes sensor events in userspace and produces structured security findings and operational diagnostics. |
| **Plugin integrations** | Provides an out-of-process plugin foundation for extending the agent with external integrations. |

Actual coverage depends on the running kernel, available kernel features, configuration, and successful attachment of the relevant sensors. Some capabilities are optional or best-effort; consult the technical reference for precise coverage and limitations.

## Architecture

WARDEN separates low-level event collection from security analysis and optional response.

1. **Kernel sensors** use eBPF hooks and supported Linux interfaces to observe selected events close to where they occur.
2. **The Rust agent** receives and processes telemetry, maintains context, correlates related activity, and generates findings.
3. **Policy and response components** handle configured actions separately from observation. Enforcement-related features remain disabled unless explicitly enabled.
4. **External integrations** can extend reporting and workflows through the plugin architecture without becoming part of the trusted core process.

This separation is intended to keep the collection path focused, make security decisions easier to reason about, and reduce the impact of failures in optional components.

## Security model

WARDEN is designed around a few operational principles:

- **Observe first:** passive monitoring is the default. Do not assume that detection automatically blocks an action.
- **Explicit enforcement:** response and enforcement features require deliberate configuration and should be tested in an isolated environment first.
- **Least privilege:** privileged operations and capabilities should remain narrowly scoped.
- **Fail visibly:** unavailable sensors and unsupported kernel capabilities should be reported as degraded or unavailable, not silently presented as active.
- **Isolation of extensions:** plugins run out of process. Their permissions and the operating-system isolation available to them must be evaluated separately.

No single agent can guarantee prevention of every attack. WARDEN should be deployed as one layer in a broader security strategy.

## Getting started

### Download a release

Visit [GitHub Releases](https://github.com/SITorch/Warden/releases) for currently available packages and release-specific installation instructions. Choose the package that matches your distribution and architecture, and review the release notes before installing.

For package-specific details and supported installation options, see the [packaging guide](packaging/README.md).

### Build from source

**Requirements:** Linux, Rust/Cargo 1.88 or newer, GNU Make, and Clang with a BPF target.

```sh
git clone https://github.com/SITorch/Warden.git
cd Warden

make
make check
make test

./target/release/warden --version
./target/release/warden --doctor
```

The commands above build and check the project. They do not install a system service, attach eBPF programs, or enable enforcement. The `--doctor` command reports host capability information; it does not by itself confirm that sensors are attached and collecting events.

For a complete build, configuration, and operational reference, start with the [technical documentation](README_TECHNICAL_REFERENCE.md).

## Compatibility

- **Operating system:** Linux.
- **Published package architecture:** x86_64.
- **Kernel target:** Linux 5.14 or newer, with individual features depending on kernel capabilities and configuration.

Kernel version alone does not guarantee that every sensor or feature is available. Review the [kernel compatibility matrix](docs/release/PRQ_05_KERNEL_COMPATIBILITY_MATRIX.md) and [known limitations](docs/release/WARDEN_FINAL_KNOWN_LIMITATIONS.md) before evaluating WARDEN on a host.

## Documentation

| Resource | Description |
| --- | --- |
| [Technical reference](README_TECHNICAL_REFERENCE.md) | Architecture, sensor coverage, configuration, and operational details. |
| [Packaging guide](packaging/README.md) | Available package formats and installation options. |
| [Evaluation runbook](docs/release/WARDEN_PUBLIC_LIVE_RUNBOOK.md) | Guidance for controlled evaluation and validation. |
| [Kernel compatibility matrix](docs/release/PRQ_05_KERNEL_COMPATIBILITY_MATRIX.md) | Kernel and distribution compatibility evidence. |
| [Known limitations](docs/release/WARDEN_FINAL_KNOWN_LIMITATIONS.md) | Current limitations and feature boundaries. |
| [Security policy](SECURITY.md) | How to report security vulnerabilities. |
| [Contributing guide](CONTRIBUTING.md) | Development setup and contribution guidelines. |

## Project status

WARDEN is pre-release software and is **not production-qualified**. Features, kernel coverage, and operational behavior may change between releases. Evaluate it in a controlled environment before considering broader deployment.

Keep the observe-first defaults during initial evaluation. Test any response or enforcement capability only on an isolated system with a reliable recovery path, and verify the actual sensor status and coverage on the target host.

## License

WARDEN is licensed under [GPL-2.0-only](LICENSE). Third-party notices are available in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

---

<p align="center"><strong>WARDEN</strong> · Open-source Linux host security</p>

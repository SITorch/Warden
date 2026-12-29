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
  <a href="#compatibility"><img alt="Linux" src="https://img.shields.io/badge/platform-Linux-informational" /></a>
  <a href="LICENSE"><img alt="License: GPL-2.0-only" src="https://img.shields.io/badge/License-GPL--2.0--only-blue" /></a>
</p>

<h3 align="center">Deeper visibility. Stronger security for Linux hosts.</h3>

WARDEN is an open-source Linux host security agent built with **Rust** and **CO-RE eBPF**. It monitors kernel and userspace activity, correlates security-relevant signals, and helps identify suspicious behavior across processes, files, privileges, and networks.

WARDEN is designed around an **observe-first** model: monitoring is the default, while response and enforcement capabilities are opt-in.

<p align="center">
  <img src="docs/assets/warden-architecture.jpg" alt="WARDEN architecture showing eBPF sensors, the Rust agent, and external integrations." width="100%" />
</p>

## What WARDEN does

- **Host visibility** — observes process execution, process lineage, privilege changes, file activity, and network behavior.
- **Threat detection** — identifies suspicious patterns associated with persistence, ransomware activity, unauthorized access, and kernel-level threats.
- **Event correlation** — brings related host signals together to provide more useful security context.
- **Integrity and auditing** — supports integrity-focused telemetry and structured audit records.
- **Extensibility** — provides an out-of-process plugin architecture for external integrations.

## Security coverage

| Domain | Examples |
| --- | --- |
| Processes and privileges | Execution, process lineage, privilege transitions |
| Files and integrity | File activity, integrity signals, ransomware-related indicators |
| Network | Connection metadata, network intelligence, optional controls |
| Persistence | Selected service, boot, and login persistence activity |
| Kernel | Module loading, BPF activity, and selected kernel security events |
| Containers | Mount activity and namespace boundaries |

Coverage depends on kernel capabilities, configuration, and successful sensor attachment. WARDEN does not claim complete protection against every threat. See the [technical reference](README_TECHNICAL_REFERENCE.md) for implementation details and coverage boundaries.

## Getting started

### Download

Visit [GitHub Releases](https://github.com/SITorch/Warden/releases) for available packages and installation instructions.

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

The build and checks do not install a service, attach eBPF programs, or enable enforcement. The `--doctor` command reports host capability information; it does not confirm that sensors are attached and collecting events.

## Design principles

- **Observe first:** monitoring is the default; response and enforcement require explicit configuration.
- **Least privilege:** capabilities and privileged operations should remain narrowly scoped.
- **Fail safely:** unsupported capabilities and unavailable sensors must be reported rather than silently treated as active.
- **Modular by design:** the core agent and external integrations remain separate.

## Compatibility

- **Operating system:** Linux
- **Architecture:** x86_64 for currently published packages
- **Kernel:** 5.14 or newer is the current target; individual features may require newer capabilities.

Compatibility varies by kernel and feature. Review the [kernel compatibility matrix](docs/release/PRQ_05_KERNEL_COMPATIBILITY_MATRIX.md) and [known limitations](docs/release/WARDEN_FINAL_KNOWN_LIMITATIONS.md) before evaluation.

## Documentation

- [Technical reference](README_TECHNICAL_REFERENCE.md) — architecture, sensors, configuration, and operational details.
- [Packaging guide](packaging/README.md) — package formats and installation options.
- [Evaluation runbook](docs/release/WARDEN_PUBLIC_LIVE_RUNBOOK.md) — controlled evaluation guidance.
- [Security policy](SECURITY.md) — reporting security vulnerabilities.
- [Contributing guide](CONTRIBUTING.md) — development setup and contribution standards.

WARDEN is pre-release software and is not production-qualified. Evaluate it in a controlled environment. Keep the observe-first defaults, and test response or enforcement only in an isolated system with a reliable recovery path.

## License

WARDEN is licensed under [GPL-2.0-only](LICENSE). Third-party notices are available in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

---

<p align="center"><strong>WARDEN</strong> · Open-source Linux host security</p>

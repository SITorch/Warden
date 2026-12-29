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
  <a href="https://github.com/SITorch/Warden/releases"><img alt="Latest published release: v0.1.0-rc.2" src="https://img.shields.io/badge/Published%20release-v0.1.0--rc.2-orange" /></a>
  <a href="https://www.rust-lang.org/"><img alt="Rust" src="https://img.shields.io/badge/Rust-CO--RE%20eBPF-181717?logo=rust" /></a>
  <a href="#compatibility"><img alt="Linux kernel" src="https://img.shields.io/badge/Linux-kernel%205.14%2B-informational" /></a>
  <a href="LICENSE"><img alt="License: GPL-2.0-only" src="https://img.shields.io/badge/License-GPL--2.0--only-blue" /></a>
</p>

<h3 align="center">Linux host security, built for deeper visibility.</h3>

WARDEN is an open-source Linux host security agent built with **Rust** and **CO-RE eBPF**. It collects kernel-level signals across process, privilege, file, network, and container activity, then correlates them into security findings.

WARDEN is **observe-first**: monitoring is the default, while response and enforcement features are optional and remain disabled unless explicitly configured.

> [!WARNING]
> **Experimental software — not production-qualified.** The latest downloadable packages are **v0.1.0-rc.2**. The newer **rc.14** tree is an unpublished development candidate, not a released tag or installable package. A five-kernel guest matrix passed for the rebuilt rc.14 candidate, but additional qualification work—including soak and real-environment measurements—has not been completed. Review the [known limitations](docs/release/WARDEN_FINAL_KNOWN_LIMITATIONS.md) before evaluation.

<p align="center">
  <img src="docs/assets/warden-architecture.jpg" alt="WARDEN architecture: Linux eBPF sensors feed the Rust agent and optional external integrations." width="100%" />
</p>
<p align="center"><sub>Conceptual architecture. Individual sensors and integrations have different validation levels; see the capability reference and known limitations.</sub></p>

## Why WARDEN

- **Kernel-level visibility:** CO-RE eBPF sensors observe relevant host activity without installing kernel modules.
- **Observe-first operation:** safe monitoring defaults; response and enforcement are opt-in.
- **Correlated findings:** process lineage, privilege changes, persistence signals, file activity, and network context are analyzed together.
- **Integrity-aware telemetry:** structured events, optional hash-chained audit records, and integrations for SIEM and metrics workflows.
- **Extensible architecture:** an out-of-process plugin system keeps integrations separate from the core agent.

## Capabilities

| Area | What WARDEN observes |
| --- | --- |
| Processes and privileges | Process execution and lineage, privilege transitions, and protected-process signals |
| Files and host integrity | File-system activity, integrity signals, and metadata-based ransomware indicators |
| Network activity | Connection and protocol metadata, network-intelligence correlation, and optional network controls |
| Persistence | Selected service, boot, and login persistence activity |
| Kernel security | Module loading, BPF-related activity, io_uring creation, and selected memory-protection events |
| Containers | Mount operations and host/container namespace boundaries |

This is a high-level overview, not a claim of complete threat coverage. Sensor availability depends on the running kernel, configuration, and attachment results. See the [technical reference](README_TECHNICAL_REFERENCE.md#capability-status) for implementation details and coverage boundaries.

## Quick start

### Install a published package

Download the current published pre-release from [GitHub Releases](https://github.com/SITorch/Warden/releases).

Available assets for **v0.1.0-rc.2**:

| Platform | Package |
| --- | --- |
| Debian / Ubuntu (x86_64) | warden_0.1.0.rc.2-1_amd64.deb |
| Rocky / RHEL (x86_64) | warden-0.1.0.rc.2-1.x86_64.rpm |
| Portable Linux (x86_64) | warden-0.1.0-rc.2-linux-x86_64.tar.gz |

For the portable archive, download the archive and SHA256SUMS from the same release, then verify and install:

```sh
release="https://github.com/SITorch/Warden/releases/download/v0.1.0-rc.2"

curl -fLO "$release/warden-0.1.0-rc.2-linux-x86_64.tar.gz"
curl -fLO "$release/SHA256SUMS"
sha256sum -c SHA256SUMS --ignore-missing

tar -xzf warden-0.1.0-rc.2-linux-x86_64.tar.gz
cd warden-0.1.0-rc.2-linux-x86_64
./install.sh --verify-only
sudo ./install.sh --prefix /usr
```

Debian / Ubuntu:

```sh
sudo dpkg -i warden_0.1.0.rc.2-1_amd64.deb
```

Rocky / RHEL:

```sh
sudo rpm -i warden-0.1.0.rc.2-1.x86_64.rpm
```

**Release security note:** rc.2 packages are unsigned. The checksum file detects accidental or mismatched content, but because it is distributed alongside the packages it does not independently prove publisher authenticity. Compare the package digest with the values on the [release page](https://github.com/SITorch/Warden/releases/tag/v0.1.0-rc.2).

Package installation does not enable or start warden.service. Review the [packaging guide](packaging/README.md) before changing service state or system configuration.

### Build from source

The source build performs compilation and read-only checks; it does not install a service, attach eBPF programs, or enable enforcement.

**Prerequisites:** Linux, Rust/Cargo 1.88+, GNU Make, and Clang with a BPF target. bpftool is needed only to regenerate bpf/vmlinux.h.

```sh
git clone https://github.com/SITorch/Warden.git
cd Warden

make
make check
make test

./target/release/warden --version
./target/release/warden --doctor
```

--doctor reports host capability presence; it does not prove that sensors are attached or collecting events. Privileged tests are separately gated and must only be run in a disposable, isolated VM.

## Configuration and operations

- [Technical reference](README_TECHNICAL_REFERENCE.md) — architecture, sensors, configuration, and operational details.
- [Public live-evaluation runbook](docs/release/WARDEN_PUBLIC_LIVE_RUNBOOK.md) — controlled evaluation procedure.
- [Known limitations](docs/release/WARDEN_FINAL_KNOWN_LIMITATIONS.md) — current validation boundaries and unsupported claims.
- [Packaging guide](packaging/README.md) — package formats and installer options.
- [Release ledger](docs/release/RELEASE_LEDGER.md) — published versions, candidate artifacts, and provenance.

Keep the default observe-first configuration when evaluating WARDEN. Test response or enforcement only in an isolated environment with console or out-of-band recovery access.

## Compatibility

- **Operating system:** Linux
- **Architecture:** x86_64 for currently published packages
- **Kernel:** 5.14 or newer is the current target; individual features may require newer kernel capabilities.
- **Userspace:** the published portable candidate targets glibc 2.34 or newer.

Compatibility is not a blanket guarantee. Consult the [kernel compatibility matrix](docs/release/PRQ_05_KERNEL_COMPATIBILITY_MATRIX.md) and [known limitations](docs/release/WARDEN_FINAL_KNOWN_LIMITATIONS.md) for tested environments and feature-specific constraints.

## Project structure

- src/ — Rust agent and userspace subsystems
- bpf/ — CO-RE eBPF programs and shared definitions
- plugins/ — official plugin integrations
- examples/ — example configurations and plugin implementations
- docs/ — architecture, security, operations, and release evidence
- packaging/ — package and installer resources

## Contributing

Contributions are welcome. Before opening a pull request:

1. Read [CONTRIBUTING.md](CONTRIBUTING.md).
2. Search [existing issues](https://github.com/SITorch/Warden/issues) and open one if the change needs discussion.
3. Keep changes focused and include relevant tests or validation evidence.
4. Clearly distinguish PASS, FAIL, SKIP, BLOCKED, and NOT_RUN; a skipped test is not a pass.

For security vulnerabilities, follow [SECURITY.md](SECURITY.md) rather than opening a public issue.

## License

WARDEN is licensed under [GPL-2.0-only](LICENSE). Third-party notices are available in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

---

<p align="center"><strong>WARDEN</strong> · Open-source Linux host security</p>

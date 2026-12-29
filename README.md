# WARDEN — Open-Source Linux Host Security Agent

<p align="center">
  <a href="https://github.com/SITorch/Warden">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="docs/assets/brand/warden-readme-dark.svg" />
      <source media="(prefers-color-scheme: light)" srcset="docs/assets/brand/warden-readme-light.svg" />
      <img alt="WARDEN Linux host security agent logo" src="docs/assets/brand/warden-readme-fallback.svg" height="58" />
    </picture>
  </a>
</p>

<p align="center">
  <a href="https://github.com/SITorch/Warden/releases"><img alt="Pre-release" src="https://img.shields.io/badge/status-pre--release-orange" /></a>
  <a href="https://www.rust-lang.org/"><img alt="Built with Rust" src="https://img.shields.io/badge/Rust-eBPF-181717?logo=rust" /></a>
  <a href="#compatibility"><img alt="Linux platform" src="https://img.shields.io/badge/platform-Linux-informational" /></a>
  <a href="LICENSE"><img alt="GPL-2.0-only license" src="https://img.shields.io/badge/License-GPL--2.0--only-blue" /></a>
</p>

<p align="center"><strong>Deeper visibility. Stronger security for Linux hosts.</strong></p>

WARDEN is an open-source **Linux host security agent** built with **Rust and CO-RE eBPF**. It collects security-relevant telemetry from the Linux kernel and userspace, correlates activity, and surfaces suspicious behavior involving processes, privileges, files, persistence, network connections, and kernel operations.

WARDEN is designed for **host-level security monitoring and Linux runtime visibility**. Its observe-first operating model makes passive monitoring the default; selected response and enforcement mechanisms are separate, explicitly configured capabilities—not an assumption that every detection is automatically blocked.

<p align="center">
  <img src="docs/assets/warden-architecture.jpg" alt="WARDEN Linux security architecture: eBPF kernel sensors feed the Rust host agent, which analyzes events and connects to optional external integrations." width="100%" />
</p>

## WARDEN at a glance

| | |
| --- | --- |
| **Project** | WARDEN (SITorch/Warden) |
| **Category** | Open-source Linux host security agent |
| **Primary platform** | Linux |
| **Implementation** | Rust, C, and CO-RE eBPF |
| **Security focus** | Host monitoring, kernel telemetry, behavior analysis, and selected opt-in controls |
| **Operating model** | Observe first; enforcement is explicitly configured |
| **License** | GPL-2.0-only |
| **Status** | Pre-release; not production-qualified |

## Why WARDEN?

A Linux host produces security signals across many layers. Process execution, credential changes, file activity, network behavior, and kernel operations can look unrelated when each event is viewed on its own.

WARDEN brings selected signals together in one host-level view. Its purpose is to help operators understand what is happening on a Linux system, investigate suspicious behavior with more context, and integrate host telemetry into wider security workflows.

WARDEN is intended to complement—not replace—a complete endpoint detection and response (EDR), network security, cloud security, or security operations program. It does not claim complete attack prevention or full-host protection.

## Linux host security capabilities

WARDEN combines kernel-level event collection with analysis in its Rust userspace agent. The exact sensors available on a host depend on its kernel, configuration, privileges, and successful attachment.

| Security area | What WARDEN observes |
| --- | --- |
| **Process activity** | Process execution and lifecycle context, including signals and selected interactions with protected processes. |
| **Privilege and credentials** | Credential transitions and activity that may indicate an unexpected privilege change or escalation attempt. |
| **File activity and integrity signals** | Selected file operations, guarded-file access, renames, deletions, and patterns associated with destructive or ransomware-like behavior. |
| **Network activity** | Selected outbound connection attempts, listeners, connection outcomes, and network activity associated with configured workloads. |
| **Persistence** | Writes to selected service, boot, and login-related locations commonly used to maintain access. |
| **Kernel security** | Selected kernel module loads, eBPF program loads, and other security-relevant kernel events. |
| **Containers and mounts** | Selected mount, namespace, and container-related activity that can provide context around host changes. |
| **Event analysis** | Userspace processing, event correlation, structured findings, and operational diagnostics. |
| **Extensibility** | An out-of-process plugin foundation for optional integrations and external workflows. |

These are monitoring and analysis capabilities, not a promise that every attack technique is detected. Some sensors are best-effort or kernel-dependent. Optional controls—including selected BPF-LSM file protections and cgroup-scoped egress controls—have specific prerequisites and are not enabled as universal, full-host defenses. Consult the technical reference and known limitations before relying on any individual capability.

## How the architecture works

WARDEN separates telemetry collection, analysis, policy, and optional response:

1. **Kernel telemetry:** CO-RE eBPF programs use supported Linux tracepoints, kprobes, and security hooks to observe selected events close to their source.
2. **Rust host agent:** The userspace agent receives sensor events, maintains context, correlates related activity, and produces structured security findings.
3. **Policy and response:** Configured policy and response components are kept distinct from passive observation. Enforcement requires explicit configuration and is limited to the controls and conditions documented for that feature.
4. **External integrations:** An out-of-process plugin architecture provides an extension point for integrations without placing plugin code inside the trusted core agent.

This design aims to make telemetry easier to interpret, keep optional components separated, and make the security state of individual sensors visible. A sensor that cannot attach or is unsupported should be treated as unavailable or degraded—not assumed to be protecting the host.

## Security model

- **Observe first:** passive monitoring is the default behavior.
- **No implied blocking:** a detection or finding does not mean the underlying action was prevented.
- **Explicit controls:** enable response or enforcement only after reviewing its scope, prerequisites, and recovery procedure.
- **Least privilege:** keep privileged operations and service permissions as narrow as practical.
- **Visible limitations:** evaluate actual sensor attachment and coverage on the target kernel.
- **Extension isolation:** plugins run out of process; their permissions and operating-system isolation must be assessed separately.

WARDEN is one layer in a broader Linux security strategy. It cannot guarantee detection or prevention of every attack.

## Getting started

### Download

Visit [GitHub Releases](https://github.com/SITorch/Warden/releases) for published release assets and version-specific instructions. Check the release notes and compatibility information before installing. Do not treat development candidates or source snapshots as production-ready packages.

For package formats and installation options, see the [packaging guide](packaging/README.md).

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

These commands build and check the project. They do not install a system service, guarantee that every eBPF sensor can attach, or enable enforcement. The `--doctor` command reports host capability information; verify sensor status and coverage separately.

For build details, configuration, sensor behavior, and operational guidance, start with the [technical reference](README_TECHNICAL_REFERENCE.md).

## Compatibility

- **Operating system:** Linux.
- **Kernel baseline:** Linux 5.14 or newer; individual sensors and controls have their own kernel and configuration requirements.
- **Published package architecture:** x86_64.

A kernel version by itself does not guarantee complete feature availability. Review the [kernel compatibility matrix](docs/release/PRQ_05_KERNEL_COMPATIBILITY_MATRIX.md) and [known limitations](docs/release/WARDEN_FINAL_KNOWN_LIMITATIONS.md) for the documented boundaries.

## Documentation and project resources

- [Technical reference](README_TECHNICAL_REFERENCE.md) — architecture, sensor behavior, configuration, and operational details.
- [Packaging guide](packaging/README.md) — package formats and installation options.
- [Evaluation runbook](docs/release/WARDEN_PUBLIC_LIVE_RUNBOOK.md) — controlled evaluation and validation guidance.
- [Kernel compatibility matrix](docs/release/PRQ_05_KERNEL_COMPATIBILITY_MATRIX.md) — documented kernel and distribution coverage.
- [Known limitations](docs/release/WARDEN_FINAL_KNOWN_LIMITATIONS.md) — current feature boundaries and limitations.
- [Security policy](SECURITY.md) — responsible vulnerability reporting.
- [Contributing guide](CONTRIBUTING.md) — development setup and contribution guidelines.

## Frequently asked questions

### What is WARDEN?

WARDEN is an open-source Linux host security agent that uses Rust and CO-RE eBPF to collect kernel and userspace security telemetry, analyze host activity, and surface suspicious behavior.

### Which operating systems does WARDEN support?

WARDEN targets Linux. It is not a Windows or macOS endpoint agent. Sensor availability varies by Linux kernel version, configuration, and host capabilities.

### Does WARDEN automatically block attacks?

No. WARDEN follows an observe-first model. Monitoring and findings do not automatically block activity. Selected enforcement controls exist, but they are opt-in, scoped, and subject to documented prerequisites.

### Is WARDEN a complete EDR or host firewall?

No. WARDEN provides Linux host telemetry, behavior analysis, and selected security controls. It should not be represented as a complete EDR, full-host firewall, or universal intrusion-prevention system.

### Does WARDEN require a cloud service?

The agent supports local operation for its supported checks. Optional external integrations can be configured separately; consult the technical reference for the current status and limitations of each integration.

### Is WARDEN ready for production?

No. WARDEN is pre-release software and is **not production-qualified**. Evaluate it in a controlled, disposable environment and verify the actual sensor coverage before considering broader use.

### What license does WARDEN use?

WARDEN is distributed under the [GPL-2.0-only](LICENSE) license. Third-party notices are listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).



### Current source candidate

The repository currently identifies its source as **WARDEN v0.1.0-rc.14**, an unpublished and untagged Release Candidate 14. This is a source-candidate identifier, not a published release or a production-readiness claim. The embedded eBPF inventory contains **90 program entries** (symbols) representing **75 logical programs**; this includes **9 fentry fast-path trampolines**, alongside the documented cross-kernel ABI variants. See the [technical reference](README_TECHNICAL_REFERENCE.md) and [known limitations](docs/release/WARDEN_FINAL_KNOWN_LIMITATIONS.md) for the exact inventory and qualification boundaries.

The open-source WARDEN Agent is licensed under GPL-2.0-only. **WARDEN Cloud is a separate proprietary product**; the Agent repository contains its optional client-side integration, not the proprietary Cloud control plane.

## Project status

WARDEN is pre-release software and is **not production-qualified**. Features, kernel coverage, and operational behavior may change. Use a controlled evaluation environment, keep observe-first defaults during initial testing, and test any response or enforcement capability only on an isolated system with a reliable recovery path.

---

<p align="center"><strong>WARDEN</strong> · Open-source Linux host security</p>

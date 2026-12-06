# Authoritative source ledger

Access date for all retrieved pages: **2026-11-29**.
Saved responses are in `research/*.html`. Conclusions below are limited to
behavior WARDEN can observe in userspace or declare as a gap. No source is used
to claim kernel, live, production, or enforcement qualification.

| URL | Title | Section used | Conclusion mapped to WARDEN |
|---|---|---|---|
| `https://man7.org/linux/man-pages/man2/openat2.2.html` | openat2(2) - Linux manual page | `DESCRIPTION`, `RESOLVE_*` flags | Descriptor-relative opens can constrain parent traversal. WARDEN uses `RESOLVE_NO_MAGICLINKS` where available and records the fallback rather than pretending every kernel supports `openat2`. |
| `https://man7.org/linux/man-pages/man2/open.2.html` | open(2) - Linux manual page | `O_NOFOLLOW`, error behavior | A final-component symlink must be refused. WARDEN opens policy/spool files with `O_NOFOLLOW` and validates the opened inode, not a second path lookup. |
| `https://man7.org/linux/man-pages/man2/rename.2.html` | rename(2) - Linux manual page | atomic replacement within one directory | Same-directory `renameat` from an exclusive temporary inode is the publication primitive used by `secure_fs::atomic_write`; directory `fsync` is required for durability accounting. |
| `https://man7.org/linux/man-pages/man7/capabilities.7.html` | capabilities(7) - Linux manual page | capability sets, effective vs permitted, file capabilities | Capability state is a deployment fact, not a health inference. WARDEN's doctor/health lines must remain UNVERIFIED where no privileged read was performed. |
| `https://man7.org/linux/man-pages/man2/pidfd_open.2.html` | pidfd_open(2) - Linux manual page | PID identity and reuse | A bare pid is not a durable identity. WARDEN binds correlation to `(pid, starttime)` when the kernel supplies a start time and leaves it unresolved otherwise. |
| `https://man7.org/linux/man-pages/man2/pidfd_send_signal.2.html` | pidfd_send_signal(2) - Linux manual page | signal identity semantics | Signal delivery evidence can be authoritative about a delivery class, not about intent. WARDEN's ledger counts the observation before applying a benign-context verdict. |
| `https://docs.kernel.org/bpf/index.html` | BPF Documentation — The Linux Kernel documentation | verifier/program-type expectations | Program load failure is a coverage fact. Optional probes record a per-hook failure instead of aborting the agent or claiming the sensor ran. |
| `https://docs.kernel.org/userspace-api/ebpf/syscall.html` | eBPF Syscall — The Linux Kernel documentation | `bpf()` command family | Map/program attachment and map reads are privileged operations. Health output without those reads remains UNVERIFIED, not HEALTHY. |
| `https://docs.kernel.org/bpf/ringbuf.html` | BPF ring buffer — The Linux Kernel documentation | consumer-position and drop semantics | Ring drops are measured, not inferred from quiet output. WARDEN reports `drops/attempted` and never converts an unread counter to zero loss. |
| `https://docs.kernel.org/admin-guide/perf-security.html` | Perf events and tool security — The Linux Kernel documentation | access controls and traceability | Kernel observability can be restricted by policy. A missing probe is a declared blind spot; it is not evidence of no activity. |
| `https://docs.kernel.org/filesystems/fsverity.html` | fs-verity: read-only file-based authenticity protection | read-only authenticity semantics | fs-verity would be an external integrity mechanism. WARDEN does not claim it; descriptor checks only constrain substitution and unsafe modes on WARDEN-owned files. |
| `https://docs.kernel.org/security/ima-templates.html` | IMA Template Management Mechanism — The Linux Kernel documentation | measurement/appraisal separation | IMA measurement is not WARDEN measurement. The campaign does not claim IMA appraisal, EVM, or boot-chain verification. |
| `https://www.freedesktop.org/software/systemd/man/latest/systemd.service.html` | systemd.service | `ExecStartPre`, `Restart`, sandbox directives | Service-level gating belongs to deployment policy. WARDEN's `--check` gate is verified as a process path; systemd sandbox declarations were reviewed, not re-qualified live. |
| `https://github.com/libbpf/libbpf` | GitHub - libbpf/libbpf | upstream mirror and compatibility notes | Kernel/object compatibility is a qualification activity. The campaign reuses the shipped object and does not rebuild or re-qualify it. |
| `https://attack.mitre.org/techniques/T1685/` | Disable or Modify Tools, Technique T1685 — Enterprise | technique definition | Self-protection visibility must distinguish an attempted disabling action from a successful one. WARDEN's visibility ledger reports observation and finding counts separately. |
| `https://attack.mitre.org/detections/DET0497/` | Detection of Defense Impairment through Disabled or Modified Tools across OS Platforms., Detection Strategy DET0497 | detection-strategy definition | A silent tool is not equivalent to a clean host. WARDEN surfaces hook degradation, delivery loss, and UNKNOWN claims instead of an all-clear. |

## Discarded probes
- `https://docs.kernel.org/admin-guide/capabilities.html` returned HTTP 404 (`research/capabilities.html`). The man7 `capabilities(7)` page was used instead.
- Two additional probe artifacts (`research/cap_sec.html`, `research/cap_try.html`) are saved HTTP 404 bodies with no recoverable canonical URL in the response. They are retained for chain-of-custody only and contribute no conclusion.

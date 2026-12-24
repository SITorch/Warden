//! perf_gate.rs - host facts that decide whether perf_event_open tracepoints
//! and kprobes are refused (perf_event_paranoid > 1 without CAP_SYS_ADMIN).

/// The two host facts that decide whether `perf_event_open(2)` will accept a
/// tracepoint or kprobe at all — a gate that has nothing to do with BPF.
///
/// `paranoid > 1` makes the kernel require **CAP_SYS_ADMIN** for those two event
/// types, and `CAP_PERFMON` does not satisfy it. Measured on the lab VM (Debian
/// 13, 6.12.107+deb13-amd64, `perf_event_paranoid = 3`): a process holding
/// CAP_BPF+CAP_PERFMON+CAP_SYS_PTRACE+CAP_KILL — the set the unit shipped until
/// this measurement existed — gets `EACCES` on the very first attach, so Warden
/// exits before any sensor, any BPF-LSM program, or any protection is live.
/// Mainline's default for the knob is 2, so `> 1` is the ordinary case rather
/// than a hardened one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PerfGate {
    /// `/proc/sys/kernel/perf_event_paranoid`, or `None` if it could not be read.
    paranoid: Option<i64>,
    /// Whether CAP_SYS_ADMIN is in THIS process's effective set, or `None` if
    /// `/proc/self/status` could not be read.
    sys_admin: Option<bool>,
}

/// CAP_SYS_ADMIN's bit position in the `CapEff` mask (linux/capability.h).
const CAP_SYS_ADMIN_BIT: u32 = 21;

impl PerfGate {
    /// Read the two facts. Nothing here is privileged: both files are
    /// world-readable, and no syscall that needs a capability is attempted — so
    /// `warden --doctor` can answer this question as any user, which is the point.
    pub fn read() -> Self {
        let paranoid = std::fs::read_to_string("/proc/sys/kernel/perf_event_paranoid")
            .ok()
            .and_then(|s| s.trim().parse::<i64>().ok());
        let sys_admin = std::fs::read_to_string("/proc/self/status")
            .ok()
            .map(|body| {
                body.lines()
                    .find_map(|l| l.strip_prefix("CapEff:"))
                    .and_then(|v| u64::from_str_radix(v.trim(), 16).ok())
                    .map(|mask| (mask >> CAP_SYS_ADMIN_BIT) & 1 == 1)
                    .unwrap_or(false)
            });
        PerfGate {
            paranoid,
            sys_admin,
        }
    }

    /// Would this process be refused a tracepoint/kprobe perf event?
    ///
    /// An unknown fact answers `false`. The preflight exists to replace an
    /// anonymous `EACCES` with a named cause, and a preflight that guessed would
    /// refuse a start that was going to work — the same false-negative rule
    /// `doctor::State::Unreadable` exists for.
    pub fn refuses_tracepoints(&self) -> bool {
        matches!(self.paranoid, Some(p) if p > 1) && self.sys_admin == Some(false)
    }

    /// The two facts, for `--doctor` to print. Exposed as accessors rather than
    /// public fields so the "unknown" case cannot be flattened into a number.
    pub fn paranoid(&self) -> Option<i64> {
        self.paranoid
    }

    pub fn holds_sys_admin(&self) -> Option<bool> {
        self.sys_admin
    }

    /// A gate built from the two facts, for tests and for callers that already
    /// read them (a unit test cannot change the host's `/proc`).
    #[cfg(test)]
    pub fn from_parts(paranoid: Option<i64>, sys_admin: Option<bool>) -> Self {
        PerfGate {
            paranoid,
            sys_admin,
        }
    }

    /// The sentence an operator needs: what was seen, and both remedies.
    pub fn explain(&self) -> String {
        let paranoid = self
            .paranoid
            .map(|p| p.to_string())
            .unwrap_or_else(|| "unreadable".to_string());
        format!(
            "kernel.perf_event_paranoid is {paranoid} and this process does not hold \
             CAP_SYS_ADMIN. While the knob is above 1 the kernel gates perf_event_open() for \
             tracepoints and kprobes on CAP_SYS_ADMIN specifically — CAP_BPF and CAP_PERFMON do \
             not satisfy it — so Warden's exec tracepoint and every security_* kprobe would fail \
             with EACCES and the agent would run with no sensors at all. Either grant \
             CAP_SYS_ADMIN in the unit's AmbientCapabilities (what systemd/warden.service does \
             now; the syscall filter keeps mount/reboot/kexec/ptrace-injection refused \
             regardless), or set kernel.perf_event_paranoid = 1 host-wide, which is the weaker \
             choice because it opens kernel tracing to every unprivileged process on the host."
        )
    }
}

//! privilege.rs — capability hygiene for the running daemon.
//!
//! The shipped unit starts Warden with six ambient capabilities:
//! `CAP_BPF`, `CAP_PERFMON`, `CAP_SYS_ADMIN`, `CAP_NET_ADMIN`,
//! `CAP_SYS_PTRACE` and `CAP_KILL`. Three of those are **setup-only**:
//!
//! * `CAP_SYS_ADMIN` — `perf_event_open(2)` for tracepoints/kprobes is gated on
//!   it whenever `kernel.perf_event_paranoid > 1`, and aya needs read access to
//!   tracefs while loading and attaching.
//! * `CAP_PERFMON` — the perf/BPF profiling class used during attach.
//! * `CAP_NET_ADMIN` — `CgroupSockAddr`/`CgroupSkb`/XDP attachment at startup.
//!
//! Keeping those three for the lifetime of the process makes every post-startup
//! compromise (a malformed cloud payload, a config reload, a hostile process
//! name in `/proc`, a bridge response) root-equivalent: `CAP_SYS_ADMIN` alone is
//! enough to turn an arbitrary `bpf(2)` or `perf_event_open(2)` call into kernel
//! privilege. `Loaded::attach_v4` is the only place they are needed; once it
//! returns, the daemon reads/writes already-open map file descriptors, holds
//! already-attached program/link file descriptors, and serves events.
//!
//! This module lowers the calling thread's capability sets after attach and
//! clears the ambient set, then **verifies** the resulting kernel state before
//! returning. It must run on the main thread before any worker thread is
//! spawned: Linux capabilities are per-thread, so threads created afterwards
//! inherit the narrowed sets.
//!
//! What is retained, and why:
//!
//! * `CAP_BPF` — `BPF_PROG/LINK/MAP_GET_NEXT_ID` enumeration used by the
//!   periodic reconciliation snapshot (`loader::KernelBpfInspection`). Map
//!   reads/writes on already-open descriptors need no capability.
//! * `CAP_SYS_PTRACE` — `PTRACE_MODE_READ` checks for cross-user
//!   `/proc/<pid>/exe` enrichment. The unit deliberately grants no
//!   `CAP_DAC_OVERRIDE`, so root-owned `/proc/<pid>/mem` remains unreadable to
//!   the `warden` uid even with this bit.
//! * `CAP_KILL` — SIGKILL/SIGSTOP delivery by the responder in enforce mode.
//!
//! A SIGHUP reload cannot attach new kernel hooks (attachment is a load-time
//! fact, documented in the runbook); this module turns that convention into an
//! operating-system guarantee. The narrower broker that removes the remaining
//! three capabilities from the core process is specified in
//! `docs/security/WARDEN_RC9_PRIVILEGE_AND_TRUST_BOUNDARY_ADR.md`.

use anyhow::{anyhow, bail, Context};
use std::io;

/// Linux capability numbers from `linux/capability.h`.
pub const CAP_KILL: u32 = 5;
pub const CAP_NET_ADMIN: u32 = 12;
pub const CAP_SYS_PTRACE: u32 = 19;
pub const CAP_SYS_ADMIN: u32 = 21;
pub const CAP_PERFMON: u32 = 38;
pub const CAP_BPF: u32 = 39;

/// Capabilities retained for the service lifetime, with the reason the runtime
/// still needs each one.
const RETAINED: &[(u32, &str)] = &[
    (CAP_KILL, "CAP_KILL"),
    (CAP_SYS_PTRACE, "CAP_SYS_PTRACE"),
    (CAP_BPF, "CAP_BPF"),
];

/// Capabilities required only for load/attach and dropped once it completes.
const DROPPED: &[(u32, &str)] = &[
    (CAP_NET_ADMIN, "CAP_NET_ADMIN"),
    (CAP_SYS_ADMIN, "CAP_SYS_ADMIN"),
    (CAP_PERFMON, "CAP_PERFMON"),
];

/// Capabilities the core retains when it has opted into the Phase 1c
/// `warden-priv` responder broker. `CAP_KILL` is delegated to the broker and
/// `CAP_SYS_PTRACE` is no longer needed once enrichment and protection
/// resolution read through `ReadProcIdentity`; only `CAP_BPF` remains for map
/// reads/writes on the already-open handles.
const PRIV_BROKER_RETAINED: &[(u32, &str)] = &[(CAP_BPF, "CAP_BPF")];

/// Everything removed after attach when the responder broker is active:
/// the setup-only set plus `CAP_KILL` and `CAP_SYS_PTRACE`. Cross-user
/// `exe`/`cgroup`/`comm`/`uid` metadata now comes from the broker; paths that
/// the broker does not expose (`fd`, `environ`, `ns`) degrade to the honest
/// "unavailable" answer they already report instead of relying on ptrace.
const PRIV_BROKER_DROPPED: &[(u32, &str)] = &[
    (CAP_NET_ADMIN, "CAP_NET_ADMIN"),
    (CAP_SYS_ADMIN, "CAP_SYS_ADMIN"),
    (CAP_PERFMON, "CAP_PERFMON"),
    (CAP_KILL, "CAP_KILL"),
    (CAP_SYS_PTRACE, "CAP_SYS_PTRACE"),
];

/// `_LINUX_CAPABILITY_VERSION_3` from `linux/capability.h`.
const CAP_VERSION_3: u32 = 0x2008_0522;

/// `PR_CAP_AMBIENT` / `PR_CAP_AMBIENT_CLEAR_ALL` from `linux/prctl.h`.
const PR_CAP_AMBIENT: libc::c_int = 47;
const PR_CAP_AMBIENT_CLEAR_ALL: libc::c_int = 4;
/// `PR_SET_NO_NEW_PRIVS` from `linux/prctl.h`: set once, never inherited off.
const PR_SET_NO_NEW_PRIVS: libc::c_int = 38;
/// `PR_CAPBSET_READ` / `PR_CAPBSET_DROP` from `linux/prctl.h`.
const PR_CAPBSET_READ: libc::c_int = 23;
const PR_CAPBSET_DROP: libc::c_int = 24;
/// `CAP_SETPCAP` from `linux/capability.h`; needed to lower the bounding set.
pub const CAP_SETPCAP: u32 = 8;

#[repr(C)]
struct CapHeader {
    version: u32,
    pid: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct CapData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

/// Kernel-verified result of a successful capability drop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivilegeReport {
    pub effective_before: u64,
    pub effective_after: u64,
    pub permitted_after: u64,
    pub ambient_after: u64,
    pub no_new_privs: bool,
    pub bounding_after: u64,
    pub dropped: Vec<&'static str>,
    pub retained: Vec<&'static str>,
}

impl PrivilegeReport {
    /// One-line journal summary: what was removed and what remains effective.
    pub fn summary(&self) -> String {
        format!(
            "dropped setup-only capabilities [{}]; retained [{}]; effective=0x{:016x} permitted=0x{:016x} ambient=0x{:016x} bounding=0x{:016x} no_new_privs={}",
            self.dropped.join(", "),
            self.retained.join(", "),
            self.effective_after,
            self.permitted_after,
            self.ambient_after,
            self.bounding_after,
            if self.no_new_privs { 1 } else { 0 }
        )
    }
}

fn cap_bit(cap: u32) -> (usize, u32) {
    ((cap / 32) as usize, 1u32 << (cap % 32))
}

fn mask_for(caps: &[(u32, &'static str)]) -> [u32; 2] {
    let mut out = [0u32; 2];
    for (cap, _) in caps {
        let (word, bit) = cap_bit(*cap);
        out[word] |= bit;
    }
    out
}

fn combine_mask(data: &[CapData; 2], field: fn(&CapData) -> u32) -> u64 {
    (u64::from(field(&data[0])) & 0xffff_ffff) | (u64::from(field(&data[1])) << 32)
}

fn effective_of(d: &CapData) -> u32 {
    d.effective
}

fn permitted_of(d: &CapData) -> u32 {
    d.permitted
}

fn inheritable_of(d: &CapData) -> u32 {
    d.inheritable
}

/// Reserved capability mask as `[low, high]` words, exactly what `capset(2)`
/// accepts in `_LINUX_CAPABILITY_VERSION_3`.
#[allow(dead_code)] // used by tests and operator diagnostics; core uses the drop functions
pub fn retained_mask() -> [u32; 2] {
    mask_for(RETAINED)
}

/// Setup-only capabilities that must not be present after attach.
#[allow(dead_code)] // used by tests and by operator-facing diagnostics planned in rc.9
pub fn dropped_mask() -> [u32; 2] {
    mask_for(DROPPED)
}

/// Runtime capabilities retained when the responder broker owns `CAP_KILL`.
#[allow(dead_code)] // used by tests and operator diagnostics
pub fn priv_broker_retained_mask() -> [u32; 2] {
    mask_for(PRIV_BROKER_RETAINED)
}

/// Capabilities that must be absent after attach when the responder broker is
/// active: the setup-only set plus `CAP_KILL`.
#[allow(dead_code)] // used by tests and operator diagnostics
pub fn priv_broker_dropped_mask() -> [u32; 2] {
    mask_for(PRIV_BROKER_DROPPED)
}

fn names(caps: &[(u32, &'static str)]) -> Vec<&'static str> {
    caps.iter().map(|(_, name)| *name).collect()
}

fn get_caps() -> anyhow::Result<[CapData; 2]> {
    let mut header = CapHeader {
        version: CAP_VERSION_3,
        pid: 0,
    };
    let mut data = [CapData::default(); 2];
    // SAFETY: `header` and `data` are valid writable buffers of the exact
    // `_LINUX_CAPABILITY_VERSION_3` layout; `pid = 0` addresses the calling
    // thread, and the syscall does not retain either pointer.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_capget,
            &mut header as *mut CapHeader,
            data.as_mut_ptr(),
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error()).context("capget(2) failed");
    }
    if header.version != CAP_VERSION_3 {
        bail!(
            "capget(2) answered capability version 0x{:08x}, expected 0x{CAP_VERSION_3:08x}",
            header.version
        );
    }
    Ok(data)
}

/// Parse one `CapEff:`/`CapPrm:`/`CapInh:`/`CapAmb:` line from
/// `/proc/self/status` as a 64-bit mask.
pub fn parse_status_mask(status: &str, field: &str) -> Option<u64> {
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix(field) {
            let hex = rest.trim();
            if hex.is_empty() {
                return None;
            }
            return u64::from_str_radix(hex, 16).ok();
        }
    }
    None
}

/// `prctl` capability/no-new-privs state is per-thread, so verification must
/// read `/proc/thread-self/status` rather than `/proc/self/status` (which is
/// always the thread-group leader and can be stale in a multithreaded caller).
const THREAD_STATUS_PATH: &str = "/proc/thread-self/status";

fn read_self_ambient() -> anyhow::Result<u64> {
    let status = std::fs::read_to_string(THREAD_STATUS_PATH)
        .context("reading /proc/thread-self/status for ambient capability verification")?;
    parse_status_mask(&status, "CapAmb:")
        .ok_or_else(|| anyhow!("CapAmb line missing or unparseable in {THREAD_STATUS_PATH}"))
}

fn read_self_bounding() -> anyhow::Result<u64> {
    let status = std::fs::read_to_string(THREAD_STATUS_PATH)
        .context("reading /proc/thread-self/status for bounding-set verification")?;
    parse_status_mask(&status, "CapBnd:")
        .ok_or_else(|| anyhow!("CapBnd line missing or unparseable in {THREAD_STATUS_PATH}"))
}

fn parse_no_new_privs_status(status: &str) -> anyhow::Result<bool> {
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("NoNewPrivs:") {
            return match rest.trim() {
                "1" => Ok(true),
                "0" => Ok(false),
                other => Err(anyhow!("unexpected NoNewPrivs value {other:?}")),
            };
        }
    }
    Err(anyhow!("NoNewPrivs line missing from status"))
}

fn read_self_no_new_privs() -> anyhow::Result<bool> {
    let status = std::fs::read_to_string(THREAD_STATUS_PATH)
        .context("reading /proc/thread-self/status for NoNewPrivs verification")?;
    parse_no_new_privs_status(&status)
}

/// Set `PR_SET_NO_NEW_PRIVS` and verify the kernel reports it. This is
/// monotone and unprivileged, so a failure is a hard fail-closed error.
fn enforce_no_new_privs() -> anyhow::Result<bool> {
    // SAFETY: `prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)` takes only scalar
    // arguments and has no pointer or lifetime requirements.
    let rc = unsafe { libc::prctl(PR_SET_NO_NEW_PRIVS, 1 as libc::c_ulong, 0, 0, 0) };
    if rc != 0 {
        return Err(io::Error::last_os_error())
            .context("prctl(PR_SET_NO_NEW_PRIVS) failed while dropping privileges");
    }
    let observed = read_self_no_new_privs()?;
    if !observed {
        bail!("PR_SET_NO_NEW_PRIVS did not take effect");
    }
    Ok(true)
}

/// M-02: remove every non-retained capability from the bounding set. A
/// capability left in the bounding set can be reacquired through a file
/// capability or exec on deployments that do not use the shipped systemd
/// `CapabilityBoundingSet=`. `PR_CAPBSET_DROP` requires `CAP_SETPCAP`; if the
/// caller lacks it (for example the hardened systemd unit whose bounding set
/// systemd already lowered, or unprivileged unit tests) the operation is
/// tolerated only when the retained mask still needs no additional drop, and
/// still fails closed when `CAP_SETPCAP` was available but the drop failed.
fn drop_bounding_set(
    retained: &[u32; 2],
    had_cap_setpcap: bool,
    context_label: &str,
) -> anyhow::Result<u64> {
    let mut tolerated = false;
    for cap in 0..64u32 {
        // SAFETY: PR_CAPBSET_READ takes scalar arguments only.
        let present = unsafe { libc::prctl(PR_CAPBSET_READ, cap as libc::c_ulong, 0, 0, 0) };
        if present < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINVAL) {
                break;
            }
            if err.raw_os_error() == Some(libc::EPERM) && !had_cap_setpcap {
                tolerated = true;
                break;
            }
            return Err(err).with_context(|| {
                format!("prctl(PR_CAPBSET_READ, {cap}) failed while {context_label}")
            });
        }
        if present == 0 {
            continue;
        }
        let (word, bit) = cap_bit(cap);
        if retained[word] & bit != 0 {
            continue;
        }
        // SAFETY: PR_CAPBSET_DROP takes scalar arguments only; `cap` is in
        // range and was reported present by PR_CAPBSET_READ above.
        let rc = unsafe { libc::prctl(PR_CAPBSET_DROP, cap as libc::c_ulong, 0, 0, 0) };
        if rc != 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EPERM) && !had_cap_setpcap {
                tolerated = true;
                break;
            }
            return Err(err).with_context(|| {
                format!("prctl(PR_CAPBSET_DROP, {cap}) failed while {context_label}")
            });
        }
    }
    let bounding_after = read_self_bounding()?;
    let allowed = u64::from(retained[0]) | (u64::from(retained[1]) << 32);
    let forbidden = bounding_after & !allowed;
    if forbidden != 0 {
        if !tolerated {
            bail!(
                "bounding set still carries non-retained capabilities 0x{forbidden:016x} after {context_label}"
            );
        }
        // R37-T1-10: Emit visible warning when EPERM without CAP_SETPCAP leaves residual bounding caps.
        log::warn!(
            "privilege: bounding set still carries non-retained capabilities 0x{forbidden:016x} after {context_label} (tolerated due to EPERM without CAP_SETPCAP)"
        );
    }
    Ok(bounding_after)
}

/// Drop setup-only capabilities (`CAP_SYS_ADMIN`, `CAP_PERFMON`,
/// `CAP_NET_ADMIN`) from the calling thread and clear the ambient set.
///
/// The operation is monotone: it intersects the current permitted/effective
/// sets with [`retained_mask`] and never attempts to add a capability. It fails
/// closed — an error means the process must not continue, because it could not
/// prove the forbidden bits are gone.
///
/// Call this on the main thread after `Loaded::attach_v4` and before spawning
/// worker threads.
pub fn drop_setup_capabilities() -> anyhow::Result<PrivilegeReport> {
    drop_capabilities(
        RETAINED,
        DROPPED,
        "dropping setup-only capabilities after sensor attach",
    )
}

/// Drop setup-only capabilities plus `CAP_KILL` and `CAP_SYS_PTRACE` when the
/// optional Phase 1c `warden-priv` responder broker is configured. Signal
/// delivery and cross-user process metadata both live in that broker, so the
/// core keeps only `CAP_BPF` for its already-open map handles.
pub fn drop_capabilities_for_priv_broker() -> anyhow::Result<PrivilegeReport> {
    drop_capabilities(
        PRIV_BROKER_RETAINED,
        PRIV_BROKER_DROPPED,
        "dropping setup-only, responder and ptrace capabilities for the priv broker",
    )
}

fn drop_capabilities(
    retained_caps: &[(u32, &'static str)],
    dropped_caps: &[(u32, &'static str)],
    context_label: &str,
) -> anyhow::Result<PrivilegeReport> {
    let before =
        get_caps().with_context(|| format!("reading capabilities before {context_label}"))?;
    let retained = mask_for(retained_caps);
    // R28-T2-06: Check both effective and permitted sets for CAP_SETPCAP.
    let had_cap_setpcap = (before[0].effective | before[0].permitted) & (1u32 << CAP_SETPCAP) != 0;
    let no_new_privs = enforce_no_new_privs()?;
    let bounding_after = drop_bounding_set(&retained, had_cap_setpcap, context_label)?;
    let target = [
        CapData {
            effective: before[0].effective & retained[0],
            permitted: before[0].permitted & retained[0],
            inheritable: 0,
        },
        CapData {
            effective: before[1].effective & retained[1],
            permitted: before[1].permitted & retained[1],
            inheritable: 0,
        },
    ];

    let ambient_before = read_self_ambient()?;
    if ambient_before != 0 {
        // SAFETY: `prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0)` takes
        // only scalar arguments and has no pointer or lifetime requirements.
        let rc = unsafe {
            libc::prctl(
                PR_CAP_AMBIENT,
                PR_CAP_AMBIENT_CLEAR_ALL as libc::c_ulong,
                0,
                0,
                0,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error())
                .context("prctl(PR_CAP_AMBIENT_CLEAR_ALL) failed");
        }
    }

    let mut header = CapHeader {
        version: CAP_VERSION_3,
        pid: 0,
    };
    // SAFETY: `header` and `target` are valid buffers in the exact kernel ABI
    // layout; the syscall reads them and retains no pointer.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_capset,
            &mut header as *mut CapHeader,
            target.as_ptr(),
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error())
            .with_context(|| format!("capset(2) failed while {context_label}"));
    }

    // Verify the kernel's view, not the request. Forbidden bits in any of the
    // three sets, or any surviving ambient bit, is a hard failure.
    let after =
        get_caps().with_context(|| format!("reading capabilities after {context_label}"))?;
    let ambient_after = read_self_ambient()?;
    let allowed_lo = u64::from(retained[0]);
    let allowed = allowed_lo | (u64::from(retained[1]) << 32);
    let effective_after = combine_mask(&after, effective_of);
    let permitted_after = combine_mask(&after, permitted_of);
    let inheritable_after = combine_mask(&after, inheritable_of);
    let forbidden_after = (effective_after | permitted_after | inheritable_after) & !allowed;
    if forbidden_after != 0 || ambient_after != 0 {
        bail!(
            "capability drop did not hold: effective=0x{effective_after:016x} permitted=0x{permitted_after:016x} inheritable=0x{inheritable_after:016x} ambient=0x{ambient_after:016x} forbidden=0x{forbidden_after:016x}"
        );
    }

    Ok(PrivilegeReport {
        effective_before: combine_mask(&before, effective_of),
        effective_after,
        permitted_after,
        ambient_after,
        no_new_privs,
        bounding_after,
        dropped: names(dropped_caps),
        retained: names(retained_caps),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retained_and_dropped_cover_the_six_unit_capabilities() {
        let retained = retained_mask();
        let dropped = dropped_mask();
        for (word, bit) in [
            cap_bit(CAP_SYS_ADMIN),
            cap_bit(CAP_PERFMON),
            cap_bit(CAP_NET_ADMIN),
        ] {
            assert_eq!(
                dropped[word] & bit,
                bit,
                "setup cap must be in dropped mask"
            );
            assert_eq!(
                retained[word] & bit,
                0,
                "setup cap must be absent from retained mask"
            );
        }
        for (word, bit) in [cap_bit(CAP_BPF), cap_bit(CAP_SYS_PTRACE), cap_bit(CAP_KILL)] {
            assert_eq!(retained[word] & bit, bit, "runtime cap must be retained");
            assert_eq!(
                dropped[word] & bit,
                0,
                "runtime cap must not be in dropped mask"
            );
        }
        assert_eq!(retained[0] & dropped[0], 0);
        assert_eq!(retained[1] & dropped[1], 0);
    }

    #[test]
    fn high_capability_bits_land_in_the_second_word() {
        assert_eq!(cap_bit(CAP_BPF), (1, 1 << 7));
        assert_eq!(cap_bit(CAP_PERFMON), (1, 1 << 6));
        assert_eq!(cap_bit(CAP_SYS_ADMIN), (0, 1 << 21));
        assert_eq!(cap_bit(CAP_NET_ADMIN), (0, 1 << 12));
    }

    #[test]
    fn parse_status_mask_reads_only_the_named_field() {
        let status = "Name:\twarden\nCapInh:\t0000000000000000\nCapPrm:\t000000a804080020\nCapEff:\t000000a804080020\nCapAmb:\t000000a804080020\n";
        assert_eq!(
            parse_status_mask(status, "CapEff:"),
            Some(0x0000_00a8_0408_0020)
        );
        assert_eq!(
            parse_status_mask(status, "CapAmb:"),
            Some(0x0000_00a8_0408_0020)
        );
        assert_eq!(parse_status_mask(status, "CapBnd:"), None);
        assert_eq!(parse_status_mask("CapEff:\tzz\n", "CapEff:"), None);
    }

    #[test]
    fn priv_broker_drop_mask_removes_kill_and_ptrace_and_keeps_bpf() {
        let retained = priv_broker_retained_mask();
        let dropped = priv_broker_dropped_mask();
        let (kw, kb) = cap_bit(CAP_KILL);
        assert_eq!(
            dropped[kw] & kb,
            kb,
            "CAP_KILL must be dropped for the priv broker"
        );
        assert_eq!(retained[kw] & kb, 0, "CAP_KILL must not be retained");
        let (word, bit) = cap_bit(CAP_BPF);
        assert_eq!(
            retained[word] & bit,
            bit,
            "runtime cap must still be retained"
        );
        assert_eq!(dropped[word] & bit, 0, "runtime cap must not be dropped");
        for (word, bit) in [
            cap_bit(CAP_SYS_PTRACE),
            cap_bit(CAP_SYS_ADMIN),
            cap_bit(CAP_PERFMON),
            cap_bit(CAP_NET_ADMIN),
        ] {
            assert_eq!(
                dropped[word] & bit,
                bit,
                "capability must be dropped for the priv broker"
            );
            assert_eq!(retained[word] & bit, 0, "capability must not be retained");
        }
        assert_eq!(retained[0] & dropped[0], 0);
        assert_eq!(retained[1] & dropped[1], 0);
    }

    #[test]
    fn capability_drop_is_monotone_and_verifiable_in_this_process() {
        let report =
            drop_setup_capabilities().expect("capability drop should succeed in this process");
        let allowed = u64::from(retained_mask()[0]) | (u64::from(retained_mask()[1]) << 32);
        assert_eq!(report.effective_after & !allowed, 0);
        assert_eq!(report.permitted_after & !allowed, 0);
        assert_eq!(report.ambient_after, 0);
        assert!(
            report.no_new_privs,
            "M-02: NoNewPrivs must be set and verified"
        );
        assert!(
            read_self_no_new_privs().expect("read NoNewPrivs"),
            "M-02: kernel must report NoNewPrivs: 1"
        );
        let second = drop_setup_capabilities().expect("second drop is a no-op");
        assert_eq!(second.effective_after, report.effective_after);
        assert_eq!(second.permitted_after, report.permitted_after);
        assert_eq!(second.no_new_privs, report.no_new_privs);
    }

    #[test]
    fn status_no_new_privs_parser_accepts_only_kernel_values() {
        assert!(parse_no_new_privs_status("Name:\tx\nNoNewPrivs:\t1\n").expect("1"));
        assert!(!parse_no_new_privs_status("NoNewPrivs:\t0\n").expect("0"));
        assert!(parse_no_new_privs_status("NoNewPrivs:\t2\n").is_err());
        assert!(parse_no_new_privs_status("Name:\tx\n").is_err());
        assert_eq!(
            parse_status_mask("CapBnd:\t000001ffffffffff\n", "CapBnd:"),
            Some(0x0000_01ff_ffff_ffff)
        );
        assert_eq!(parse_status_mask("CapBnd:\tzz\n", "CapBnd:"), None);
    }
}

//! attach.rs - local and broker-backed eBPF program/map attachment.
//!
//! Moved mechanically from `loader.rs`; behaviour is unchanged. All methods
//! remain inherent methods on `Loaded`.

use super::*;
use anyhow::Context as _;

impl Loaded {
    /// Load the object, load+attach the sensor programs, and take ownership of
    /// the maps. Requires CAP_BPF+CAP_PERFMON for the BPF side, and — because
    /// the sensors are perf events, not only BPF programs — CAP_SYS_ADMIN unless
    /// `kernel.perf_event_paranoid` is 1 or lower: see [`PerfGate`], which is
    /// checked before anything is loaded so the refusal names itself instead of
    /// surfacing as `Permission denied (os error 13)` after the object is in the
    /// kernel. (`CAP_SYS_PTRACE` is used by the responder, not here.)
    ///
    /// `ring_bytes` is the capacity policy asked for (`[runtime].ring_size_kib`);
    /// it is applied at map *creation*, which is the only moment a ring's size is
    /// still a decision. Passing the default re-states the 4 MiB baked into
    /// `bpf/warden.bpf.c`; an operator who never edits the new key still gets a
    /// ring large enough for the attach-window burst measured on rc.3.
    #[allow(dead_code)]
    pub fn attach(ring_bytes: u32, egress: Option<(&Path, bool)>) -> anyhow::Result<Self> {
        Self::attach_v3(ring_bytes, egress.map(|(p, arm)| (p, &[][..], arm)), None)
    }

    #[allow(dead_code)]
    pub fn attach_multi(
        ring_bytes: u32,
        egress: Option<(&Path, &[PathBuf], bool)>,
    ) -> anyhow::Result<Self> {
        Self::attach_v3(ring_bytes, egress, None)
    }

    pub fn attach_v3(
        ring_bytes: u32,
        egress: Option<(&Path, &[PathBuf], bool)>,
        wire_tap_cgroups: Option<&[PathBuf]>,
    ) -> anyhow::Result<Self> {
        Self::attach_v4(ring_bytes, egress, wire_tap_cgroups, None)
    }

    pub fn attach_v4(
        ring_bytes: u32,
        egress: Option<(&Path, &[PathBuf], bool)>,
        wire_tap_cgroups: Option<&[PathBuf]>,
        xdp: Option<(&[String], XdpAttachModePref, bool)>,
    ) -> anyhow::Result<Self> {
        Ok(Self::attach_v4_with_map_fds(ring_bytes, egress, wire_tap_cgroups, xdp)?.0)
    }

    /// `attach_v4` plus a duplicated descriptor table for every map in
    /// [`BROKER_MAP_SLOTS`]. The descriptor copy is taken before any map is
    /// moved into a typed handle, so the broker keeps owning the loaded object
    /// while the core can reconstruct read/write handles from `SCM_RIGHTS`.
    pub fn attach_v4_with_map_fds(
        ring_bytes: u32,
        egress: Option<(&Path, &[PathBuf], bool)>,
        wire_tap_cgroups: Option<&[PathBuf]>,
        xdp: Option<(&[String], XdpAttachModePref, bool)>,
    ) -> anyhow::Result<(Self, MapFdBundle)> {
        let gate = PerfGate::read();
        if gate.refuses_tracepoints() {
            return Err(anyhow::anyhow!(gate.explain()));
        }

        let mut ebpf = EbpfLoader::new()
            // The rc.8 object uses INODE_STORAGE/TASK_STORAGE maps for kernel
            // inode and task pinning. Aya 0.13 parses those map types but marks
            // them unsupported; the loader updates them through raw bpf(2)
            // helpers (raw_fd_of_map handles Map::Unsupported), so the object
            // must be allowed to load them.
            .allow_unsupported_maps()
            .set_max_entries("events", ring_bytes)
            .load(WARDEN_OBJ)?;

        // RASA-091: Keep event emit gates (`CFG_*_EMIT`), enforcement arm gates
        // (`CFG_ENFORCE_ARM`, `CFG_EGRESS_ARM`, `CFG_EGRESS_PKT_ARM`), and
        // `CFG_NET_VOLUME_EMIT` muted (`0`, kernel-default) during `attach_v4` so
        // telemetry never floods an undrained ring buffer while userspace resolves
        // policy maps, guarded inodes, and protected PIDs. Only `CFG_AGENT_TGID`
        // is published before program attach.
        let expected_agent_tgid = {
            let cfg_map = ebpf
                .map_mut("runtime_cfg")
                .ok_or_else(|| anyhow::anyhow!("map runtime_cfg missing"))?;
            let mut runtime_cfg_seed: Array<&mut MapData, u32> = Array::try_from(cfg_map)?;
            // H-04: Publish the TGID the kernel sees via
            // `bpf_get_current_pid_tgid() >> 32`. A private container procfs
            // exposes only the container-local PID in `NStgid:`; that value is
            // never a host/root TGID. Accept `NStgid:` only when the procfs
            // superblock is proven to be mounted in the init PID namespace;
            // inside the init PID namespace `process::id()` is authoritative.
            // Otherwise refuse to attach without a verified identity.
            let in_init_pid_ns = std::fs::read_link("/proc/self/ns/pid")
                .ok()
                .and_then(|p| p.to_str().map(|s| s == INIT_PID_NAMESPACE_LINK))
                .unwrap_or(false);
            let procfs_in_init_pid_ns = if in_init_pid_ns {
                true
            } else {
                std::fs::read_link("/proc/1/ns/pid")
                    .ok()
                    .and_then(|p| p.to_str().map(|s| s == INIT_PID_NAMESPACE_LINK))
                    .unwrap_or(false)
            };
            let process_id = std::process::id();
            let tgid = match std::fs::read_to_string("/proc/self/status") {
                Ok(status) => root_pid_namespace_tgid_from_status(
                    &status,
                    process_id,
                    in_init_pid_ns,
                    procfs_in_init_pid_ns,
                )
                .context("resolving root PID namespace TGID for CFG_AGENT_TGID")?,
                Err(err) if in_init_pid_ns => {
                    log::warn!(
                        "reading /proc/self/status failed ({err}); using process id {process_id} \
                         as CFG_AGENT_TGID inside the init PID namespace"
                    );
                    process_id
                }
                Err(err) => {
                    return Err(err).context(
                        "reading /proc/self/status to resolve root PID namespace TGID \
                         outside the init PID namespace",
                    );
                }
            };
            if tgid == 0 {
                anyhow::bail!("resolved CFG_AGENT_TGID is zero; refusing to attach");
            }
            runtime_cfg_seed
                .set(CFG_AGENT_TGID, tgid, 0)
                .context("publishing CFG_AGENT_TGID into runtime_cfg")?;
            tgid
        };

        // R28-T1-05: Load `aya::Btf` and `RawBtf` ONCE at startup and reuse both
        // across all fentry/fexit/LSM preflight checks (eliminates 7x redundant parsing).
        let cached_sys_btf = Btf::from_sys_fs();
        let kernel_btf = cached_sys_btf.as_ref().ok();
        let cached_raw_btf = crate::btf_compat::load_host_btf(crate::btf_compat::BTF_PATH);

        // 1. exec tripwire — tracepoint sched:sched_process_exec.
        {
            let prog: &mut TracePoint = ebpf
                .program_mut("warden_on_exec")
                .ok_or_else(|| anyhow::anyhow!("program warden_on_exec missing from object"))?
                .try_into()?;
            prog.load()?;
            prog.attach("sched", "sched_process_exec")?;
        }

        // 1b. real-time process lifecycle (fork & exit) + in-memory RWX guards (best-effort).
        let mut optional_hook_warnings: Vec<String> = Vec::new();
        if let Err(e) = Self::attach_prefer_fentry(
            &mut ebpf,
            "warden_on_fork_fentry",
            "warden_on_fork",
            "wake_up_new_task",
            kernel_btf,
        ) {
            let msg = format!("optional hook wake_up_new_task unavailable: {e}");
            log::warn!("{msg}");
            optional_hook_warnings.push(msg);
        }
        let mut on_exit_attached = false;
        match ebpf.program_mut("warden_on_exit") {
            Some(raw_p) => match <&mut TracePoint>::try_from(raw_p) {
                Ok(prog) => match prog
                    .load()
                    .and_then(|_| prog.attach("sched", "sched_process_exit"))
                {
                    Ok(_) => on_exit_attached = true,
                    Err(e) => {
                        let msg = format!(
                            "optional hook tp/sched/sched_process_exit unavailable ({e}); userspace periodic stash reaper enabled (WRD-22)"
                        );
                        log::warn!("{msg}");
                        optional_hook_warnings.push(msg);
                    }
                },
                Err(e) => {
                    let msg = format!("optional hook warden_on_exit type mismatch: {e}");
                    log::warn!("{msg}");
                    optional_hook_warnings.push(msg);
                }
            },
            None => {
                let msg = "optional hook warden_on_exit missing from BPF object".to_string();
                log::warn!("{msg}");
                optional_hook_warnings.push(msg);
            }
        }
        if let Err(e) = Self::attach_prefer_fentry(
            &mut ebpf,
            "warden_on_mprotect_fentry",
            "warden_on_mprotect",
            "security_file_mprotect",
            kernel_btf,
        ) {
            let msg = format!("optional hook security_file_mprotect unavailable: {e}");
            log::warn!("{msg}");
            optional_hook_warnings.push(msg);
        }
        match ebpf.program_mut("warden_on_mmap") {
            Some(raw_p) => match <&mut KProbe>::try_from(raw_p) {
                Ok(prog) => {
                    if let Err(e) = prog
                        .load()
                        .and_then(|_| prog.attach("security_mmap_file", 0))
                    {
                        let msg =
                            format!("optional hook kprobe/security_mmap_file unavailable: {e}");
                        log::warn!("{msg}");
                        optional_hook_warnings.push(msg);
                    }
                }
                Err(e) => {
                    let msg = format!("optional hook warden_on_mmap type mismatch: {e}");
                    log::warn!("{msg}");
                    optional_hook_warnings.push(msg);
                }
            },
            None => {
                let msg = "optional hook warden_on_mmap missing from BPF object".to_string();
                log::warn!("{msg}");
                optional_hook_warnings.push(msg);
            }
        }

        // 2. takedown tripwire — fentry (fallback kprobe) on security_task_kill.
        Self::attach_prefer_fentry(
            &mut ebpf,
            "warden_on_task_kill_fentry",
            "warden_on_task_kill",
            "security_task_kill",
            kernel_btf,
        )?;

        // 3. inspect/inject tripwire — fentry (fallback kprobe) on security_ptrace_access_check.
        Self::attach_prefer_fentry(
            &mut ebpf,
            "warden_on_ptrace_fentry",
            "warden_on_ptrace",
            "security_ptrace_access_check",
            kernel_btf,
        )?;

        // 4. egress tripwire — fentry (fallback kprobe) on security_socket_connect (C2 dial-out).
        Self::attach_prefer_fentry(
            &mut ebpf,
            "warden_on_connect_fentry",
            "warden_on_connect",
            "security_socket_connect",
            kernel_btf,
        )?;

        // 4b/4c. Internal-function network probes. These are OPTIONAL
        // enrichment: `__inet_stream_connect` and `inet_accept` are not stable
        // LSM hooks, and a kernel that inlines or hides them must not take down
        // Process/Credential coverage. Each of the four program halves records
        // its own attachment state; a missing half invalidates only the pair it
        // belongs to, and the degraded claim is surfaced by `network_hooks`.
        let mut network_hooks = NetworkHookCoverage::default();
        for (prog_name, target, slot) in [
            (
                "warden_on_connect_start",
                "__inet_stream_connect",
                "connect_start",
            ),
            (
                "warden_on_connect_result",
                "__inet_stream_connect",
                "connect_result",
            ),
            ("warden_on_accept_start", "inet_accept", "accept_start"),
            ("warden_on_flow", "inet_accept", "accept_flow"),
        ] {
            network_hooks.set(slot, LsmHookState::Attaching);
            match Self::attach_one_kprobe(&mut ebpf, prog_name, target) {
                Ok(()) => network_hooks.set(slot, LsmHookState::Attached),
                Err(e) => {
                    network_hooks.set(slot, LsmHookState::Failed);
                    log::warn!(
                        "network: optional probe {prog_name} on {target} could not attach ({e}); \
                         network coverage is degraded, core sensors keep running"
                    );
                }
            }
        }
        if !network_hooks.connect_pair_complete() || !network_hooks.accept_pair_complete() {
            log::warn!(
                "network: attachment summary {}/4; connect_pair={}, accept_pair={}",
                network_hooks.attached_count(),
                network_hooks.connect_pair_complete(),
                network_hooks.accept_pair_complete()
            );
        }

        // ── network volume counters (N-05, roadmap stage 16b) ────────────────
        //
        // Three fexit programs that write a map instead of a ring record, so the
        // answer to "how many bytes did this cgroup move" does not depend on the
        // ring having survived the traffic that prompted the question. They are
        // attached here — at load time, gated per-event inside the kernel by
        // CFG_NET_VOLUME_EMIT — because a counter map only accumulates while the
        // agent runs, and a sensor that attached lazily on first read would report
        // zero for every interval before it.
        //
        // The degradation contract is N-14's, and it is the reason this block
        // looks different from the twelve above it: a fexit target that does not
        // resolve, or is not ftrace-able, fails `FExit::load`. Propagating that
        // would mean the whole guardian refusing to start because an *observational*
        // byte counter was unavailable on this kernel — the exact asymmetry the
        // report names as unacceptable for an 8-bit field, one notch larger. So
        // each of the six is attempted on its own, the outcome is recorded per
        // hook, and `main.rs` prints which halves are missing on every run. A host
        // where `tcp_cleanup_rbuf` was inlined gets egress totals and a loud note
        // saying the ingress half is absent, which is a different claim from a
        // host where nothing attached.
        // M15: check the kernel's own FUNC prototypes BEFORE asking aya to load
        // an fexit against them. An argument-count drift is not an attach failure
        // to be discovered in a generic warning: it is a deliberate skip with a
        // named cause, and the coverage line must carry that cause. UNKNOWN (an
        // unreadable BTF) does NOT block an attempt — only a measured mismatch
        // does, so a transient file-read problem cannot manufacture a gap.
        let mut volume_hooks = net_vol::VolumeHooks::default();
        let abi = match &cached_raw_btf {
            Ok(raw) => crate::btf_compat::check_all_against(raw),
            Err(reason) => crate::net_vol::VolumeHook::ALL
                .iter()
                .map(|&hook| crate::btf_compat::HookCompatibility {
                    hook,
                    status: crate::btf_compat::Compatibility::Unknown,
                    detail: reason.clone(),
                    selected_prog: None,
                })
                .collect(),
        };
        for status in &abi {
            if status.status.blocks_attach() {
                volume_hooks.reject_abi(status.hook, status.reason());
                log::warn!(
                    "net_volume: BTF ABI preflight skipped fexit/{}: {}. The hook is not \
                     compatible with this kernel's prototype; its totals will be reported as \
                     absent with this reason, not as zero traffic.",
                    status.hook.func(),
                    status.reason()
                );
            }
        }
        if abi
            .iter()
            .all(|s| s.status == crate::btf_compat::Compatibility::Compatible)
        {
            log::info!(
                "net_volume: BTF ABI preflight matched all six fexit prototypes on this kernel"
            );
        }
        match &cached_sys_btf {
            Ok(btf) => {
                for hook in net_vol::VolumeHook::ALL {
                    if let Some(reason) = volume_hooks.abi_reason(hook) {
                        log::warn!(
                            "net_volume: fexit/{} was not loaded because BTF ABI preflight \
                             rejected it: {reason}",
                            hook.func()
                        );
                        continue;
                    }
                    let selected_prog = abi
                        .iter()
                        .find(|s| s.hook == hook)
                        .map(|s| s.prog_name())
                        .unwrap_or_else(|| hook.prog_name());
                    if selected_prog != hook.prog_name() {
                        log::info!(
                            "net_volume: BTF ABI selected cross-kernel variant {selected_prog} for fexit/{}",
                            hook.func()
                        );
                    }
                    match Self::attach_one_fexit(&mut ebpf, hook, selected_prog, btf) {
                        Ok(()) => volume_hooks.attach(hook),
                        Err(e) => log::warn!(
                            "net_volume: {} could not attach to fexit/{} ({e}); {} will stay \
                             empty on this kernel. Warden continues — the counter is \
                             observational, and a missing half is reported by the coverage \
                             line rather than being silently read as zero traffic. To check \
                             whether the target is attachable at all, look for it in \
                             /sys/kernel/tracing/available_filter_functions.",
                            hook.prog_name(),
                            hook.func(),
                            hook.measures()
                        ),
                    }
                }
            }
            Err(e) => {
                log::warn!(
                    "net_volume: kernel BTF unavailable ({e}); the fexit volume counters cannot \
                     load, so no byte or operation totals will be kept this run. Every other \
                     sensor is unaffected."
                );
            }
        }

        // 5. privilege-escalation tripwire — kprobe on commit_creds (privesc).
        // This one is mandatory: it carries both the legacy raise record and
        // the append-only verified state snapshot.
        Self::attach_prefer_fentry(
            &mut ebpf,
            "warden_on_commit_creds_fentry",
            "warden_on_commit_creds",
            "commit_creds",
            kernel_btf,
        )?;

        // 5b. set*id LSM ATTEMPT/RESULT probes. Unlike commit_creds these are
        // OPTIONAL: `security_task_fix_set*` are static kernel functions whose
        // symbols may be hidden or blacklisted on an otherwise healthy host.
        // A failed probe must never stop the mandatory sensors, but pretending
        // the attempt stream exists when one is absent would be a false claim —
        // so every failure is recorded and logged by name here, and surfaced
        // again on the startup coverage line in main.rs. All six programs return
        // 0 in-kernel: detection only, no LSM verdict can be changed by Warden.
        let mut cred_hooks = CredHookCoverage::default();
        for probe in CredProbe::ALL {
            let prog: &mut KProbe = match ebpf.program_mut(probe.program_name()) {
                Some(p) => match p.try_into() {
                    Ok(prog) => prog,
                    Err(e) => {
                        cred_hooks.fail(probe, format!("wrong program type: {e}"));
                        log::warn!(
                            "credential_detection: {} ({}/{}) is unavailable: wrong program type \
                             ({e}). Set*id attempt coverage is DEGRADED; verified commit_creds \
                             state remains available.",
                            probe.half(),
                            probe.target(),
                            probe.program_name()
                        );
                        continue;
                    }
                },
                None => {
                    cred_hooks.fail(probe, "program missing from embedded object".to_string());
                    log::warn!(
                        "credential_detection: {} ({}/{}) is unavailable: program missing from \
                         embedded object. Set*id attempt coverage is DEGRADED; verified \
                         commit_creds state remains available.",
                        probe.half(),
                        probe.target(),
                        probe.program_name()
                    );
                    continue;
                }
            };
            if let Err(e) = prog.load().and_then(|_| prog.attach(probe.target(), 0)) {
                cred_hooks.fail(probe, e.to_string());
                log::warn!(
                    "credential_detection: {} ({}/{}) could not load or attach: {e}. Set*id \
                     attempt coverage is DEGRADED on this kernel; no result will be fabricated \
                     from the return side. Verified commit_creds state remains available. Check \
                     /sys/kernel/tracing/available_filter_functions for {}.",
                    probe.half(),
                    probe.target(),
                    probe.program_name(),
                    probe.target()
                );
            } else {
                cred_hooks.attach(probe);
            }
        }
        if cred_hooks.all_attached() {
            log::info!(
                "credential_detection: all six set*id LSM entry/result probes attached \
                 (security_task_fix_setuid, security_task_fix_setgid, security_task_fix_setgroups)"
            );
        }

        // 6. rootkit tripwire — tracepoint module:module_load (LKM implant).
        {
            let prog: &mut TracePoint = ebpf
                .program_mut("warden_on_module_load")
                .ok_or_else(|| anyhow::anyhow!("program warden_on_module_load missing"))?
                .try_into()?;
            prog.load()?;
            prog.attach("module", "module_load")?;
        }

        // 6b. Stage 4 APT sensor — tracepoint io_uring:io_uring_create (best-effort;
        // kernels built without CONFIG_IO_URING log a warning and continue normally).
        if let Some(raw_p) = ebpf.program_mut("handle_io_uring_create") {
            if let Ok(prog) = <&mut TracePoint>::try_from(raw_p) {
                if let Err(e) = prog
                    .load()
                    .and_then(|_| prog.attach("io_uring", "io_uring_create"))
                {
                    let msg = format!("optional hook tp/io_uring/io_uring_create unavailable: {e}");
                    log::warn!("{msg}");
                    optional_hook_warnings.push(msg);
                } else {
                    log::info!("attached optional APT sensor tp/io_uring/io_uring_create");
                }
            }
        }

        // 7. ransomware / tamper tripwires — kprobes on the two destructive-file
        // LSM chokepoints. Both feed one WARDEN_FILE kind, distinguished by op.
        Self::attach_prefer_fentry(
            &mut ebpf,
            "warden_on_inode_rename_fentry",
            "warden_on_inode_rename",
            "security_inode_rename",
            kernel_btf,
        )?;
        Self::attach_prefer_fentry(
            &mut ebpf,
            "warden_on_inode_unlink_fentry",
            "warden_on_inode_unlink",
            "security_inode_unlink",
            kernel_btf,
        )?;

        // 8. persistence tripwire — kprobe on security_inode_create. A file
        // dropped into a boot/login-survival directory (systemd unit, cron,
        // autostart, authorized_keys, …); the kernel captures the path ladder and
        // userspace holds the persistence-dir allowlist.
        Self::attach_prefer_fentry(
            &mut ebpf,
            "warden_on_inode_create_fentry",
            "warden_on_inode_create",
            "security_inode_create",
            kernel_btf,
        )?;
        // W8-M05: Hardlink (O_TMPFILE materialization) & symlink persistence hooks.
        for (prog_name, sym) in [
            ("warden_on_inode_link", "security_inode_link"),
            ("warden_on_inode_symlink", "security_inode_symlink"),
        ] {
            if let Some(raw_p) = ebpf.program_mut(prog_name) {
                if let Ok(prog) = <&mut KProbe>::try_from(raw_p) {
                    if let Err(e) = prog.load().and_then(|_| prog.attach(sym, 0)) {
                        let msg =
                            format!("optional persistence hook kprobe/{sym} unavailable: {e}");
                        log::warn!("{msg}");
                        optional_hook_warnings.push(msg);
                    }
                }
            }
        }

        // 9. bind-shell / backdoor tripwire — kprobe on security_socket_listen. A
        // socket entering LISTEN is the inbound dual of egress: the box is now
        // waiting for the attacker to dial in. Userspace holds the port allowlist.
        {
            let prog: &mut KProbe = ebpf
                .program_mut("warden_on_listen")
                .ok_or_else(|| anyhow::anyhow!("program warden_on_listen missing"))?
                .try_into()?;
            prog.load()?;
            prog.attach("security_socket_listen", 0)?;
        }

        // 10. eBPF-rootkit tripwire — kprobe on security_bpf. Emits only on
        // BPF_PROG_LOAD (map ops are far too hot and uninteresting). Warden loads
        // its own programs before this probe attaches, so it never trips itself.
        {
            let prog: &mut KProbe = ebpf
                .program_mut("warden_on_bpf")
                .ok_or_else(|| anyhow::anyhow!("program warden_on_bpf missing"))?
                .try_into()?;
            prog.load()?;
            prog.attach("security_bpf", 0)?;
        }

        // 11. container-escape tripwire — kprobe on security_sb_mount. A mount
        // (especially a bind mount of the host root/device tree) is how a
        // contained attacker breaks containment; userspace holds the source
        // allowlist.
        {
            let prog: &mut KProbe = ebpf
                .program_mut("warden_on_sb_mount")
                .ok_or_else(|| anyhow::anyhow!("program warden_on_sb_mount missing"))?
                .try_into()?;
            prog.load()?;
            prog.attach("security_sb_mount", 0)?;
        }
        for (prog_name, sym, desc) in [
            (
                "warden_on_move_mount",
                "security_move_mount",
                "new mount API (open_tree/move_mount)",
            ),
            (
                "warden_on_sb_pivotroot",
                "security_sb_pivotroot",
                "pivot_root(2) container root swap",
            ),
            (
                "warden_on_sb_umount",
                "security_sb_umount",
                "umount2(2) tracefs/mount tamper",
            ),
        ] {
            match ebpf.program_mut(prog_name) {
                Some(raw_p) => match <&mut KProbe>::try_from(raw_p) {
                    Ok(prog) => {
                        if let Err(e) = prog.load().and_then(|_| prog.attach(sym, 0)) {
                            let msg = format!(
                                "mount: optional kprobe/{sym} attach failed ({e}); {desc} unmonitored"
                            );
                            log::warn!("{msg}");
                            optional_hook_warnings.push(msg);
                        }
                    }
                    Err(e) => {
                        let msg = format!("mount: {prog_name} type mismatch: {e}");
                        log::warn!("{msg}");
                        optional_hook_warnings.push(msg);
                    }
                },
                None => {
                    let msg = format!("mount: optional hook {prog_name} missing from BPF object");
                    log::warn!("{msg}");
                    optional_hook_warnings.push(msg);
                }
            }
        }

        // 12. the ENFORCING half — 7 BPF-LSM programs that can return -EPERM to
        // actually DENY a touch of a guarded inode (every other program only
        // observes or counts).
        // These attach ONLY when the "bpf" LSM is in the kernel's active list
        // (CONFIG_BPF_LSM=y AND `bpf` present in `lsm=` at boot). On a kernel
        // without it, `Btf::from_sys_fs` or `Lsm::attach` fails — and that must NOT
        // take the whole guardian down: the 11 sensors above are fully functional
        // and valuable on their own. So we treat an LSM failure as "enforcement
        // unavailable on this host", log it loudly ONCE, and continue detection-only.
        // `lsm_attached` records which world we're in; main.rs surfaces it and
        // `sync_guarded_inodes` refuses to pretend it's guarding when it isn't.
        // W8-HI-01: Populate `warden_owned_maps` with every map ID owned by this
        // Warden instance BEFORE attaching `warden_guard_bpf_map` so any foreign
        // process attempting `BPF_MAP_GET_FD_BY_ID` / `BPF_OBJ_GET` against our
        // maps is immediately blocked by the kernel LSM hook.
        Self::populate_owned_map_ids(&mut ebpf);

        let mut lsm_hooks = LsmCoverage::new();
        let lsm_attached = match &cached_sys_btf {
            Ok(btf) => {
                let mut attached_links: Vec<(&'static str, &'static str, LsmLinkId)> = Vec::new();
                let mut critical_links: Vec<(&'static str, LsmLinkId)> = Vec::new();
                let mut failure: Option<String> = None;
                for (prog_name, hook) in LSM_PROGRAMS {
                    lsm_hooks.set(prog_name, LsmHookState::Attaching);
                    let actual_prog: &'static str = if *hook == "inode_setattr" {
                        match cached_raw_btf
                            .as_ref()
                            .map_err(|e| e.clone())
                            .and_then(crate::btf_compat::select_inode_setattr_variant)
                        {
                            Ok(variant) => {
                                log::info!(
                                    "enforce: BTF selected {} for lsm/inode_setattr ({})",
                                    variant.prog_name(),
                                    variant.describe()
                                );
                                variant.prog_name()
                            }
                            Err(e) => {
                                // R28-T1-09: Distinguish transient/unknown BTF parse errors from
                                // measured ABI incompatibility by falling back to the primary
                                // prog_name and letting kernel/aya BTF attachment verify it.
                                log::warn!(
                                    "enforce: RawBtf inode_setattr preflight unavailable ({e}); falling back to {prog_name} via kernel BTF verification"
                                );
                                prog_name
                            }
                        }
                    } else {
                        prog_name
                    };
                    match Self::attach_one_lsm(&mut ebpf, actual_prog, hook, btf) {
                        Ok(link) => {
                            lsm_hooks.set(prog_name, LsmHookState::Attached);
                            attached_links.push((prog_name, actual_prog, link));
                        }
                        Err(e) => {
                            lsm_hooks.set(prog_name, LsmHookState::Failed);
                            failure = Some(format!("{actual_prog} on lsm/{hook}: {e}"));
                            break;
                        }
                    }
                }
                if failure.is_none() {
                    // W8-HI-11: Attach security-critical additive LSM interlocks; any failure
                    // (including a missing program in the shipped object) is logged as
                    // endpoint:self_degraded and recorded as a critical warning.
                    for (prog_name, hook) in CRITICAL_ADDITIVE_LSM_PROGRAMS {
                        // W7-03: BTF arity preflight for dual-arity xattr LSM hooks so
                        // Linux < 5.12 and Linux >= 5.12 both select their exact prototype.
                        let actual_prog: &'static str = if *hook == "inode_setxattr" {
                            match cached_raw_btf
                                .as_ref()
                                .map_err(|e| e.clone())
                                .and_then(crate::btf_compat::select_inode_setxattr_variant)
                            {
                                Ok(variant) => {
                                    log::info!(
                                        "enforce: BTF selected {} for lsm/inode_setxattr ({})",
                                        variant.prog_name(),
                                        variant.describe()
                                    );
                                    variant.prog_name()
                                }
                                Err(e) => {
                                    let msg = format!(
                                        "endpoint:self_degraded: lsm/inode_setxattr BTF arity preflight failed: {e}"
                                    );
                                    log::error!("{msg}");
                                    optional_hook_warnings.push(msg.clone());
                                    failure = Some(msg);
                                    break;
                                }
                            }
                        } else if *hook == "inode_removexattr" {
                            match cached_raw_btf
                                .as_ref()
                                .map_err(|e| e.clone())
                                .and_then(crate::btf_compat::select_inode_removexattr_variant)
                            {
                                Ok(variant) => {
                                    log::info!(
                                        "enforce: BTF selected {} for lsm/inode_removexattr ({})",
                                        variant.prog_name(),
                                        variant.describe()
                                    );
                                    variant.prog_name()
                                }
                                Err(e) => {
                                    let msg = format!(
                                        "endpoint:self_degraded: lsm/inode_removexattr BTF arity preflight failed: {e}"
                                    );
                                    log::error!("{msg}");
                                    optional_hook_warnings.push(msg.clone());
                                    failure = Some(msg);
                                    break;
                                }
                            }
                        } else if *hook == "bpf" {
                            match cached_raw_btf
                                .as_ref()
                                .map_err(|e| e.clone())
                                .and_then(crate::btf_compat::select_bpf_variant)
                            {
                                Ok(variant) => {
                                    log::info!(
                                        "enforce: BTF selected {} for lsm/bpf ({})",
                                        variant.prog_name(),
                                        variant.describe()
                                    );
                                    variant.prog_name()
                                }
                                Err(e) => {
                                    let msg = format!(
                                        "endpoint:self_degraded: lsm/bpf BTF arity preflight failed: {e}"
                                    );
                                    log::error!("{msg}");
                                    optional_hook_warnings.push(msg.clone());
                                    failure = Some(msg);
                                    break;
                                }
                            }
                        } else {
                            prog_name
                        };
                        if ebpf.program(actual_prog).is_none() {
                            let msg = format!(
                                "endpoint:self_degraded: critical LSM hook {actual_prog} on lsm/{hook} is MISSING from the object"
                            );
                            log::error!("{msg}");
                            optional_hook_warnings.push(msg.clone());
                            failure = Some(msg);
                            break;
                        }
                        match Self::attach_one_lsm(&mut ebpf, actual_prog, hook, btf) {
                            Ok(link) => {
                                log::info!(
                                    "enforce: attached critical additive {actual_prog} on lsm/{hook}"
                                );
                                critical_links.push((actual_prog, link));
                            }
                            Err(e) => {
                                let msg = format!(
                                    "endpoint:self_degraded: critical LSM hook {actual_prog} on lsm/{hook} FAILED to attach ({e})"
                                );
                                log::error!("{msg}");
                                optional_hook_warnings.push(msg.clone());
                                failure = Some(msg);
                                break;
                            }
                        }
                    }
                }
                if failure.is_none() {
                    for (prog_name, hook) in OPTIONAL_LSM_PROGRAMS {
                        if ebpf.program(prog_name).is_some() {
                            match Self::attach_one_lsm(&mut ebpf, prog_name, hook, btf) {
                                Ok(_link) => {
                                    log::info!(
                                        "enforce: attached optional {prog_name} on lsm/{hook}"
                                    );
                                }
                                Err(e) => {
                                    let msg = format!(
                                        "enforce: optional {prog_name} on lsm/{hook} unavailable ({e})"
                                    );
                                    log::warn!("{msg}");
                                    optional_hook_warnings.push(msg);
                                }
                            }
                        }
                    }
                }
                if let Some(reason) = failure {
                    // All mandatory hooks are required for enforcement. Roll back
                    // every link that did attach — including critical additive
                    // hooks — so no orphan enforcement link stays live while the
                    // endpoint is reported unusable.
                    for (prog_name, link) in critical_links {
                        match Self::detach_one_lsm(&mut ebpf, prog_name, link) {
                            Ok(()) => {}
                            Err(e) => {
                                log::error!(
                                    "endpoint:self_degraded: rollback of critical LSM hook \
                                     {prog_name} failed ({e}); its attachment state is UNKNOWN"
                                );
                            }
                        }
                    }
                    for (logical_name, actual_prog, link) in attached_links {
                        match Self::detach_one_lsm(&mut ebpf, actual_prog, link) {
                            Ok(()) => lsm_hooks.set(logical_name, LsmHookState::Detached),
                            Err(e) => {
                                // The link may still be live: UNKNOWN is the
                                // only honest state when cleanup cannot be
                                // confirmed.
                                lsm_hooks.set(logical_name, LsmHookState::Unknown);
                                log::error!(
                                    "enforce: rollback of {actual_prog} failed ({e}); treating its \
                                     attachment state as UNKNOWN"
                                );
                            }
                        }
                    }
                    lsm_hooks.fail_rest(LsmHookState::NotAttempted);
                    lsm_hooks.reason = Some(reason.clone());
                    log::warn!(
                        "enforce: incomplete BPF-LSM attachment ({}); enforcement is UNAVAILABLE \
                         and all confirmed links were rolled back. Warden continues in \
                         detection-only mode. To enable in-kernel denial, add `bpf` to the boot \
                         LSM list (e.g. lsm=landlock,lockdown,yama,integrity,apparmor,bpf) and \
                         reboot.",
                        lsm_hooks.summary()
                    );
                }
                lsm_hooks.complete()
            }
            Err(e) => {
                lsm_hooks.fail_rest(LsmHookState::NotAttempted);
                lsm_hooks.reason = Some(format!("kernel BTF unavailable: {e}"));
                log::warn!(
                    "enforce: kernel BTF unavailable ({e}); BPF-LSM enforcement cannot load. \
                     Warden continues in detection-only mode."
                );
                false
            }
        };
        // 13. Phase 7 cgroup egress (OPTIONAL, OFF BY DEFAULT). Unlike every
        // sensor above, these four programs are only loaded and attached when
        // the operator explicitly named an isolated cgroup. `None` means the
        // object still carries the programs and maps, but nothing is attached,
        // nothing is armed, and no rule can deny traffic. A config knob alone
        // cannot manufacture a deny primitive: the hook facts below come from
        // `bpf_link_create` succeeding, not from what was requested.
        let (
            egress_hooks,
            egress_pkt_attached,
            attached_cgroups,
            egress_enabled,
            egress_armed,
            wire_tap_attached,
            wire_tap_any_attached,
        ) = match (egress, wire_tap_cgroups) {
            (Some((cgroup_path, extras, arm)), wire_opt) => {
                // Validate and deduplicate primary + extra_cgroups + tap_cgroups from open fds
                // before any attach happens (TOCTOU-free via open_validated_cgroup).
                let primary = open_validated_cgroup(cgroup_path)?;
                let mut seen_ids: BTreeSet<(u64, u64)> = BTreeSet::new();
                let mut cgroups: Vec<File> = Vec::new();
                seen_ids.insert(file_identity(&primary)?);
                cgroups.push(primary);
                for extra in extras {
                    let cg = open_validated_cgroup(extra)?;
                    if seen_ids.insert(file_identity(&cg)?) {
                        cgroups.push(cg);
                    }
                }
                let mut wire_extra: Vec<File> = Vec::new();
                if let Some(wt_list) = wire_opt {
                    for wt in wt_list {
                        let cg = open_validated_cgroup(wt)?;
                        if seen_ids.insert(file_identity(&cg)?) {
                            wire_extra.push(cg);
                        }
                    }
                }

                // H-06: Keep enforcing egress cgroups strictly separated from
                // observation-only wire_tap cgroups (`wire_extra`) so attaching
                // wire_tap never silently extends egress enforcement to extra cgroups.
                let egress_targets: Vec<&File> = cgroups.iter().collect();
                let all_targets: Vec<&File> = cgroups.iter().chain(wire_extra.iter()).collect();
                let mut hooks = EgressHooks::default();
                for hook in EgressHook::ALL {
                    match Self::attach_one_cgroup_refs(&mut ebpf, hook, &egress_targets) {
                        Ok(()) => hooks.mark(hook),
                        Err(e) => log::warn!(
                            "egress: {} could not attach to {} cgroup(s) ({e}); this \
                             protocol's denies will NOT be enforced. Warden continues — a \
                             partial attach is reported as DEGRADED by the policy claim, \
                             never as full coverage.",
                            hook.program_name(),
                            egress_targets.len()
                        ),
                    }
                }
                let pkt_attached = match Self::attach_pkt_egress_refs(&mut ebpf, &egress_targets) {
                    Ok(()) => true,
                    Err(e) => {
                        log::warn!(
                            "egress: {EGRESS_PKT_PROGRAM_NAME} (cgroup_skb/egress) could \
                             not attach ({e}); already-established sockets will not be cut off"
                        );
                        false
                    }
                };
                let wire_in_ok = if wire_opt.is_some() {
                    match Self::attach_wire_ingress_refs(&mut ebpf, &all_targets) {
                        Ok(()) => true,
                        Err(e) => {
                            log::warn!(
                                "wire_tap: warden_wire_ingress (cgroup_skb/ingress) attach \
                                 failed ({e}); DNS answer pinning disabled"
                            );
                            false
                        }
                    }
                } else {
                    false
                };
                if wire_opt.is_some() && !wire_extra.is_empty() {
                    log::warn!(
                        "wire_tap: {} extra tap_cgroup(s) receive ingress DNS tap only (H-06                          prevents attaching warden_egress_pkt to non-egress cgroups); reporting                          wire_tap_attached=false for partial coverage",
                        wire_extra.len()
                    );
                }
                (
                    hooks,
                    pkt_attached,
                    cgroups.len(),
                    true,
                    arm,
                    wire_opt.is_some() && pkt_attached && wire_in_ok && wire_extra.is_empty(),
                    wire_opt.is_some() && (pkt_attached || wire_in_ok),
                )
            }
            (None, Some(wt_list)) => {
                // Wire-tap-only attach (egress enforcement remains completely disabled).
                let mut seen_ids: BTreeSet<(u64, u64)> = BTreeSet::new();
                let mut cgroups: Vec<File> = Vec::new();
                for wt in wt_list {
                    let cg = open_validated_cgroup(wt)?;
                    if seen_ids.insert(file_identity(&cg)?) {
                        cgroups.push(cg);
                    }
                }
                let refs: Vec<&File> = cgroups.iter().collect();
                for hook in EgressHook::ALL {
                    if let Err(e) = Self::attach_one_cgroup_refs(&mut ebpf, hook, &refs) {
                        let msg = format!(
                            "wire_tap: {} attach failed ({e}); socket_cookie attribution partial",
                            hook.program_name()
                        );
                        log::warn!("{msg}");
                        optional_hook_warnings.push(msg);
                    }
                }
                let out_ok = match Self::attach_pkt_egress_refs(&mut ebpf, &refs) {
                    Ok(()) => true,
                    Err(e) => {
                        let msg = format!("wire_tap: cgroup_skb/egress attach failed ({e})");
                        log::warn!("{msg}");
                        optional_hook_warnings.push(msg);
                        false
                    }
                };
                let in_ok = match Self::attach_wire_ingress_refs(&mut ebpf, &refs) {
                    Ok(()) => true,
                    Err(e) => {
                        let msg = format!("wire_tap: cgroup_skb/ingress attach failed ({e})");
                        log::warn!("{msg}");
                        optional_hook_warnings.push(msg);
                        false
                    }
                };
                (
                    EgressHooks::default(),
                    false,
                    0,
                    false,
                    false,
                    !refs.is_empty() && out_ok && in_ok,
                    !refs.is_empty() && (out_ok || in_ok),
                )
            }
            (None, None) => {
                // W8-HI-15: Even when neither [egress] nor [wire_tap] is configured,
                // best-effort attach cgroup/sendmsg4+6 on the default cgroup v2 root
                // so unconnected UDP sendto()/sendmsg() traffic is still observed.
                let mut hooks = EgressHooks::default();
                match open_validated_cgroup(Path::new("/sys/fs/cgroup")) {
                    Ok(cg) => {
                        let refs = [&cg];
                        for hook in [EgressHook::Sendmsg4, EgressHook::Sendmsg6] {
                            match Self::attach_one_cgroup_refs(&mut ebpf, hook, &refs) {
                                Ok(()) => hooks.mark(hook),
                                Err(e) => {
                                    let msg = format!(
                                        "default egress telemetry: {} ({}) attach failed ({e})",
                                        hook.program_name(),
                                        hook.section()
                                    );
                                    log::warn!("{msg}");
                                    optional_hook_warnings.push(msg);
                                }
                            }
                        }
                    }
                    Err(e) => {
                        let msg = format!(
                            "default egress telemetry: /sys/fs/cgroup unavailable ({e}); \
                             unconnected UDP sendmsg()/sendto() telemetry unmonitored"
                        );
                        log::warn!("{msg}");
                        optional_hook_warnings.push(msg);
                    }
                }
                (hooks, false, 0, false, false, false, false)
            }
        };

        // 14. Phase 3 (V3) XDP wire shield (OPTIONAL, OFF BY DEFAULT).
        // When `xdp` is None, `warden_xdp_shield` stays unattached and
        // `CFG_XDP_MODE` remains 0 (`Disabled`), incurring zero NIC hook cost.
        let mut xdp_attached: Vec<(String, XdpAttachKind)> = Vec::new();
        if let Some((ifaces, pref, allow_generic_fallback)) = xdp {
            let prog: &mut Xdp = ebpf
                .program_mut("warden_xdp_shield")
                .ok_or_else(|| anyhow::anyhow!("program warden_xdp_shield missing from object"))?
                .try_into()?;
            prog.load()
                .map_err(|e| anyhow::anyhow!("loading warden_xdp_shield: {e}"))?;
            for iface in ifaces {
                let (_link_id, kind) =
                    attach_xdp_interface(prog, iface, pref, allow_generic_fallback)?;
                xdp_attached.push((iface.clone(), kind));
            }
        }

        // Capture our own map ids while `ebpf` still owns every map. This is
        // attribution evidence: each id came from a descriptor this process
        // created, and it is never derived from a kernel-wide name match or a
        // synthetic ordinal. A failure here is recorded as an incomplete
        // identity snapshot, which reconciliation can only report as UNPROVEN.
        let map_identity = capture_map_identity(&ebpf);
        let map_fds = export_map_fds(&ebpf)?;

        // borrow; `ebpf` itself is retained to hold the program links alive.
        let events_map = ebpf
            .take_map("events")
            .ok_or_else(|| anyhow::anyhow!("map events missing"))?;
        // W2K-13: ask the kernel what it built rather than quoting what was
        // requested. A ring buffer is allocated as a power-of-two number of pages,
        // so the two can differ for any size the config did not validate — and the
        // drop counters below are measured against this number, not the config.
        let ring_capacity_bytes = match &events_map {
            // The `RingBuf` variant is what `RingBuf::try_from` below requires, so
            // this arm is the only one a working Warden can reach; anything else
            // says "unknown", not "zero", because the warning that quotes this
            // number is the same warning that must never round a loss down to 0.
            Map::RingBuf(data) => match data.info() {
                Ok(info) => Some(info.max_entries()),
                Err(e) => {
                    log::debug!(
                        "loader: could not read back the events map capacity ({e}); the \
                         drop-rate warning will quote the requested size instead"
                    );
                    None
                }
            },
            _ => None,
        };
        let events = RingBuf::try_from(events_map)?;
        let protected_pids = HashMap::try_from(
            ebpf.take_map("protected_pids")
                .ok_or_else(|| anyhow::anyhow!("map protected_pids missing"))?,
        )?;
        let runtime_cfg = Array::try_from(
            ebpf.take_map("runtime_cfg")
                .ok_or_else(|| anyhow::anyhow!("map runtime_cfg missing"))?,
        )?;
        // W-02: the drop counter. A hard error rather than an `Option`, unlike
        // `guarded_inodes`: that map is legitimately inert when no LSM attached,
        // whereas this one has no harmless missing state. The object is embedded
        // in this same binary, so an absent map means `bpf/warden.bpf.o` and this
        // source have diverged — and continuing with an uncounted ring would
        // reinstate exactly the invisible loss the audit reported. Refusing to
        // start is the loud failure; a warn-and-continue would be the quiet one.
        let ringbuf_drops = PerCpuArray::try_from(
            ebpf.take_map("ringbuf_drops")
                .ok_or_else(|| anyhow::anyhow!("map ringbuf_drops missing"))?,
        )?;
        // W2K-14: same contract as the drop counter — a missing map here means the
        // object and this source have diverged, and continuing would restore the
        // ambiguity this counter exists to remove (no per-sensor denominator).
        let ringbuf_events = PerCpuArray::try_from(
            ebpf.take_map("ringbuf_events")
                .ok_or_else(|| anyhow::anyhow!("map ringbuf_events missing"))?,
        )?;

        // N-05: the volume totals and their health slots. Required maps, on the
        // same reasoning as the two ring counters above: a missing one is an
        // object/source divergence, not a harmless absence, and reading a map that
        // does not exist would print a confident "0 cgroup(s) tracked".
        let net_volume = HashMap::try_from(
            ebpf.take_map("net_volume")
                .ok_or_else(|| anyhow::anyhow!("map net_volume missing"))?,
        )?;
        let net_volume_stats = PerCpuArray::try_from(
            ebpf.take_map("net_volume_stats")
                .ok_or_else(|| anyhow::anyhow!("map net_volume_stats missing"))?,
        )?;

        // Phase 7: the two egress maps. Hard requirements like the two ring
        // counters above — the object is embedded in this binary, so an absent
        // map means the BPF source and this reader diverged. Taking them even
        // when egress is disabled is intentional: `--doctor` can then say the
        // policy map is at generation 0 and ready rather than guessing.
        let egress_policy = HashMap::try_from(
            ebpf.take_map("egress_policy")
                .ok_or_else(|| anyhow::anyhow!("map egress_policy missing"))?,
        )?;
        let egress_lpm_v4 = MirroredEgressLpmV4 {
            trie: LpmTrie::try_from(
                ebpf.take_map("egress_lpm_v4")
                    .ok_or_else(|| anyhow::anyhow!("map egress_lpm_v4 missing"))?,
            )?,
            cov: HashMap::try_from(
                ebpf.take_map("egress_cov_v4")
                    .ok_or_else(|| anyhow::anyhow!("map egress_cov_v4 missing"))?,
            )?,
        };
        let egress_lpm_v6 = MirroredEgressLpmV6 {
            trie: LpmTrie::try_from(
                ebpf.take_map("egress_lpm_v6")
                    .ok_or_else(|| anyhow::anyhow!("map egress_lpm_v6 missing"))?,
            )?,
            cov: HashMap::try_from(
                ebpf.take_map("egress_cov_v6")
                    .ok_or_else(|| anyhow::anyhow!("map egress_cov_v6 missing"))?,
            )?,
        };
        let egress_stats = Array::try_from(
            ebpf.take_map("egress_stats")
                .ok_or_else(|| anyhow::anyhow!("map egress_stats missing"))?,
        )?;
        let wire_meta_ring = RingBuf::try_from(
            ebpf.take_map("wire_meta_ring")
                .ok_or_else(|| anyhow::anyhow!("map wire_meta_ring missing"))?,
        )?;
        let wire_meta_stats = PerCpuArray::try_from(
            ebpf.take_map("wire_meta_stats")
                .ok_or_else(|| anyhow::anyhow!("map wire_meta_stats missing"))?,
        )?;
        let xdp_policy_cfg = Array::try_from(
            ebpf.take_map("xdp_policy_cfg")
                .ok_or_else(|| anyhow::anyhow!("map xdp_policy_cfg missing"))?,
        )?;
        let xdp_allow_v4 = LpmTrie::try_from(
            ebpf.take_map("xdp_allow_v4")
                .ok_or_else(|| anyhow::anyhow!("map xdp_allow_v4 missing"))?,
        )?;
        let xdp_allow_v6 = LpmTrie::try_from(
            ebpf.take_map("xdp_allow_v6")
                .ok_or_else(|| anyhow::anyhow!("map xdp_allow_v6 missing"))?,
        )?;
        let xdp_shun_v4 = MirroredXdpShunV4 {
            trie: LpmTrie::try_from(
                ebpf.take_map("xdp_shun_v4")
                    .ok_or_else(|| anyhow::anyhow!("map xdp_shun_v4 missing"))?,
            )?,
            cov: HashMap::try_from(
                ebpf.take_map("xdp_shun_cov_v4")
                    .ok_or_else(|| anyhow::anyhow!("map xdp_shun_cov_v4 missing"))?,
            )?,
        };
        let xdp_shun_v6 = MirroredXdpShunV6 {
            trie: LpmTrie::try_from(
                ebpf.take_map("xdp_shun_v6")
                    .ok_or_else(|| anyhow::anyhow!("map xdp_shun_v6 missing"))?,
            )?,
            cov: HashMap::try_from(
                ebpf.take_map("xdp_shun_cov_v6")
                    .ok_or_else(|| anyhow::anyhow!("map xdp_shun_cov_v6 missing"))?,
            )?,
        };
        let xdp_stats = PerCpuArray::try_from(
            ebpf.take_map("xdp_stats")
                .ok_or_else(|| anyhow::anyhow!("map xdp_stats missing"))?,
        )?;
        let connect_pending = ebpf
            .take_map("connect_pending")
            .and_then(|m| HashMap::<_, u64, [u8; 28]>::try_from(m).ok());
        let accept_pending = ebpf
            .take_map("accept_pending")
            .and_then(|m| HashMap::<_, u64, [u8; 8]>::try_from(m).ok());
        let cred_pending = ebpf
            .take_map("cred_pending")
            .and_then(|m| HashMap::<_, u64, [u8; 64]>::try_from(m).ok());
        let mut egress_runtime = EgressRuntime::new(egress_enabled, egress_armed);
        egress_runtime.hooks = egress_hooks;
        egress_runtime.pkt_attached = egress_pkt_attached;
        egress_runtime.attached_cgroups = attached_cgroups;

        // The guard map exists in the object whether or not the LSM programs
        // attached (it's a plain hash map). Only keep a handle to it when the
        // programs that READ it are live — otherwise policy written here enforces
        // nothing, and holding the handle would invite exactly that illusion.
        let (guarded_inodes, guarded_inode_storage, authorized_exe_storage) = if lsm_attached {
            let hash = match ebpf.take_map("guarded_inodes") {
                Some(m) => Some(HashMap::try_from(m)?),
                None => {
                    log::warn!(
                        "enforce: LSM programs attached but map guarded_inodes is missing; \
                         no files can be guarded this run"
                    );
                    None
                }
            };
            let storage = ebpf.take_map("guarded_inode_storage");
            let exe_storage = ebpf.take_map("authorized_exe_storage");
            (hash, storage, exe_storage)
        } else {
            (None, None, None)
        };

        Ok((
            Self {
                events,
                protected_pids,
                runtime_cfg,
                expected_agent_tgid,
                ringbuf_drops,
                ringbuf_events,
                net_volume,
                net_volume_stats,
                volume_hooks,
                cred_hooks,
                guarded_inodes,
                guarded_inode_storage,
                authorized_exe_storage,
                synced_guarded_storage_paths: std::collections::BTreeSet::new(),
                synced_authorized_storage_paths: std::collections::BTreeSet::new(),
                guarded_path_identities: BTreeMap::new(),
                overmount_retained_keys: BTreeSet::new(),
                last_guarded_inodes_overflow: 0,
                net_volume_emit_applied: false,
                cred_state_emit_applied: false,
                cred_attempt_emit_applied: false,
                wire_tap_emit_applied: false,
                containment_arm_applied: false,
                xdp_mode_applied: XdpMode::Disabled,
                xdp_synproxy_arm_applied: false,
                optional_hook_warnings,
                lsm_attached,
                lsm_hooks,
                network_hooks,
                egress_runtime,
                egress_policy,
                egress_lpm_v4,
                egress_lpm_v6,
                egress_stats,
                wire_meta_ring,
                wire_meta_stats,
                wire_tap_attached,
                wire_tap_any_attached,
                xdp_attached,
                xdp_policy_cfg,
                xdp_allow_v4,
                xdp_allow_v6,
                xdp_shun_v4,
                xdp_shun_v6,
                xdp_stats,
                xdp_allow_state: XdpAllowState::default(),
                xdp_shun_state: XdpShunState::default(),
                ring_capacity_bytes,
                expected_bpf: capture_expected_bpf(
                    map_identity,
                    Some(ring_capacity_bytes.unwrap_or(ring_bytes)),
                ),
                on_exit_attached,
                connect_pending,
                accept_pending,
                cred_pending,
                _ebpf: Some(ebpf),
                _broker_conn: None,
            },
            map_fds,
        ))
    }
    /// Load once and attach a cgroup socket-address program across all validated cgroups.
    /// WRD-19: Rolls back all already-attached links if any later cgroup attach fails.
    ///
    /// Attach mode: aya forwards `CgroupAttachMode` as `bpf_link_create.flags`.
    /// The kernel's cgroup link path rejects any non-zero flags with `EINVAL`
    /// (`cgroup_bpf_link_attach`) and always installs the link with
    /// `BPF_F_ALLOW_MULTI` internally, so `Single` (flags 0) is the only valid
    /// mode for the link path used on Linux >= 5.7. The legacy
    /// `BPF_PROG_ATTACH` path (pre-5.7) is below this project's minimum
    /// supported kernel, so no multi-attach flag is needed there either.
    fn attach_one_cgroup_refs(
        ebpf: &mut Ebpf,
        hook: EgressHook,
        cgroups: &[&File],
    ) -> anyhow::Result<()> {
        let prog: &mut CgroupSockAddr = ebpf
            .program_mut(hook.program_name())
            .ok_or_else(|| anyhow::anyhow!("program {} missing from object", hook.program_name()))?
            .try_into()?;
        prog.load()?;
        let mut attached = Vec::with_capacity(cgroups.len());
        for cg in cgroups {
            match prog.attach(cg.as_fd(), CgroupAttachMode::Single) {
                Ok(link_id) => attached.push(link_id),
                Err(e) => {
                    for id in attached {
                        let _ = prog.detach(id);
                    }
                    return Err(e.into());
                }
            }
        }
        Ok(())
    }

    /// Load once and attach `cgroup_skb/egress` across all validated cgroups.
    /// WRD-19: Rolls back all already-attached links if any later cgroup attach fails.
    fn attach_pkt_egress_refs(ebpf: &mut Ebpf, cgroups: &[&File]) -> anyhow::Result<()> {
        let prog: &mut CgroupSkb = ebpf
            .program_mut(EGRESS_PKT_PROGRAM_NAME)
            .ok_or_else(|| {
                anyhow::anyhow!("program {EGRESS_PKT_PROGRAM_NAME} missing from object")
            })?
            .try_into()?;
        prog.load()?;
        let mut attached = Vec::with_capacity(cgroups.len());
        for cg in cgroups {
            match prog.attach(
                cg.as_fd(),
                CgroupSkbAttachType::Egress,
                CgroupAttachMode::Single,
            ) {
                Ok(link_id) => attached.push(link_id),
                Err(e) => {
                    for id in attached {
                        let _ = prog.detach(id);
                    }
                    return Err(e.into());
                }
            }
        }
        Ok(())
    }

    /// Load once and attach `cgroup_skb/ingress` (`warden_wire_ingress`) for DNS responses.
    /// WRD-19: Rolls back all already-attached links if any later cgroup attach fails.
    fn attach_wire_ingress_refs(ebpf: &mut Ebpf, cgroups: &[&File]) -> anyhow::Result<()> {
        let prog: &mut CgroupSkb = ebpf
            .program_mut("warden_wire_ingress")
            .ok_or_else(|| anyhow::anyhow!("program warden_wire_ingress missing from object"))?
            .try_into()?;
        prog.load()?;
        let mut attached = Vec::with_capacity(cgroups.len());
        for cg in cgroups {
            match prog.attach(
                cg.as_fd(),
                CgroupSkbAttachType::Ingress,
                CgroupAttachMode::Single,
            ) {
                Ok(link_id) => attached.push(link_id),
                Err(e) => {
                    for id in attached {
                        let _ = prog.detach(id);
                    }
                    return Err(e.into());
                }
            }
        }
        Ok(())
    }

    /// Load and attach one optional kprobe. Kept separate from the mandatory
    /// attach sites so a kernel-specific symbol failure can be recorded rather
    /// than aborting startup.
    fn attach_one_kprobe(ebpf: &mut Ebpf, prog_name: &str, target: &str) -> anyhow::Result<()> {
        let prog: &mut KProbe = ebpf
            .program_mut(prog_name)
            .ok_or_else(|| anyhow::anyhow!("program {prog_name} missing from object"))?
            .try_into()?;
        prog.load()?;
        prog.attach(target, 0)?;
        Ok(())
    }

    /// Prefer a BTF-backed `fentry` trampoline (5–10x lower per-call kernel overhead
    /// than `kprobe` on Linux 5.10+) and transparently fall back to the identical
    /// `kprobe` program whenever kernel BTF or trampoline attachment is unavailable.
    fn attach_prefer_fentry(
        ebpf: &mut Ebpf,
        fentry_prog: &str,
        kprobe_prog: &str,
        target: &str,
        btf: Option<&Btf>,
    ) -> anyhow::Result<&'static str> {
        if let Some(btf) = btf {
            if let Some(raw_p) = ebpf.program_mut(fentry_prog) {
                if let Ok(prog) = <&mut FEntry>::try_from(raw_p) {
                    match prog.load(target, btf) {
                        Ok(()) => match prog.attach() {
                            Ok(_) => {
                                log::info!("attached fast-path fentry/{target} ({fentry_prog})");
                                return Ok("fentry");
                            }
                            Err(e) => {
                                log::debug!(
                                    "fentry/{target} ({fentry_prog}) attach failed, falling back to kprobe: {e}"
                                );
                                let _ = prog.unload();
                            }
                        },
                        Err(e) => {
                            log::debug!(
                                "fentry/{target} ({fentry_prog}) load failed, falling back to kprobe: {e}"
                            );
                        }
                    }
                }
            }
        }
        Self::attach_one_kprobe(ebpf, kprobe_prog, target)?;
        log::info!("attached fallback kprobe/{target} ({kprobe_prog})");
        Ok("kprobe")
    }

    /// Load one BPF-LSM program and attach it to its hook. Split out so the attach
    /// loop stays readable and every LSM program is loaded identically: `Lsm::load`
    /// sets expected_attach_type = BPF_LSM_MAC and resolves `bpf_lsm_<hook>` through
    /// the kernel BTF, then `attach` installs it into the LSM callback chain.
    fn attach_one_lsm(
        ebpf: &mut Ebpf,
        prog_name: &str,
        hook: &str,
        btf: &Btf,
    ) -> anyhow::Result<LsmLinkId> {
        let prog: &mut Lsm = ebpf
            .program_mut(prog_name)
            .ok_or_else(|| anyhow::anyhow!("program {prog_name} missing from object"))?
            .try_into()?;
        prog.load(hook, btf)?;
        let link = prog.attach()?;
        Ok(link)
    }

    /// Detach one previously attached LSM link. Used only during startup
    /// rollback, never against a production attachment after startup.
    fn detach_one_lsm(ebpf: &mut Ebpf, prog_name: &str, link: LsmLinkId) -> anyhow::Result<()> {
        let prog: &mut Lsm = ebpf
            .program_mut(prog_name)
            .ok_or_else(|| anyhow::anyhow!("program {prog_name} missing from object"))?
            .try_into()?;
        prog.detach(link)?;
        Ok(())
    }

    /// Load and attach one of the six volume `fexit` programs to its kernel
    /// function. Split out for the same reason as `attach_one_lsm`: every program
    /// of a kind is loaded identically, so the only thing that varies per hook is
    /// which function it names.
    ///
    /// `FExit::load` resolves the function through the running kernel's BTF and
    /// `attach` installs a trampoline at its ftrace location — which is why the
    /// failure this returns is a fact about the kernel, not about the object: a
    /// function that was inlined into its callers has no location to attach to.
    fn attach_one_fexit(
        ebpf: &mut Ebpf,
        hook: net_vol::VolumeHook,
        prog_name: &str,
        btf: &Btf,
    ) -> anyhow::Result<()> {
        let prog: &mut FExit = ebpf
            .program_mut(prog_name)
            .ok_or_else(|| anyhow::anyhow!("program {prog_name} missing from object"))?
            .try_into()?;
        prog.load(hook.func(), btf)?;
        prog.attach()?;
        Ok(())
    }
}

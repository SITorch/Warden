//! bpf checks for `Detector` (moved from `src/detect.rs`; no behaviour change).

use super::*;

impl Detector {
    /// Judge a BPF program load. eBPF is itself an implant vector — a loaded
    /// program can hide processes, tamper with syscall returns, and mask its own
    /// presence, all in-kernel and without a module (so `judge_module` never sees
    /// it). But the init system, systemd-networkd, and container runtimes load
    /// BENIGN programs constantly — cgroup resource filters, socket filters — and
    /// those cannot hook a syscall or hide anything. A bare "a BPF program was
    /// loaded" therefore fires on every service start (pid 1 alone trips it dozens
    /// of times a boot). So the verdict is TWO gates, most-discriminating first:
    /// the program *type* must be one of the implant-capable kinds
    /// (`watch_prog_types` — kprobe/tracepoint/xdp/lsm/…), AND the loader's comm
    /// must not be on `allow_loaders`. A benign cgroup_skb load is silent whoever
    /// loads it; a kprobe-program load by an unknown loader is the finding.
    ///
    /// Returns None (benign) when: the program type is not implant-capable (the
    /// systemd/runtime case), or the loader is AUTHORISED — which since W2K-18 means
    /// its `/proc/<pid>/exe` is on `allow_loader_exes`. `allow_loaders` is a comm, a
    /// string the process chose for itself, so it authorises only where no exe list is
    /// configured at all and where the exe could not be read. An empty
    /// `watch_prog_types` disables the type gate — every unauthorised load fires
    /// (maximally paranoid). A type we couldn't read (UNSPEC/0) is treated as unknown
    /// and does NOT suppress. There is no cgroup narrowing: an in-kernel implant is a
    /// host-global event. A conviction is a finding at the configured severity
    /// (default Critical), report-only — the program is already installed and killing
    /// the loader doesn't detach it.
    ///
    /// The same wire kind also carries the `tp/io_uring/io_uring_create` sensor: the
    /// kernel stamps `filename = "io_uring_create"`, `aux = sq_entries` and
    /// `aux2 = ring flags` (not a `bpf_prog_type`). That path gets its own verdict
    /// before the BPF gates below, and it likewise trusts only a verified installed
    /// executable, never the spoofable comm.
    pub(super) fn judge_bpf(&self, e: &Event) -> Option<Finding> {
        if e.filename == "io_uring_fd_receive" {
            // `io_uring_fd_receive` is an SCM_RIGHTS behavioral telemetry signal
            // evaluated by `IoUringBehavioralGuard` in `evaluate_coverage_upgrade`,
            // not a `bpf(BPF_PROG_LOAD)` syscall.
            return None;
        }
        if e.filename == "io_uring_create" {
            let proc = self.enrich(e);
            // The comm is chosen by the process itself (prctl(PR_SET_NAME)), so a
            // bare name allowlist is one rename away from silent: an attacker can
            // call their ring-builder "postgres". Exempt only when the kernel-read
            // executable is a known io_uring runtime AND its path is under a
            // standard system/runtime install directory AND it is not a
            // deleted/staging image. The directory test is a path prefix, not an
            // ownership check: an operator who stages binaries in a trusted prefix
            // must add it to `exec_rules.untrusted_exe_prefixes`. An unreadable or
            // unexpected exe is reported — the same fail-toward-surfacing stance
            // judge_mprotect takes for its JIT allowlist.
            let benign_iouring = proc.exe.as_deref().is_some_and(|exe| {
                if exe.ends_with(" (deleted)") {
                    return false;
                }
                // A configured staging prefix wins over the location check below:
                // a staging tree can sit under an otherwise standard prefix.
                if self
                    .cfg
                    .exec_rules
                    .untrusted_exe_prefixes
                    .iter()
                    .any(|dir| under_dir(exe, dir))
                {
                    return false;
                }
                // R22-T2-08: Lexically canonicalize exe before checking trusted prefixes.
                let canon_exe = canonicalize_lexical_path(exe);
                let in_trusted_dir = canon_exe.starts_with("/usr/bin/")
                    || canon_exe.starts_with("/usr/sbin/")
                    || canon_exe.starts_with("/usr/lib/")
                    || canon_exe.starts_with("/usr/libexec/")
                    || canon_exe.starts_with("/usr/local/")
                    || canon_exe.starts_with("/bin/")
                    || canon_exe.starts_with("/sbin/")
                    || canon_exe.starts_with("/opt/")
                    || canon_exe.starts_with("/snap/");
                if !in_trusted_dir {
                    return false;
                }
                // RASA-078: In live mode, require the binary on disk to be root-owned
                // and non-group/world-writable before exempting io_uring_create.
                if self.fabricated.is_none() {
                    use std::os::unix::fs::MetadataExt;
                    let Ok(meta) = std::fs::symlink_metadata(exe) else {
                        return false;
                    };
                    if !meta.file_type().is_file() || meta.uid() != 0 || (meta.mode() & 0o022) != 0
                    {
                        return false;
                    }
                    let k_ino = e.actor_exe_file.map(|id| ExeIdentity {
                        dev: id.dev,
                        ino: id.ino,
                    });
                    if !actor_exe_matches_host_binding(
                        exe,
                        proc.pid,
                        proc.cgroup.as_deref(),
                        k_ino,
                        false,
                    ) {
                        return false;
                    }
                }
                let base = basename(exe).to_ascii_lowercase();
                matches!(
                    base.as_str(),
                    "postgres"
                        | "mysqld"
                        | "mariadbd"
                        | "mongod"
                        | "nginx"
                        | "envoy"
                        | "haproxy"
                        | "systemd"
                ) || base.starts_with("qemu-system")
                    || base.starts_with("rocksdb")
            });
            if benign_iouring {
                return None;
            }
            return Some(Finding {
                event_type: FindingType::BpfLoad,
                severity: Severity::High,
                summary: format!(
                    "unexpected io_uring ring creation (T1014/T1106): pid {} ({}) sq_entries={} flags={:#x}",
                    proc.pid, proc.comm, e.aux, e.bpf_prog_type.unwrap_or(0)
                ),
                source_ts_ns: e.ts_ns,
                process: proc,
                target_pid: None,
                wants_kill: false,
                detail: serde_json::json!({
                    "reason": "io_uring_evasion_ring_create",
                    "mitre_techniques": "T1014,T1106",
                    "risk_score": 86,
                    "sq_entries": e.aux,
                    "io_uring_flags": e.bpf_prog_type.unwrap_or(0),
                }),
            });
        }
        let rules = &self.cfg.bpf_rules;
        // RASA-038: Surface runtime BPF attach/detach/link-update tampering commands
        // separately from BPF_PROG_LOAD (5) so watch_prog_types never drops them.
        const BPF_CMD_PROG_ATTACH: u32 = 8;
        const BPF_CMD_PROG_DETACH: u32 = 9;
        const BPF_CMD_LINK_CREATE: u32 = 28;
        const BPF_CMD_LINK_UPDATE: u32 = 29;
        const BPF_CMD_LINK_DETACH: u32 = 34;

        let is_lifecycle_cmd = matches!(
            e.aux,
            BPF_CMD_PROG_ATTACH
                | BPF_CMD_PROG_DETACH
                | BPF_CMD_LINK_CREATE
                | BPF_CMD_LINK_UPDATE
                | BPF_CMD_LINK_DETACH
        );

        // Type gate first — the discriminator that separates a rootkit hook from
        // the resource filters the init system loads all day. An empty watch list
        // disables the gate (every load is candidate). A type of 0 (UNSPEC, e.g.
        // an unreadable attr) is "unknown" and falls through — fail toward
        // surfacing rather than silently trusting an unreadable load.
        if !is_lifecycle_cmd && !rules.watch_prog_types.is_empty() {
            let prog_type = e.bpf_prog_type.unwrap_or(0);
            let implant_capable = prog_type == 0 || rules.watch_prog_types.contains(&prog_type);
            if !implant_capable {
                return None;
            }
        }

        let proc = self.enrich(e);
        let in_app_or_container = self.actor_in_app_cgroup(&proc)
            || crate::binary_provenance::is_container_cgroup(proc.cgroup.as_deref());
        let bpf_k_ino = e.actor_exe_file.map(|id| ExeIdentity {
            dev: id.dev,
            ino: id.ino,
        });
        if is_lifecycle_cmd {
            let exe_authorised = !in_app_or_container
                && proc.exe.as_deref().is_some_and(|raw| {
                    let path = canonicalize_lexical_path(exe_identity(raw));
                    is_verified_host_root_binary(&path, bpf_k_ino, self.fabricated.is_some())
                        && actor_exe_matches_host_binding(
                            raw,
                            proc.pid,
                            proc.cgroup.as_deref(),
                            bpf_k_ino,
                            self.fabricated.is_some(),
                        )
                        && rules
                            .allow_loader_exes
                            .iter()
                            .any(|a| canonicalize_lexical_path(a) == path)
                });
            // RC7-REG-02 / RC7-187: Trusted system/runtime identities and Warden
            // itself are verified from host root ownership and kernel `(dev, ino)`
            // matching `/proc/<pid>/exe`. Non-systemd helpers cannot detach/update
            // existing links (`is_tamper`) without explicit `allow_loader_exes`.
            let is_tamper = matches!(
                e.aux,
                BPF_CMD_PROG_DETACH | BPF_CMD_LINK_UPDATE | BPF_CMD_LINK_DETACH
            );
            let is_systemd_init = proc.exe.as_deref().map(exe_identity).is_some_and(|p| {
                matches!(
                    p,
                    "/usr/lib/systemd/systemd"
                        | "/lib/systemd/systemd"
                        | "/usr/bin/systemd"
                        | "/usr/sbin/systemd"
                        | "/usr/lib/systemd/systemd-executor"
                        | "/lib/systemd/systemd-executor"
                        | "/usr/bin/systemd-executor"
                        | "/usr/sbin/systemd-executor"
                )
            });
            let self_ok = self.is_verified_self_actor(
                proc.pid,
                proc.starttime,
                proc.exe.as_deref(),
                bpf_k_ino,
            );
            // R44-T2-01: For non-self actors, require !in_app_or_container and
            // actor_exe_matches_host_binding(...) matching exe_authorised and mount.rs.
            let trusted_exe = proc.exe.as_deref().is_some_and(|raw| {
                is_verified_host_root_binary(raw, bpf_k_ino, self.fabricated.is_some())
                    && (self_ok
                        || (!in_app_or_container
                            && actor_exe_matches_host_binding(
                                raw,
                                proc.pid,
                                proc.cgroup.as_deref(),
                                bpf_k_ino,
                                self.fabricated.is_some(),
                            )
                            && TRUSTED_BPF_LIFECYCLE_EXES
                                .contains(&canonicalize_lexical_path(exe_identity(raw)).as_str())
                            && (!is_tamper || is_systemd_init)))
            });
            if exe_authorised || trusted_exe {
                return None;
            }
            let cmd_name = match e.aux {
                BPF_CMD_PROG_ATTACH => "BPF_PROG_ATTACH",
                BPF_CMD_PROG_DETACH => "BPF_PROG_DETACH",
                BPF_CMD_LINK_CREATE => "BPF_LINK_CREATE",
                BPF_CMD_LINK_UPDATE => "BPF_LINK_UPDATE",
                BPF_CMD_LINK_DETACH => "BPF_LINK_DETACH",
                _ => "BPF_CMD_UNKNOWN",
            };
            return Some(Finding {
                source_ts_ns: e.ts_ns,
                event_type: FindingType::BpfLoad,
                severity: if is_tamper {
                    Severity::Critical
                } else {
                    parse_severity(&rules.severity).unwrap_or(Severity::High)
                },
                summary: format!(
                    "unauthorized runtime eBPF lifecycle operation ({cmd_name}): pid {} ({})",
                    proc.pid, proc.comm
                ),
                detail: serde_json::json!({
                    "reason": if is_tamper {
                        "bpf_link_or_prog_lifecycle_tamper"
                    } else {
                        "bpf_link_or_prog_attach"
                    },
                    "bpf_cmd": e.aux,
                    "bpf_cmd_name": cmd_name,
                    "mitre_techniques": "T1014,T1562.001",
                }),
                process: proc,
                target_pid: None,
                wants_kill: false,
            });
        }

        // W2K-18: a comm is not an identity. `prctl(PR_SET_NAME)` sets it from inside
        // any process, so a loader that called itself "warden" used to be permitted to
        // install an implant-capable program by the only check this line made. The
        // executable path is what authorises now. The name list still carries a load
        // whose `/proc/<pid>/exe` could not be read — the process already exited, which
        // is the normal shape for a short-lived loader and the weaker posture the
        // finding's `authorization` field names.
        let exe = proc.exe.as_deref().map(exe_identity);
        let bpf_k_ino = e.actor_exe_file.map(|id| ExeIdentity {
            dev: id.dev,
            ino: id.ino,
        });
        let exe_authorised = exe.is_some_and(|path| {
            rules.allow_loader_exes.iter().any(|a| a == path)
                && actor_exe_matches_host_binding(
                    path,
                    proc.pid,
                    proc.cgroup.as_deref(),
                    bpf_k_ino,
                    self.fabricated.is_some(),
                )
        });
        if exe_authorised {
            return None;
        }
        let name_allowed = rules.allow_loaders.iter().any(|l| l == &e.comm);
        let identity_unreadable = exe.is_none();
        // W2K-29's residual, answered by the kernel: `/proc/<pid>/exe` needs the task
        // to still be there when userspace looks, and a loader that exits first is the
        // NORMAL case, not an anomaly. The hook cannot be too late for that — the
        // record it wrote names the file that was running (`fill_exe_inode`), so the
        // comparison below is between two facts about the same inode rather than
        // between a name and a hope. It is consulted only when the path is unreadable,
        // so the stats are never on a path that already has its answer.
        let kernel_exe = identity_unreadable.then_some(e.actor_exe_file).flatten();
        let inode_verdict =
            kernel_exe.map(|id| inode_matches_any_path(id, &rules.allow_loader_exes));
        // Three answers, and the middle one is deliberately not a pass: Some(true) =
        // the kernel-named file IS one of the authorized paths; Some(false) = it is
        // provably not; None = nothing was configured (or nothing configured could be
        // stat()ed), so there is no basis to compare against and the weaker evidence
        // below still decides. `allow_loader_exes` is empty by default, so a host that
        // has pinned nothing keeps exactly the posture it had before this field.
        if !in_app_or_container && matches!(inode_verdict, Some(Some(true))) {
            return None;
        }
        let kernel_named_the_stranger = matches!(inode_verdict, Some(Some(false)));
        // W2K-29: the name is the *last* evidence left when the executable could not
        // be read, and the two ways to be unreadable are not equally reassuring. A
        // loader that already exited cannot be named by anyone, and exiting before
        // userspace enriches the record is the normal shape of a short-lived loader —
        // so the name carries that load, and `--check` says the posture is weak. A
        // loader still sitting at that pid is a different story: it is alive, its
        // binary is not on the authorised list, and the only thing standing between it
        // and a silent implant-capable program is a name it chose for itself. That is
        // not a pass. The kernel's pid table answers "is it alive" without `/proc`, so
        // a `hidepid=` mount cannot make a live loader look like an exited one (the
        // same corroboration W2K-39 uses on the kill path).
        // And since this stage the name is no longer the last evidence at all: when
        // the kernel named the file and the file is not authorised, an allowlisted
        // `comm` does not get to clear the load.
        // RASA-006: When `allow_loader_exes` is empty, NEVER allow an exited
        // short-lived loader to suppress `bpf(BPF_PROG_LOAD)` solely by setting
        // `prctl(PR_SET_NAME, "warden")`. Require either an explicit `allow_loader_exes`
        // match (handled above via `inode_verdict == Some(Some(true))`) OR kernel-inode
        // corroboration against Warden's own binary (`/proc/self/exe`) when `comm == "warden"`.
        let self_exe_match = kernel_exe.is_some_and(|kid| {
            e.comm == "warden"
                && ExeIdentity::of_path("/proc/self/exe")
                    .is_some_and(|sid| sid.dev == kid.dev && sid.ino == kid.ino)
        });
        let loader_live = name_allowed && identity_unreadable && self.loader_is_live(e.actor_pid);
        if self_exe_match
            || (name_allowed
                && identity_unreadable
                && !loader_live
                && !kernel_named_the_stranger
                && e.comm != "warden"
                && self.fabricated.is_some())
        {
            return None;
        }

        let severity = parse_severity(&rules.severity).unwrap_or(Severity::Critical);
        // The load the name list would once have swallowed: an allowlisted comm, an
        // executable that is not on the authorised list. The answer is a path, not a
        // name, so the finding says which path it looked at and what to pin.
        let name_matched_exe_is_not = name_allowed && !identity_unreadable;
        Some(Finding {
            source_ts_ns: 0,
            event_type: FindingType::BpfLoad,
            severity,
            summary: format!(
                "bpf program loaded: pid {} ({}) loaded an eBPF program at runtime{}",
                proc.pid,
                proc.comm,
                match exe {
                    Some(path) => format!(" from {path}"),
                    None if kernel_named_the_stranger => format!(
                        " from a file the kernel named ({}) that no allow_loader_exes path is",
                        kernel_exe.map(|id| id.label()).unwrap_or_default()
                    ),
                    None if loader_live => {
                        " (executable unreadable, and the loader is STILL RUNNING)".to_string()
                    }
                    None => " (executable unreadable)".to_string(),
                }
            ),
            detail: serde_json::json!({
                "reason": if name_matched_exe_is_not {
                    "bpf_loader_comm_allowlisted_exe_not_authorized"
                } else if kernel_named_the_stranger {
                    "bpf_loader_kernel_named_exe_not_authorized"
                } else if loader_live {
                    "bpf_loader_comm_allowlisted_loader_live_exe_unreadable"
                } else {
                    "bpf_loader_not_allowlisted"
                },
                "bpf_cmd": e.aux,
                "prog_type": e.bpf_prog_type,
                "prog_type_name": e.bpf_prog_type.map(bpf_prog_type_name),
                "loader_exe": exe,
                // Stamped by the hook, so they describe the loader even where
                // `loader_exe` is null. Kernel `kdev_t` encoding (major<<20|minor),
                // the same form the guarded-inode keys use.
                "loader_exe_dev": kernel_exe.map(|id| id.dev),
                "loader_exe_ino": kernel_exe.map(|id| id.ino),
                "comm_allowlisted": name_allowed,
                "loader_alive": loader_live,
                "authorization": if !identity_unreadable {
                    "executable path (allow_loader_exes)"
                } else if kernel_named_the_stranger {
                    "kernel-captured executable file (dev/ino of mm->exe_file at load time)"
                } else if kernel_exe.is_some() {
                    "kernel-captured executable file, compared against nothing: no \
                     allow_loader_exes path could be stat()ed"
                } else {
                    "name-only: the executable could not be read"
                },
                "how_to_authorize": if name_matched_exe_is_not {
                    "add this loader's absolute executable path to \
                     [bpf_rules].allow_loader_exes — its comm is settable by the process itself"
                } else if kernel_named_the_stranger {
                    "the kernel recorded WHICH file ran (loader_exe_dev/loader_exe_ino above) \
                     and it is not the file any [bpf_rules].allow_loader_exes path names: find \
                     the real path with `find / -xdev -inum <ino>`, pin that, or read the load \
                     as unauthorised — a comm cannot clear a load whose file is known"
                } else if loader_live {
                    "this loader is alive and its /proc/<pid>/exe could not be read: read it \
                     as root, or find the process by pid and inspect it — an allowlisted comm \
                     authorises a load only when the loader has already exited"
                } else {
                    ""
                },
            }),
            process: proc,
            target_pid: None,
            // Report-only: the program is already installed in the kernel and
            // killing the loader process does not detach it. Removal is an
            // operator's off-box decision, exactly like a module load.
            wants_kill: false,
        })
    }
}

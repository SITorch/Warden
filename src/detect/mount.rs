//! mount checks for `Detector` (moved from `src/detect.rs`; no behaviour change).

use super::*;

impl Detector {
    /// Judge a mount. A mount is how a contained attacker breaks containment:
    /// bind-mounting the host root or a host device tree into a container, or
    /// exposing the container-runtime socket. The kernel told us "a filesystem was
    /// mounted from source S with flags F"; the verdict is an operator allowlist
    /// over the mount source, mirroring the module/service allowlists.
    ///
    /// The escape signature for these host-path sources is specifically a BIND
    /// mount (MS_BIND) grafting an existing host path into a new location — a plain
    /// filesystem mount's source is a block device (`/dev/sdb1`) or an fs token
    /// (`tmpfs`), which is routine admin work and must not fire. So by default only
    /// bind mounts are judged (`bind_only`); flip it off to police every mount of a
    /// watched source on a host where no runtime mounts are expected at all.
    ///
    /// Returns None (benign) when: `bind_only` is set and this is not a bind mount;
    /// the source is empty (a virtual fs / remount — not the escape shape); the
    /// source is under a sandbox-construction root (`ignore_source_prefixes` —
    /// bwrap/flatpak/polkit namespace assembly, NOT a host escape); the source
    /// matches nothing in `watch_sources` by path component; or it is on
    /// `allow_sources`. A watched, non-allowlisted bind mount is a finding at the
    /// configured severity (default High) — report-only, since the mount has
    /// already taken effect. Like a persistence write it fires for ANY actor: a
    /// bind mount of the host root is an incident whoever performed it.
    pub(super) fn judge_mount(&self, e: &Event) -> Option<Finding> {
        let rules = &self.cfg.mount_rules;
        let proc = self.enrich(e);

        // MS_BIND (0x1000) is the escape tell — a bind mount grafts an existing
        // host path into a new location. A non-bind mount's source is a device,
        // which is ordinary, so under the default `bind_only` we ignore it.
        const MS_BIND: u32 = 4096;
        let is_pivot_root = e.aux & crate::events::WARDEN_MOUNT_PIVOT_ROOT != 0;
        let is_umount = e.aux & crate::events::WARDEN_MOUNT_UMOUNT != 0;
        let is_bind = !is_pivot_root && !is_umount && (e.aux & MS_BIND != 0);
        let is_move_mount =
            !is_pivot_root && !is_umount && (e.aux & crate::events::WARDEN_MOUNT_MOVE_MOUNT != 0);
        // RASA-069: Evaluate procfs PID-hiding mountpoint on kernel-captured target
        // (falling back to filename only for synthetic tests without mount_info),
        // regardless of MS_BIND or move_mount.
        let target_path = e
            .mount_info
            .as_ref()
            .map(|m| m.target.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or(&e.filename);
        if is_proc_pid_mount_target(target_path) {
            return Some(Finding {
                source_ts_ns: e.ts_ns,
                event_type: FindingType::MountEscape,
                severity: Severity::Critical,
                summary: format!(
                    "procfs PID-hiding mount (T1014): pid {} ({}) mounted over {}",
                    proc.pid, proc.comm, target_path
                ),
                detail: serde_json::json!({
                    "reason": "proc_pid_mount_hiding",
                    "mitre_techniques": "T1014,T1564.001",
                    "target": target_path,
                    "source": e.filename,
                    "flags": e.aux,
                }),
                process: proc,
                target_pid: None,
                wants_kill: false,
            });
        }
        // RASA-066: Exempt high-risk virtual/kernel filesystems (cgroup, cgroup2,
        // debugfs, tracefs, securityfs) from `bind_only` suppression inside the
        // monitored app cgroup or when mounted explicitly.
        let kernel_fs_type = e
            .mount_info
            .as_ref()
            .map(|m| m.fstype)
            .filter(|fs| !fs.is_empty());
        let is_high_risk_kernelfs = matches!(
            kernel_fs_type,
            Some("cgroup" | "cgroup2" | "debugfs" | "tracefs" | "securityfs")
        );
        // W8-HI-17: Canonicalize `e.filename` (collapsing `//`, `/./`, `/../`)
        // BEFORE checking block-device prefixes so `//dev/sda1` or `/dev/./sda1`
        // cannot bypass non-bind container-escape detection.
        let canon_src_pre = {
            let mut segs: Vec<&str> = Vec::new();
            for comp in e.filename.split('/') {
                match comp {
                    "" | "." => {}
                    ".." => {
                        segs.pop();
                    }
                    other => segs.push(other),
                }
            }
            if e.filename.starts_with('/') {
                format!("/{}", segs.join("/"))
            } else {
                segs.join("/")
            }
        };
        let src_lower_pre = canon_src_pre.to_ascii_lowercase();
        let is_block_dev_source = src_lower_pre.starts_with("/dev/sd")
            || src_lower_pre.starts_with("/dev/nvme")
            || src_lower_pre.starts_with("/dev/vd")
            || src_lower_pre.starts_with("/dev/xvd")
            || src_lower_pre.starts_with("/dev/hd")
            || src_lower_pre.starts_with("/dev/mmcblk")
            || src_lower_pre.starts_with("/dev/dm-")
            || src_lower_pre.starts_with("/dev/mapper/")
            || src_lower_pre.starts_with("/dev/md")
            || src_lower_pre.starts_with("/dev/loop")
            || src_lower_pre.starts_with("/dev/disk/");
        let is_container_escape_fs = matches!(kernel_fs_type, Some("devtmpfs" | "proc" | "sysfs"));
        let in_app_or_container = self.actor_in_app_cgroup(&proc)
            || crate::binary_provenance::is_container_cgroup(proc.cgroup.as_deref());
        // R25-T2-02: Handle pivot_root(2) and umount2(2) explicitly BEFORE bind_only
        // and MS_* flag decoding so they are never silently dropped or misclassified.
        if is_pivot_root || is_umount {
            let mnt_k_ino = e.actor_exe_file.map(|id| ExeIdentity {
                dev: id.dev,
                ino: id.ino,
            });
            let trusted_host_mounter = !in_app_or_container
                && proc.exe.as_deref().is_some_and(|raw| {
                    is_verified_host_root_binary(raw, mnt_k_ino, self.fabricated.is_some())
                        && actor_exe_matches_host_binding(
                            raw,
                            proc.pid,
                            proc.cgroup.as_deref(),
                            mnt_k_ino,
                            self.fabricated.is_some(),
                        )
                        && {
                            let path = exe_identity(raw);
                            TRUSTED_KERNELFS_MOUNT_EXES.contains(&path)
                                || rules
                                    .allow_actor_exes
                                    .iter()
                                    .any(|a| a.eq_ignore_ascii_case(path))
                        }
                });
            if is_pivot_root {
                let fname_canon = canonicalize_lexical_path(&e.filename);
                let source_allowed = rules
                    .allow_sources
                    .iter()
                    .any(|s| canonicalize_lexical_path(s).eq_ignore_ascii_case(&fname_canon));
                if !source_allowed && !trusted_host_mounter {
                    let sev = if in_app_or_container {
                        Severity::Critical
                    } else {
                        Severity::High
                    };
                    return Some(Finding {
                        source_ts_ns: e.ts_ns,
                        event_type: FindingType::MountEscape,
                        severity: sev,
                        summary: format!(
                            "pivot_root(2) root-fs switch (T1611): pid {} ({}) pivoted {} -> {}",
                            proc.pid, proc.comm, e.filename, target_path
                        ),
                        detail: serde_json::json!({
                            "reason": "pivot_root",
                            "mitre_techniques": "T1611",
                            "new_root": e.filename,
                            "put_old": target_path,
                            "in_app_or_container": in_app_or_container,
                        }),
                        process: proc,
                        target_pid: None,
                        wants_kill: false,
                    });
                }
                return None;
            }
            let umount_flags = e.aux & 0xFFFF;
            let target_canon_u = canonicalize_lexical_path(target_path).to_ascii_lowercase();
            let watched_umount = !target_canon_u.is_empty()
                && rules.watch_sources.iter().any(|w| {
                    let w_l = canonicalize_lexical_path(w).to_ascii_lowercase();
                    target_canon_u == w_l
                        || target_canon_u.starts_with(&format!("{}/", w_l.trim_end_matches('/')))
                });
            if (is_high_risk_kernelfs || watched_umount) && !trusted_host_mounter {
                let sev = if matches!(kernel_fs_type, Some("tracefs" | "debugfs" | "securityfs"))
                    || in_app_or_container
                {
                    Severity::Critical
                } else {
                    Severity::High
                };
                return Some(Finding {
                    source_ts_ns: e.ts_ns,
                    event_type: FindingType::MountEscape,
                    severity: sev,
                    summary: format!(
                        "unmount of {} ({}) (T1562.001): pid {} ({}) called umount2",
                        target_path,
                        kernel_fs_type.unwrap_or("watched"),
                        proc.pid,
                        proc.comm,
                    ),
                    detail: serde_json::json!({
                        "reason": if is_high_risk_kernelfs {
                            "umount_kernelfs"
                        } else {
                            "umount_watched_target"
                        },
                        "mitre_techniques": "T1562.001",
                        "fstype": kernel_fs_type,
                        "target": target_path,
                        "umount_flags": umount_flags,
                        "in_app_or_container": in_app_or_container,
                    }),
                    process: proc,
                    target_pid: None,
                    wants_kill: false,
                });
            }
            return None;
        }
        // R45-T1-01: Evaluate container-escape filesystems (devtmpfs/proc/sysfs)
        // and block-device sources for move_mount(2) as well as mount(2).
        if !is_bind && (is_block_dev_source || (is_container_escape_fs && in_app_or_container)) {
            let fname_canon = canonicalize_lexical_path(&e.filename);
            let source_allowed = rules
                .allow_sources
                .iter()
                .any(|s| canonicalize_lexical_path(s).eq_ignore_ascii_case(&fname_canon));
            let mnt_k_ino = e.actor_exe_file.map(|id| ExeIdentity {
                dev: id.dev,
                ino: id.ino,
            });
            let trusted_host_mounter = !in_app_or_container
                && proc.exe.as_deref().is_some_and(|raw| {
                    is_verified_host_root_binary(raw, mnt_k_ino, self.fabricated.is_some())
                        && actor_exe_matches_host_binding(
                            raw,
                            proc.pid,
                            proc.cgroup.as_deref(),
                            mnt_k_ino,
                            self.fabricated.is_some(),
                        )
                        && {
                            let path = exe_identity(raw);
                            TRUSTED_KERNELFS_MOUNT_EXES.contains(&path)
                                || rules
                                    .allow_actor_exes
                                    .iter()
                                    .any(|a| a.eq_ignore_ascii_case(path))
                        }
                });
            if !source_allowed && !trusted_host_mounter {
                let dst = e
                    .mount_info
                    .as_ref()
                    .map(|m| m.target.as_str())
                    .unwrap_or("");
                return Some(Finding {
                    source_ts_ns: e.ts_ns,
                    event_type: FindingType::MountEscape,
                    severity: Severity::Critical,
                    summary: format!(
                        "non-bind container escape mount: pid {} ({}) mounted {} ({}) at {}",
                        proc.pid,
                        proc.comm,
                        if e.filename.is_empty() {
                            kernel_fs_type.unwrap_or("(device)")
                        } else {
                            &e.filename
                        },
                        kernel_fs_type.unwrap_or("blockdev"),
                        if dst.is_empty() { "(unknown)" } else { dst },
                    ),
                    detail: serde_json::json!({
                        "reason": if is_block_dev_source {
                            "mount_host_block_device"
                        } else {
                            "mount_container_escape_fs"
                        },
                        "mitre_techniques": "T1611",
                        "fstype": kernel_fs_type,
                        "source": e.filename,
                        "target": dst,
                        "flags": e.aux,
                        "in_app_cgroup": self.actor_in_app_cgroup(&proc),
                    }),
                    process: proc,
                    target_pid: None,
                    wants_kill: false,
                });
            }
        }
        const MS_REMOUNT: u32 = 32;
        let is_remount = (e.aux & MS_REMOUNT) != 0;
        let target_root = e.mount_info.as_ref().map(|m| m.target_root).unwrap_or(true);
        let target_canon_l =
            crate::detect::canonicalize_lexical_path(target_path).to_ascii_lowercase();
        let target_rel = target_canon_l.trim_start_matches('/');
        let remount_sensitive_target = is_remount
            && !target_canon_l.is_empty()
            && (rules.watch_sources.iter().any(|w| {
                let w_l = crate::detect::canonicalize_lexical_path(w).to_ascii_lowercase();
                let w_trim = w_l.trim_end_matches('/');
                if target_root {
                    target_canon_l == w_l || target_canon_l.starts_with(&format!("{w_trim}/"))
                } else {
                    // R25-T2-04: Depth >= 3 truncated relative target (e.g. `systemd/system`,
                    // `sys/kernel`, `docker.sock`): match conservatively by suffix or component.
                    let w_rel = w_trim.trim_start_matches('/');
                    !target_rel.is_empty()
                        && (w_rel == target_rel
                            || w_rel.ends_with(&format!("/{target_rel}"))
                            || target_rel.ends_with(&format!("/{w_rel}"))
                            || target_rel.split('/').any(|seg| seg == w_rel))
                }
            }) || (!target_root
                && [
                    "systemd",
                    "cron",
                    "sudoers",
                    "docker.sock",
                    "containerd.sock",
                    "crio.sock",
                    "sys/kernel",
                    "ssh",
                ]
                .iter()
                .any(|s| {
                    target_rel == *s
                        || target_rel.ends_with(&format!("/{s}"))
                        || target_rel.starts_with(&format!("{s}/"))
                })));
        if rules.bind_only
            && !is_bind
            && !is_move_mount
            && !is_high_risk_kernelfs
            && !remount_sensitive_target
        {
            return None;
        }
        if is_high_risk_kernelfs {
            let fs = kernel_fs_type.unwrap_or("kernelfs");
            let dst = e
                .mount_info
                .as_ref()
                .map(|m| m.target.as_str())
                .unwrap_or("");
            let in_app_cgroup = in_app_or_container;
            let source_explicitly_allowed = rules
                .allow_sources
                .iter()
                .any(|s| s.eq_ignore_ascii_case(&e.filename) || s.eq_ignore_ascii_case(fs));
            // Routine kernel-filesystem management outside the app cgroup:
            // (a) an init/mount helper or operator-configured confinement actor
            //     identified by exact, non-deleted `/proc/<pid>/exe`,
            // (b) an explicit operator `allow_sources` entry, or
            // (c) an MS_REMOUNT (e.g. the tracefs group/mode grant unit).
            // None of these apply to an actor inside the app cgroup, so a
            // contained cgroup2/debugfs mount still fires.
            let mnt_k_ino = e.actor_exe_file.map(|id| ExeIdentity {
                dev: id.dev,
                ino: id.ino,
            });
            let trusted_actor_exe = proc.exe.as_deref().is_some_and(|raw| {
                is_verified_host_root_binary(raw, mnt_k_ino, self.fabricated.is_some())
                    && actor_exe_matches_host_binding(
                        raw,
                        proc.pid,
                        proc.cgroup.as_deref(),
                        mnt_k_ino,
                        self.fabricated.is_some(),
                    )
                    && {
                        let path = exe_identity(raw);
                        TRUSTED_KERNELFS_MOUNT_EXES.contains(&path)
                            || rules
                                .allow_actor_exes
                                .iter()
                                .any(|a| a.eq_ignore_ascii_case(path))
                    }
            });
            // RC7-REG-03: Never allow an unverified actor's `MS_REMOUNT` to silently
            // suppress `cgroup`/`debugfs`/`tracefs`/`securityfs` mounts; require an
            // explicitly allowed source or a host-verified trusted mount helper exe.
            if !in_app_cgroup && (source_explicitly_allowed || trusted_actor_exe) {
                return None;
            }
            return Some(Finding {
                source_ts_ns: e.ts_ns,
                event_type: FindingType::MountEscape,
                severity: if fs == "cgroup" || fs == "cgroup2" {
                    Severity::Critical
                } else {
                    Severity::High
                },
                summary: format!(
                    "high-risk kernel filesystem mount ({fs}): pid {} ({}) mounted {} at {}",
                    proc.pid,
                    proc.comm,
                    if e.filename.is_empty() {
                        fs
                    } else {
                        &e.filename
                    },
                    if dst.is_empty() { "(unknown)" } else { dst },
                ),
                detail: serde_json::json!({
                    "reason": if fs == "cgroup" || fs == "cgroup2" {
                        "mount_cgroup_escape_surface"
                    } else {
                        "mount_sensitive_kernelfs"
                    },
                    "mitre_techniques": "T1611",
                    "fstype": fs,
                    "source": e.filename,
                    "target": dst,
                    "flags": e.aux,
                    "in_app_cgroup": self.actor_in_app_cgroup(&proc),
                }),
                process: proc,
                target_pid: None,
                wants_kill: false,
            });
        }

        // The mount source (device / bind path) rode in on `filename`; an empty
        // source (a virtual fs or a remount) is not the escape shape we police.
        // RC7-186: On `move_mount(2)`, `MS_REMOUNT | MS_BIND`, or `MS_REMOUNT`,
        // `source` (`dev_name`) can be empty while `target_path` names a sensitive
        // host path (e.g. `/etc`, `/proc`, `/root`, `/var/lib/warden`). Fall back
        // to evaluating `target_path` whenever any of those flags is set.
        let source = if e.filename.is_empty()
            && (is_move_mount || is_bind || is_remount)
            && !target_path.is_empty()
        {
            target_path.to_string()
        } else {
            e.filename.clone()
        };
        if source.is_empty() {
            return None;
        }
        let source_l = source.to_ascii_lowercase();

        // Sandbox / namespace construction is not a host escape. A desktop sandbox
        // (bwrap, flatpak, the polkit agent) assembles its mount namespace under a
        // private staging root — /oldroot/dev/null, /proc/self/fd/7, /run/user/… —
        // whose sources CONTAIN "/dev" or "/proc" as a substring but are internals.
        // Reject anything under such a prefix up front, at a path-component
        // boundary (so a real "/proc" host bind is NOT swallowed). This is what
        // stops the polkit-agent / bwrap false-positive storm at the source.
        //
        // W2K-05: that same literal prefix is camouflage. mount(2) resolves
        // "/proc/self/fd/N" through the CALLER's fd table, so a contained actor can
        // bind an arbitrary host path while the recorded source looks like sandbox
        // plumbing. The exemption therefore holds only for actors OUTSIDE the app
        // cgroup (the desktop namespace builders); for a contained actor the source
        // is resolved through that actor's /proc and the REAL target is judged. An
        // unresolvable fd/root/cwd indirection fires as `mount_source_unresolved`
        // — closing the race where the fd is closed right after mount(2) — while
        // staging roots (/oldroot, /run/user/…) that cannot name a host path stay
        // silent, so no new storm is created for sandbox construction.
        let in_app_cgroup = in_app_or_container;
        let mut resolved_indirection: Option<String> = None;
        let mut indirection_reason: Option<&'static str> = None;
        // WRD-11: Canonicalize duplicate slashes (`//etc`) and dot segments (`/./etc`)
        // on `source_l` before evaluating ignore, watch, or allow prefixes.
        let source_l = {
            let collapsed = normalize_proc_slashes(&source_l);
            let mut segs: Vec<&str> = Vec::new();
            let abs = collapsed.starts_with('/');
            for seg in collapsed.split('/') {
                if seg.is_empty() || seg == "." {
                    continue;
                }
                if seg == ".." {
                    segs.pop();
                } else {
                    segs.push(seg);
                }
            }
            if abs {
                format!("/{}", segs.join("/"))
            } else {
                segs.join("/")
            }
        };
        // R25-T2-08: Never suppress a truncated (non-root-anchored) move_mount source
        // via root-anchored `ignore_source_prefixes`.
        let is_truncated_move_src = is_move_mount && !source_l.starts_with('/');
        let prefix_exempt = !is_truncated_move_src
            && rules
                .ignore_source_prefixes
                .iter()
                .any(|p| has_path_prefix(&source_l, &p.to_ascii_lowercase()));
        if prefix_exempt {
            // WRD-11: Only exempt non-indirection staging prefixes (`/oldroot`, `/run/user/...`)
            // outside `[app].cgroup_contains`. Any `/proc/self/fd`, `/proc/<pid>/root`, or
            // `/proc/<pid>/cwd` indirection MUST always be resolved through the actor's `/proc`.
            if !in_app_cgroup && !is_proc_indirection(&source_l) {
                return None;
            }
            match resolve_through_actor(e.actor_pid, &source) {
                Some(resolved) => {
                    let resolved_l = resolved.to_ascii_lowercase();
                    let hits_watch = rules
                        .watch_sources
                        .iter()
                        .any(|s| watch_overlaps_source(&resolved_l, &s.to_ascii_lowercase()));
                    // WRD-11: Asymmetric subpath check for allow_sources — allowing
                    // `/etc/app` must NOT sanction mounting its ancestor `/etc` or `/`.
                    let hits_allow = rules
                        .allow_sources
                        .iter()
                        .any(|s| has_path_prefix(&resolved_l, &s.to_ascii_lowercase()));
                    if hits_watch && !hits_allow {
                        indirection_reason = Some("mount_source_indirection");
                        resolved_indirection = Some(resolved);
                    } else {
                        return None;
                    }
                }
                None if is_proc_indirection(&source_l) => {
                    indirection_reason = Some("mount_source_unresolved");
                }
                None => return None,
            }
        }

        // A hardened systemd unit (PrivateDevices=, ProtectSystem=) sets up its
        // private /dev by bind-mounting the REAL host pseudo-devices — /dev/null,
        // /dev/zero, /dev/pts, /dev/shm, … — each of which is a genuine child of
        // the watched "/dev" tree, and (unlike the sandbox staging binds above) is
        // bound to the SAME target path (/dev/null → /dev/null in the new
        // namespace), so neither the source prefix nor the destination distinguishes
        // it from an escape. But the SET of sources is the tell: the standard
        // PrivateDevices node set is a fixed, well-known list of harmless pseudo-
        // devices, and binding one grants no host access — whereas an escape binds
        // the whole /dev tree, a raw disk (/dev/sda, /dev/mem), or a device mapper.
        // So an EXACT match (not a prefix) against the pseudo-device allowlist is
        // silent, while "/dev", "/dev/sda", "/dev/mapper/x" — none of which equal a
        // listed leaf — still fire. This is what quiets the per-service /dev bind
        // storm (polkitd, systemd-logind, every hardened unit) at startup.
        let source_canon = canonicalize_lexical_path(&source);
        if rules
            .allow_pseudo_device_binds
            .iter()
            .any(|d| canonicalize_lexical_path(d).eq_ignore_ascii_case(&source_canon))
        {
            return None;
        }

        // Only sources overlapping a watched host path (by path component, in
        // either direction) are policed; everything else is an ordinary mount. An
        // empty watch list disables the verdict. Boundary-aware matching is the
        // fix for the substring storm: raw `contains("/dev")` flagged a sandbox's
        // "/oldroot/dev/null"; `watch_overlaps_source` matches only genuine host
        // paths — the watched dir, something under it, or an ancestor exposing it.
        // A resolved (or unresolvable) indirection has already established the
        // verdict above; its literal text need not also overlap a watch entry.
        let watched = indirection_reason.is_some()
            || rules
                .watch_sources
                .iter()
                .any(|s| watch_overlaps_source(&source_l, &s.to_ascii_lowercase()));
        if !watched {
            return None;
        }

        // Watched, but explicitly sanctioned ⇒ silent. Same boundary-aware match.
        // An indirection was already allow-checked against its RESOLVED target, so
        // a literal allow entry cannot launder the camouflage.
        // WRD-11: Asymmetric subpath check for allow_sources so allowing a
        // narrow leaf path can never sanction mounting its ancestor (`/etc`, `/`).
        if indirection_reason.is_none()
            && rules
                .allow_sources
                .iter()
                .any(|s| has_path_prefix(&source_l, &s.to_ascii_lowercase()))
        {
            return None;
        }

        // Host confinement machinery (snap-confine, systemd per-unit sandboxing)
        // bind-mounts whole host trees (/dev,/etc,/proc,/sys,/root) to BUILD a
        // sandbox — byte-identical in source to an escape binding the same path,
        // so only the ACTOR separates them. Suppress such a bind only when ALL of:
        //   (a) the actor's resolved exe is on allow_actor_exes — matched on
        //       /proc/<pid>/exe, NOT the spoofable `comm`; a "(deleted)" exe never
        //       matches (a fileless/overmounted binary is itself a signal);
        //   (b) the actor is OUTSIDE the app cgroup — a bind from INSIDE the
        //       app/container (a contained attacker breaking out) is never silenced,
        //       whatever its exe;
        //   (c) the source is NOT a never-benign bind (raw disk, kernel memory,
        //       device-mapper, runtime socket) — those fire even for snap-confine,
        //       so the exe allowlist can never short-circuit a raw-disk/socket escape.
        // comm-spoofing is defeated by (a), confused-deputy by (b)+(c).
        // W8-M68: Check `suppress_exempt_sources` against both `source_l` and
        // `resolved_indirection`, and never let `allow_actor_exes` suppress an
        // unresolvable `/proc` indirection (`mount_source_unresolved`).
        let source_canon_l = crate::detect::canonicalize_lexical_path(&source_l);
        let resolved_l = resolved_indirection
            .as_deref()
            .map(|r| crate::detect::canonicalize_lexical_path(r).to_ascii_lowercase());
        // R25-T2-03: Bidirectional overlap so bind-mounting an ancestor tree
        // (`/`, `/dev`, `/run`, `/var/run`) also matches exempt sensitive sources.
        let source_is_exempt = indirection_reason == Some("mount_source_unresolved")
            || rules.suppress_exempt_sources.iter().any(|p| {
                let pl = crate::detect::canonicalize_lexical_path(p).to_ascii_lowercase();
                source_canon_l.starts_with(&pl)
                    || has_path_prefix(&pl, &source_canon_l)
                    || resolved_l
                        .as_deref()
                        .is_some_and(|rl| rl.starts_with(&pl) || has_path_prefix(&pl, rl))
            });
        if !source_is_exempt && !in_app_or_container {
            let mnt_k_ino = e.actor_exe_file.map(|id| ExeIdentity {
                dev: id.dev,
                ino: id.ino,
            });
            if let Some(exe) = proc.exe.as_deref() {
                let exe_ok =
                    is_verified_host_root_binary(exe, mnt_k_ino, self.fabricated.is_some())
                        && actor_exe_matches_host_binding(
                            exe,
                            proc.pid,
                            proc.cgroup.as_deref(),
                            mnt_k_ino,
                            self.fabricated.is_some(),
                        )
                        && rules
                            .allow_actor_exes
                            .iter()
                            .any(|a| a.eq_ignore_ascii_case(exe));
                if exe_ok {
                    return None;
                }
            }
        }

        let severity = parse_severity(&rules.severity).unwrap_or(Severity::High);
        let reason = indirection_reason.unwrap_or("mount_source_watched");
        let suffix = match (&resolved_indirection, reason) {
            (Some(r), _) => format!(" (sandbox-prefixed source resolving to {r})"),
            (None, "mount_source_unresolved") => " (unresolvable /proc indirection)".to_string(),
            _ if is_bind => " (bind mount)".to_string(),
            _ => String::new(),
        };
        Some(Finding {
            source_ts_ns: 0,
            event_type: FindingType::MountEscape,
            severity,
            summary: format!(
                "suspicious mount: pid {} ({}) mounted {}{}",
                proc.pid, proc.comm, source, suffix
            ),
            detail: serde_json::json!({
                "reason": reason,
                "source": source,
                "resolved_source": resolved_indirection,
                "flags": e.aux,
                "bind_mount": is_bind,
                "in_app_cgroup": in_app_cgroup,
            }),
            process: proc,
            target_pid: None,
            // Report-only: the mount has already taken effect; unmounting is an
            // operator's off-box decision.
            wants_kill: false,
        })
    }
}

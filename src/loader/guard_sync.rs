//! guard_sync.rs - guarded-inode and protected-pid map reconciliation.
//!
//! Moved mechanically from `loader.rs`; behaviour is unchanged. All methods
//! remain inherent methods on `Loaded`.

use super::*;

impl Loaded {
    /// Reconcile the kernel's guarded-inode map with `want` (the resolved output of
    /// `guard::resolve`): insert/overwrite every desired (dev, ino) → policy, and
    /// drop keys no longer wanted. Overwriting unconditionally means a policy edit
    /// (a changed deny mask or authorized_uid for the same inode) takes effect on
    /// the next tick, and a file rewritten in place — new inode — is added under
    /// its new key while the stale old key is reaped here. Returns the live guarded
    /// count after reconciliation.
    ///
    /// A no-op returning 0 when enforcement is unavailable (no LSM attached): with
    /// nothing reading the map, writing it would misrepresent the box as guarded.
    pub fn sync_guarded_inodes(
        &mut self,
        want: &BTreeMap<(u64, u64), GuardPolicy>,
        tracked_paths: &[String],
    ) -> anyhow::Result<usize> {
        let map = match self.guarded_inodes.as_mut() {
            Some(m) => m,
            None => return Ok(0),
        };

        // What the kernel currently holds. A key we can't decode is unexpected;
        // skip it rather than abort the whole reconcile.
        let have: BTreeSet<(u64, u64)> = map
            .keys()
            .filter_map(|k| k.ok())
            .map(|k| (k.dev, k.ino))
            .collect();

        // Drop stale — a guarded file that was removed from policy, or whose inode
        // changed (its old inode lingers here until we reap it). PRQ-01: removals
        // are no longer silently ignored; a stale policy that fails to be removed
        // RASA-001: Record stale-key removal failures without aborting before
        // installing active wanted inodes, so a single ENOENT/EPERM removal cannot
        // leave all replacement/new guarded files unprotected after SIGHUP.
        let want_keys: BTreeSet<(u64, u64)> = want.keys().copied().collect();
        let stale_keys: BTreeSet<(u64, u64)> = have.difference(&want_keys).copied().collect();
        let current_paths: BTreeMap<String, Option<(u64, u64)>> = tracked_paths
            .iter()
            .map(|path| (path.clone(), crate::guard::path_identity(path)))
            .collect();
        // W8-HI-04: Retain a stale key only when a tracked path that previously
        // resolved to it NOW resolves to a wanted key on a different device —
        // concrete overmount evidence. A policy removal, or an in-place rewrite
        // on the same device, must reap the old key cleanly without a tamper log.
        let retained = stale_guard_keys_to_retain(
            &have,
            &want_keys,
            &self.guarded_path_identities,
            &current_paths,
        );
        // W8-L04 / R12-H-03: Insert enforcing guarded_files (`deny_intents != 0`)
        // BEFORE observe-only sensitive_files (`deny_intents == 0`), and insert
        // new/updated entries BEFORE removing stale keys so no temporary protection
        // gap exists during reload/reconcile.
        const GUARDED_INODES_MAX: usize = 4096;
        let mut live_at_start = map.keys().count();
        let mut capacity_overflow = 0usize;
        let mut removal_errors = Vec::new();
        let mut removed_early: BTreeSet<(u64, u64)> = BTreeSet::new();
        let mut removable_stale: Vec<(u64, u64)> = stale_keys
            .iter()
            .copied()
            .filter(|k| !retained.contains(k))
            .collect();
        // R27-T3-04: Explicit 4-tier priority ordering under map-capacity pressure:
        //   Tier 0: self-cgroup control guards (WARDEN_GUARD_ALLOW_INIT)
        //   Tier 1: pinned authorized_exe binaries & ancestors (deny != 0 && authorized_uid == u32::MAX)
        //   Tier 2: remaining enforcing guarded_files & DIR_NO_RENAME ancestors (deny != 0)
        //   Tier 3: observe-only sensitive_files (deny == 0)
        let tier0 = want
            .iter()
            .filter(|(_, p)| (p.flags & crate::guard::WARDEN_GUARD_ALLOW_INIT) != 0);
        let tier1 = want.iter().filter(|(_, p)| {
            (p.flags & crate::guard::WARDEN_GUARD_ALLOW_INIT) == 0
                && p.deny_intents != 0
                && p.authorized_uid == u32::MAX
        });
        let tier2 = want.iter().filter(|(_, p)| {
            (p.flags & crate::guard::WARDEN_GUARD_ALLOW_INIT) == 0
                && p.deny_intents != 0
                && p.authorized_uid != u32::MAX
        });
        let tier3 = want.iter().filter(|(_, p)| {
            (p.flags & crate::guard::WARDEN_GUARD_ALLOW_INIT) == 0 && p.deny_intents == 0
        });
        let prioritized = tier0.chain(tier1).chain(tier2).chain(tier3);
        for ((dev, ino), policy) in prioritized {
            let key = InodeKey {
                dev: *dev,
                ino: *ino,
            };
            let already_present = have.contains(&(*dev, *ino));
            if !already_present && live_at_start >= GUARDED_INODES_MAX {
                if let Some((sdev, sino)) = removable_stale.pop() {
                    if let Err(e) = map.remove(&InodeKey {
                        dev: sdev,
                        ino: sino,
                    }) {
                        removal_errors.push(format!("({sdev}, {sino}): {e}"));
                        capacity_overflow += 1;
                        continue;
                    }
                    removed_early.insert((sdev, sino));
                    live_at_start = live_at_start.saturating_sub(1);
                } else {
                    capacity_overflow += 1;
                    continue;
                }
            }
            map.insert(key, *policy, 0)?;
            if !already_present {
                live_at_start += 1;
            }
        }
        for (dev, ino) in &stale_keys {
            let key = (*dev, *ino);
            if removed_early.contains(&key) {
                continue;
            }
            if retained.contains(&key) {
                if self.overmount_retained_keys.insert(key) {
                    log::error!(
                        "endpoint:self_tamper: guarded inode ({dev}, {ino}) disappeared across device change (possible overmount); retaining underlying inode guard"
                    );
                }
                continue;
            }
            if let Err(e) = map.remove(&InodeKey {
                dev: *dev,
                ino: *ino,
            }) {
                removal_errors.push(format!("({dev}, {ino}): {e}"));
            }
        }
        self.overmount_retained_keys
            .retain(|key| retained.contains(key));
        // Update per-path identities. For an overmount path we keep the prior
        // identity pinned so retention stays sticky on later ticks and logs once;
        // ordinary inode changes advance to the new identity; removed paths drop.
        let mut next_identities = self.guarded_path_identities.clone();
        for (path, current) in &current_paths {
            let previous = self.guarded_path_identities.get(path).copied();
            let keep_overmount = matches!(
                (previous, current),
                (Some(prev), Some(cur))
                    if prev != *cur
                        && prev.0 != cur.0
                        && want_keys.contains(cur)
                        && retained.contains(&prev)
            );
            match (keep_overmount, current) {
                (true, _) => {
                    // Keep the original (underlying) mapping pinned.
                    if let Some(prev) = previous {
                        next_identities.insert(path.clone(), prev);
                    }
                }
                (false, Some(cur)) => {
                    next_identities.insert(path.clone(), *cur);
                }
                (false, None) => {
                    next_identities.remove(path);
                }
            }
        }
        next_identities.retain(|path, _| current_paths.contains_key(path));
        self.guarded_path_identities = next_identities;
        self.last_guarded_inodes_overflow = capacity_overflow;
        if capacity_overflow > 0 {
            log::error!(
                "enforce: guarded_inodes map (capacity {GUARDED_INODES_MAX}) could not admit \
                 {capacity_overflow} inode(s); coverage is INCOMPLETE"
            );
        }
        if !removal_errors.is_empty() {
            anyhow::bail!(
                "guarded-inode reconcile failed to remove {} stale key(s): {}",
                removal_errors.len(),
                removal_errors.join("; ")
            );
        }
        // PRQ-01: report what the kernel actually holds, not `want.len()`, so a
        // failed insert/remove can never be described as a successful reconcile.
        let live = map.keys().filter_map(|k| k.ok()).count();
        Ok(live)
    }

    /// RC7-091: Populate `BPF_MAP_TYPE_INODE_STORAGE` maps (`guarded_inode_storage` &
    /// `authorized_exe_storage`) using opened file descriptors + OverlayFS backing paths
    /// so Btrfs subvolumes and OverlayFS containers never suffer `st_dev` vs `s_dev` misses,
    /// and remove stale inode-storage entries when guarded rules are dropped.
    pub fn sync_guarded_storage_paths(
        &mut self,
        files: &[crate::config::GuardedFile],
        sensitive: &[crate::config::SensitiveFile],
        resolved: &BTreeMap<(u64, u64), GuardPolicy>,
    ) -> anyhow::Result<()> {
        if !self.lsm_attached {
            return Ok(());
        }
        let mut storage_errors: Vec<String> = Vec::new();
        let mountinfo = std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
        if let Some(ref storage_map) = self.guarded_inode_storage {
            let map_fd = raw_fd_of_map(storage_map);
            if map_fd >= 0 {
                use std::os::fd::AsRawFd;
                use std::os::unix::fs::MetadataExt;
                let mut current_paths = std::collections::BTreeSet::new();
                for g in files {
                    current_paths.insert(g.path.clone());
                    let fallback_pol = GuardPolicy {
                        authorized_uid: g.authorized_uid,
                        deny_intents: g.deny_mask(),
                        flags: g.flags()
                            | if g.authorized_exe.is_some() {
                                crate::guard::WARDEN_GUARD_REQUIRE_EXE
                            } else {
                                0
                            },
                        observe_intents: 0,
                        authorized_exe_dev: 0,
                        authorized_exe_ino: 0,
                    };
                    match crate::guard::open_regular_nofollow_fd(&g.path) {
                        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                            storage_errors.push(format!("open {}: {e}", g.path));
                        }
                        Err(_) => {}
                        Ok((fd, meta)) => {
                            let key = (crate::guard::to_kernel_dev(meta.dev()), meta.ino());
                            let pol = resolved.get(&key).copied().unwrap_or(fallback_pol);
                            if let Err(e) =
                                bpf_inode_storage_update_pod(map_fd, fd.as_raw_fd(), &pol)
                            {
                                storage_errors.push(format!("update {}: {e}", g.path));
                            }
                            if crate::guard::fd_is_overlayfs(&fd) {
                                for back in crate::guard::overlay_backing_paths(&g.path, &mountinfo)
                                {
                                    current_paths.insert(back.clone());
                                    match crate::guard::open_regular_nofollow_fd(&back) {
                                        Ok((bfd, _)) => {
                                            if let Err(e) = bpf_inode_storage_update_pod(
                                                map_fd,
                                                bfd.as_raw_fd(),
                                                &pol,
                                            ) {
                                                storage_errors
                                                    .push(format!("update backing {back}: {e}"));
                                            }
                                        }
                                        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                                            storage_errors
                                                .push(format!("open backing {back}: {e}"));
                                        }
                                        Err(_) => {}
                                    }
                                }
                            }
                        }
                    }
                    // R19-T1-01 & R19-T1-02: Apply each ancestor's policy ONLY to that
                    // exact ancestor and its own OverlayFS backing directories, and record
                    // ancestor paths in `current_paths` so stale dir policies are pruned.
                    for (anc_path, anc_key, anc_fd) in
                        crate::guard::open_ancestor_dirs_with_paths_nofollow(&g.path)
                    {
                        if let Some(pol) = resolved.get(&anc_key) {
                            current_paths.insert(anc_path.clone());
                            if let Err(e) =
                                bpf_inode_storage_update_pod(map_fd, anc_fd.as_raw_fd(), pol)
                            {
                                storage_errors
                                    .push(format!("update ancestor {anc_path} of {}: {e}", g.path));
                            }
                            if crate::guard::fd_is_overlayfs(&anc_fd) {
                                for back in
                                    crate::guard::overlay_backing_paths(&anc_path, &mountinfo)
                                {
                                    current_paths.insert(back.clone());
                                    if let Ok(bfd) = crate::guard::open_dir_nofollow_fd(&back) {
                                        if let Err(e) = bpf_inode_storage_update_pod(
                                            map_fd,
                                            bfd.as_raw_fd(),
                                            pol,
                                        ) {
                                            storage_errors.push(format!(
                                                "update ancestor backing {back}: {e}"
                                            ));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                for s in sensitive {
                    current_paths.insert(s.path.clone());
                    if let Ok((fd, meta)) = crate::guard::open_regular_nofollow_fd(&s.path) {
                        let key = (crate::guard::to_kernel_dev(meta.dev()), meta.ino());
                        if let Some(pol) = resolved.get(&key) {
                            if let Err(e) =
                                bpf_inode_storage_update_pod(map_fd, fd.as_raw_fd(), pol)
                            {
                                storage_errors.push(format!("update sensitive {}: {e}", s.path));
                            }
                            if crate::guard::fd_is_overlayfs(&fd) {
                                for back in crate::guard::overlay_backing_paths(&s.path, &mountinfo)
                                {
                                    current_paths.insert(back.clone());
                                    if let Ok((bfd, _)) =
                                        crate::guard::open_regular_nofollow_fd(&back)
                                    {
                                        if let Err(e) = bpf_inode_storage_update_pod(
                                            map_fd,
                                            bfd.as_raw_fd(),
                                            pol,
                                        ) {
                                            storage_errors.push(format!(
                                                "update sensitive backing {back}: {e}"
                                            ));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                // W8-04: Pin Warden's own cgroup v2 control files (`cgroup.kill`,
                // `cgroup.freeze`, `cgroup.procs`) into `guarded_inode_storage` so
                // self-defense remains active independent of `guarded_inodes` hash capacity.
                let fallback_cg_pol = GuardPolicy {
                    authorized_uid: u32::MAX,
                    deny_intents: crate::config::WARDEN_INTENT_WRITE,
                    flags: crate::guard::WARDEN_GUARD_ALLOW_INIT,
                    observe_intents: 0,
                    authorized_exe_dev: 0,
                    authorized_exe_ino: 0,
                };
                for cg_path in crate::guard::self_cgroup_control_paths() {
                    current_paths.insert(cg_path.clone());
                    match crate::guard::open_regular_nofollow_fd(&cg_path) {
                        Ok((fd, meta)) => {
                            let key = (crate::guard::to_kernel_dev(meta.dev()), meta.ino());
                            let pol = resolved.get(&key).copied().unwrap_or(fallback_cg_pol);
                            if let Err(e) =
                                bpf_inode_storage_update_pod(map_fd, fd.as_raw_fd(), &pol)
                            {
                                storage_errors.push(format!("update cgroup {cg_path}: {e}"));
                            }
                        }
                        Err(e) => {
                            // R37-T1-06: Record mandatory self-cgroup open errors instead of swallowing.
                            storage_errors.push(format!("open cgroup {cg_path}: {e}"));
                        }
                    }
                }
                let mut retain_failed_guarded = Vec::new();
                for stale in self.synced_guarded_storage_paths.difference(&current_paths) {
                    // R19-T1-02: Support deleting stale regular-file AND ancestor-directory
                    // inode storage entries when guarded_files paths are removed/relocated.
                    let opened_fd = match crate::guard::open_regular_nofollow_fd(stale) {
                        Ok((fd, _)) => Ok(fd),
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                        Err(e) => match crate::guard::open_dir_nofollow_fd(stale) {
                            Ok(dfd) => Ok(dfd),
                            Err(de) if de.kind() == std::io::ErrorKind::NotFound => continue,
                            Err(_) => Err(e),
                        },
                    };
                    match opened_fd {
                        Ok(fd) => {
                            if let Err(e) = bpf_inode_storage_delete_fd(map_fd, fd.as_raw_fd()) {
                                storage_errors.push(format!("delete stale {stale}: {e}"));
                                retain_failed_guarded.push(stale.clone());
                            }
                        }
                        Err(e) => {
                            storage_errors.push(format!("open stale {stale}: {e}"));
                            retain_failed_guarded.push(stale.clone());
                        }
                    }
                }
                for p in retain_failed_guarded {
                    current_paths.insert(p);
                }
                self.synced_guarded_storage_paths = current_paths;
            }
        }
        if let Some(ref exe_map) = self.authorized_exe_storage {
            let map_fd = raw_fd_of_map(exe_map);
            if map_fd >= 0 {
                use std::os::fd::AsRawFd;
                use std::os::unix::fs::MetadataExt;
                let mut current_exes = std::collections::BTreeSet::new();
                for g in files {
                    if let Some(ref exe_path) = g.authorized_exe {
                        if let Ok((fd, meta)) = crate::guard::open_regular_nofollow_fd(exe_path) {
                            let tag = InodeKey {
                                dev: crate::guard::to_kernel_dev(meta.dev()),
                                ino: meta.ino(),
                            };
                            // R42-T2-02: Verify authorized_exe against pinned (dev, ino)
                            // before granting kernel ptrace self-protection in
                            // authorized_exe_storage; delete any stale tag on drift.
                            if let Err(drift_msg) = crate::guard::verify_or_pin_authorized_exe(
                                exe_path, tag.dev, tag.ino,
                            ) {
                                log::warn!(
                                    "guard_sync: refusing authorized_exe_storage ptrace protection for drifted binary {exe_path}: {drift_msg}"
                                );
                                let _ = bpf_inode_storage_delete_fd(map_fd, fd.as_raw_fd());
                                continue;
                            }
                            current_exes.insert(exe_path.clone());
                            if let Err(e) =
                                bpf_inode_storage_update_pod(map_fd, fd.as_raw_fd(), &tag)
                            {
                                storage_errors
                                    .push(format!("update authorized_exe {exe_path}: {e}"));
                            }
                            if crate::guard::fd_is_overlayfs(&fd) {
                                for back in
                                    crate::guard::overlay_backing_paths(exe_path, &mountinfo)
                                {
                                    current_exes.insert(back.clone());
                                    if let Ok((bfd, _)) =
                                        crate::guard::open_regular_nofollow_fd(&back)
                                    {
                                        if let Err(e) = bpf_inode_storage_update_pod(
                                            map_fd,
                                            bfd.as_raw_fd(),
                                            &tag,
                                        ) {
                                            storage_errors.push(format!(
                                                "update authorized_exe backing {back}: {e}"
                                            ));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                let mut retain_failed_exes = Vec::new();
                for stale in self
                    .synced_authorized_storage_paths
                    .difference(&current_exes)
                {
                    match crate::guard::open_regular_nofollow_fd(stale) {
                        Ok((fd, _)) => {
                            if let Err(e) = bpf_inode_storage_delete_fd(map_fd, fd.as_raw_fd()) {
                                storage_errors
                                    .push(format!("delete stale authorized_exe {stale}: {e}"));
                                retain_failed_exes.push(stale.clone());
                            }
                        }
                        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                            storage_errors.push(format!("open stale authorized_exe {stale}: {e}"));
                            retain_failed_exes.push(stale.clone());
                        }
                        Err(_) => {}
                    }
                }
                for p in retain_failed_exes {
                    current_exes.insert(p);
                }
                self.synced_authorized_storage_paths = current_exes;
            }
        }
        if !storage_errors.is_empty() {
            anyhow::bail!(
                "guarded inode storage sync had {} error(s): {}",
                storage_errors.len(),
                storage_errors.join("; ")
            );
        }
        Ok(())
    }

    /// Reconcile the kernel's protected-pid set with `want`: push pids that are
    /// newly protected, drop pids that no longer are. Returns how many were
    /// newly inserted this call. The kernel map is the live source of truth the
    /// signal/ptrace probes consult, so this is what actually arms protection.
    /// W8-HI-01: Populate `warden_owned_maps` with every loaded Warden BPF map ID
    /// so `lsm/bpf_map` denies unauthorized write access from non-agent processes.
    pub fn populate_owned_map_ids(ebpf: &mut aya::Ebpf) -> usize {
        let mut ids: Vec<u32> = Vec::new();
        for (name, map) in ebpf.maps() {
            match map_data(map).info() {
                Ok(info) => ids.push(info.id()),
                Err(e) => log::warn!("warden_owned_maps: failed to query map id for {name}: {e}"),
            }
        }
        let mut inserted = 0usize;
        if let Some(m) = ebpf.map_mut("warden_owned_maps") {
            match aya::maps::HashMap::<_, u32, u32>::try_from(m) {
                Ok(mut hm) => {
                    for id in ids {
                        match hm.insert(id, 1u32, 0) {
                            Ok(()) => inserted += 1,
                            Err(e) => {
                                log::warn!("warden_owned_maps: failed to register map id {id}: {e}")
                            }
                        }
                    }
                }
                Err(e) => log::warn!("warden_owned_maps: map handle type mismatch: {e}"),
            }
        }
        inserted
    }

    /// W8-HI-01: Verify live `runtime_cfg` kernel slots against expected desired
    /// values, automatically restoring any tampered/drifted slot and returning
    /// `(slot, expected, observed)` mismatches so callers emit `endpoint:self_tamper`.
    pub fn verify_and_restore_runtime_cfg(
        &mut self,
        expected_slots: &[(u32, u32)],
    ) -> Vec<(u32, u32, u32)> {
        let mut drifts = Vec::new();
        for &(slot, expected) in expected_slots {
            match self.runtime_cfg.get(&slot, 0) {
                Ok(actual) if actual != expected => {
                    drifts.push((slot, expected, actual));
                    if let Err(e) = self.runtime_cfg.set(slot, expected, 0) {
                        log::error!(
                            "runtime_cfg: failed to restore drifted slot {slot} to {expected}: {e}"
                        );
                    }
                }
                Ok(_) => {}
                Err(e) => {
                    log::warn!("runtime_cfg: failed to read slot {slot} during drift check: {e}");
                }
            }
        }
        drifts
    }

    #[allow(dead_code)]
    pub fn sync_protected(&mut self, want: &BTreeSet<u32>) -> anyhow::Result<usize> {
        // Current keys in the kernel map.
        let have: BTreeSet<u32> = self.protected_pids.keys().filter_map(|k| k.ok()).collect();

        // Remove stale.
        for pid in have.difference(want) {
            // A pid that already exited leaves a stale key; remove is best-effort.
            let _ = self.protected_pids.remove(pid);
        }

        // Add new, bounded cleanly by the 4096-slot kernel map so a fork storm
        // inside a protected cgroup degrades loudly instead of crashing the agent.
        //
        // Capacity is accounted from the map's real key count, not inferred from
        // an insert error's message or from `want.len()`: a stale key whose removal
        // failed silently still occupies a slot, so `want.len() <= cap` does not
        // prove the map has room. Below capacity any insert error is a real failure
        // and stays fatal; the string match on `E2BIG` is removed for the same
        // reason it was removed from `sync_guarded_inodes`.
        const PROTECTED_PIDS_MAX: usize = 4096;
        let mut live_at_start = self.protected_pids.keys().count();
        let mut added = 0usize;
        let mut overflow = 0usize;
        for pid in want.difference(&have) {
            if live_at_start >= PROTECTED_PIDS_MAX {
                overflow += 1;
                continue;
            }
            self.protected_pids.insert(*pid, 1u8, 0)?;
            live_at_start += 1;
            added += 1;
        }
        if overflow > 0 {
            log::error!(
                "protect: protected_pids map (capacity {PROTECTED_PIDS_MAX}) dropped {overflow} \
                 PID(s) under cgroup fork pressure; protection is INCOMPLETE"
            );
        }
        Ok(added)
    }

    /// W8-M07: Priority-ordered reconciliation for `protected_pids` (capacity 4096).
    /// Removes stale entries first, then inserts in caller-supplied tier order
    /// (`protect_self` -> anchored targets -> capped tripwires) so spoofable
    /// lower-PID tripwires can never starve critical protected services.
    pub fn sync_protected_prioritized(&mut self, ordered: &[u32]) -> anyhow::Result<usize> {
        const PROTECTED_PIDS_MAX: usize = 4096;
        let want: BTreeSet<u32> = ordered.iter().copied().collect();
        let mut have: BTreeSet<u32> = self.protected_pids.keys().filter_map(|k| k.ok()).collect();
        for pid in have.difference(&want) {
            let _ = self.protected_pids.remove(pid);
        }
        // Same deterministic bound as `sync_protected`: count real slots (a failed
        // stale removal still holds one) and refuse new inserts at the ceiling
        // instead of matching `E2BIG` in an error string. Tier order is preserved:
        // an insert that does not fit is dropped from the tail, which is exactly
        // the spoofable tripwires this ordering exists to sacrifice first.
        let mut live_at_start = self.protected_pids.keys().count();
        let mut added = 0usize;
        let mut overflow = 0usize;
        for &pid in ordered {
            if have.contains(&pid) {
                continue;
            }
            if live_at_start >= PROTECTED_PIDS_MAX {
                overflow += 1;
                continue;
            }
            self.protected_pids.insert(pid, 1u8, 0)?;
            have.insert(pid);
            live_at_start += 1;
            added += 1;
        }
        if overflow > 0 {
            log::error!(
                "protect: protected_pids map (capacity {PROTECTED_PIDS_MAX}) dropped {overflow} \
                 lower-priority PID(s); protect_self and anchored targets were admitted first"
            );
        }
        Ok(added)
    }
}

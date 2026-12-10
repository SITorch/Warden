# WARDEN — RC2 Pre-Freeze Engineering Resolution & ADR

This document records the concrete code fixes, verification tests, and architectural decisions closing the five pre-freeze findings identified on `main = 412ede5`.

## Summary of Dispositions

| # | Area | Disposition | Key Files Modified / Added |
|---|---|---|---|
| 1 | Ransomware engines (`RansomwareBehaviorEngine` & `RansomwareGuard`) | **Fixed + Tested** (canary inode identity + duplicate suppression) | `bpf/warden.bpf.c`, `bpf/warden.bpf.o`, `bpf/.built-from`, `src/events.rs`, `src/detect.rs`, `src/ransomware_defense.rs`, `src/blind_spots.rs`, `DESIGN.md`, `README_TECHNICAL_REFERENCE.md` |
| 2 | Privilege reduction (`CAP_SYS_ADMIN`) | **Documented ADR (Deferred post-RC2)** | `docs/release/WARDEN_FINAL_KNOWN_LIMITATIONS.md`, `docs/release/RC2_PRE_FREEZE_ANALYSIS.md` |
| 3 | Blocking `fsync` on drain thread (`Deliverer` / `Spool`) | **Fixed + Tested (Async Group-Commit; bounded loss under sustained disk backpressure)** | `src/deliver.rs` |
| 4 | Persistence `rename-into` blind spot + entropy privacy gate | **Fixed + Tested (best-effort entropy; live rename-into reports High)** | `bpf/warden.bpf.c`, `src/events.rs`, `src/detect.rs`, `src/blind_spots.rs` |
| 5 | Network (UDP6 / Disarm-Reload) & 7-hook BPF-LSM validation | **Tests + Harness Added** (static LSM check + UDP6 loopback smoke) | `tests/rc2_network_and_lsm_matrix.rs`, `scripts/test-privileged.sh` |

## 1 & 4. Full 4-Level Dentry Ladder for `Kind::File` + Canary Wiring + Entropy Privacy Gate

- **Kernel (`bpf/warden.bpf.c`)**: Extracted a verifier-unrolled `fill_dentry_ladder(e, dentry)` helper (leaf + 3 nearest ancestors in `WARDEN_SVC_SLOT`-byte cells) shared across `warden_on_inode_create`, `warden_on_inode_rename` (`new_dentry`), and `warden_on_inode_unlink` (`dentry`). Rebuilt `bpf/warden.bpf.o` and updated `bpf/.built-from` (`1f6fc86834875152e8c2790b1dd9efc9dfbfdd3e356b79b73e40ea0f3f4a93b0`).
- **Decoder (`src/events.rs`)**: Added `file_path()` for `Kind::File`, reconstructing trailing absolute paths whenever any ancestor cell is populated (including `"/"` for root-level files) while preserving single-slot fallback for legacy synthetic buffers.
- **Canary wiring (`src/detect.rs`, `src/ransomware_defense.rs`)**: `Detector::new` now registers all absolute `canary_paths` into `RansomwareGuard::register_canary_path` in addition to `RansomwareBehaviorEngine` (removing `#[allow(dead_code)]`). Because the rename event names the **destination**, the decoder now surfaces the victim `(s_dev, i_ino)` the kernel stamped into `cap_old`/`cap_new` as `Event::file_inode`; `judge_file` passes it to `observe_file_lifecycle`, so renaming a canary **away** is caught by source inode instead of being missed by a destination-path comparison. A coverage-upgrade merge drops the second copy of a canary/rename-into finding so one operation is one Critical.
- **Entropy privacy guard (`src/detect.rs`, `src/blind_spots.rs`)**: Exported `is_privacy_refused_path()` and enforced it BEFORE `read_bounded_regular_nofollow(..., 4096)` in the Shannon entropy sampling path, preventing reads of `/etc/shadow`, SSH keys, or TLS private keys now that `Kind::File` carries absolute paths. Sampling is **best-effort**: the ring buffer is drained after the syscall, so a rename destination normally exists when it is read, but an immediate re-rename/unlink can still yield `None`.
- **Rename-into matching (`src/blind_spots.rs`)**: replaced the bare `contains()` with component-anchored directory prefixes plus a small suffix set, so a literal `/srv/etc/cron.d/x` no longer aliases `/etc/cron.d/x` while a truncated `.wants`/`crontabs` suffix still matches. The live record has no source path, so the live severity is `High`; the `Critical` staging-origin branch requires a caller that knows the old path.
- **Docs reconciliation**: Updated `DESIGN.md` and `README_TECHNICAL_REFERENCE.md` to describe bounded 4 KiB userspace `shannon_entropy` sampling on `Kind::File` non-unlink events after privacy/persistence gates, and to state that the object is not yet requalified.
- **Tests**: `events::tests::decodes_a_file_rename_and_unlink_with_four_level_path_ladder`, `detect::tests::rc2_multidir_ransomware_fanout_fires_with_full_file_paths`, `detect::tests::rc2_canary_paths_wired_into_both_engine_and_guard`, `detect::tests::rc2_canary_rename_away_matches_the_source_inode`, `detect::tests::rc2_entropy_sampling_refuses_privacy_sensitive_paths`, `detect::tests::rc2_high_entropy_renames_reach_the_behavior_engine`, `detect::tests::rc2_rename_into_persistence_fires_with_full_path_ladder`.

## 2. Privilege Reduction (`CAP_SYS_ADMIN`) — Architectural Decision Record

- **Current state**: `systemd/warden.service` grants `CAP_SYS_ADMIN` because `kprobe`/`tracepoint` attachment invokes `perf_event_open`, which rejects `CAP_BPF + CAP_PERFMON` on hardened distributions where `kernel.perf_event_paranoid > 1` (e.g., Debian 13 `paranoid=3`).
- **Decision for RC2**: Do **not** weaken host `perf_event_paranoid` or ship an unverified partial loader/daemon split in RC2. Keep the explicit limitation documented in `docs/release/WARDEN_FINAL_KNOWN_LIMITATIONS.md` and `src/doctor.rs`.
- **Post-RC2 roadmap**: Evaluate a true privileged loader + pinned-map/fd-passing unprivileged daemon split, or selective `fentry`/`fexit` trampoline migration where kernel BTF coverage permits.

## 3. Non-Blocking Spool Writer & Group-Commit Durability Contract (`src/deliver.rs`)

- **Problem**: Previously, when the main delivery queue filled during an uplink outage, `Deliverer::enqueue` synchronously acquired `Mutex<Spool>` and called `write_all` + `sync_data()` per finding on the ring-buffer drain thread.
- **Fix**: Introduced a dedicated `warden-spool` background thread fed by a bounded `sync_channel` (`queue_max.max(64)`). `Deliverer::enqueue` now hands overflowed findings to `warden-spool` via non-blocking `try_send`. `warden-spool` (and `absorb()`) drain up to `SPOOL_GROUP_COMMIT_MAX = 64` records per batch and persist them via `Spool::append_batch()` using one `write_all` + one `sync_data()` with `set_len(prev_bytes)` torn-write rollback on I/O failure.
- **Durability contract**:
  - **Normal & clean shutdown (`Deliverer::shutdown` / `Drop`)**: `spool_tx` is closed and `warden-spool` is joined before `warden-deliver` stops, guaranteeing zero loss of buffered overflow findings on clean shutdown.
  - **Sudden power loss / `SIGKILL`**: Findings already acknowledged by a completed group-commit batch (`sync_data()`) survive; at most one in-flight uncommited batch in the bounded `warden-spool` channel can be lost on abrupt power loss—an explicit trade-off to protect the kernel ring-buffer drain loop from stalling during uplink outages.
  - **Sustained disk backpressure**: If even the bounded `warden-spool` channel saturates, `enqueue` drops the incoming tail with explicit `spool_failed` / `dropped` counter increments and rate-limited error logs rather than stalling the ring buffer.
- **Scope of the fix**: the blocking `fsync` on the drain thread is gone; this is **not** a zero-loss guarantee. Once the bounded `warden-spool` channel fills under sustained backpressure, the incoming finding is dropped with counters and logs. That is a deliberate bounded-loss trade-off, not the same claim as "no durability loss".
- **Tests**: `deliver::tests::rc2_spool_append_batch_group_commits_and_enforces_cap`, `deliver::tests::rc2_deliverer_overflow_spools_asynchronously_and_flushes_on_shutdown`.

## 5. Network (UDP6, Disarm/Reload) & 7-Hook BPF-LSM Validation

- Added `tests/rc2_network_and_lsm_matrix.rs` verifying:
  - Shipped `bpf/warden.bpf.o` contains all 7 BPF-LSM programs and all IPv6/UDP6/egress/XDP programs.
  - All 7 `AccessHook` variants decode and produce `AccessDenied` findings across both `denied` and `observed` flags.
  - IPv6 `Connect` decoding and safe `enforce -> observe` / egress / XDP disarm defaults.
  - `#[ignore]` privileged live IPv6 UDP loopback datagram smoke test wired into `scripts/test-privileged.sh`.
- **What this is not**: the 7-hook "matrix" is a static ELF parse of the shipped object plus a synthetic userspace decode; it is not a live LSM-enforcement run. The only `#[ignore]` test sends a UDP datagram over `::1` and **does not attach any BPF program**, so on its own it proves the host's IPv6 stack, not Warden's hooks. It is a liveness smoke, not kernel qualification.
- **Re-qualification note**: Because `bpf/warden.bpf.o` changed, run the full multi-kernel VM qualification matrix (including Rocky Linux 10 and Ubuntu 24.04) against the new object hash before freezing RC2. The current object `1f6fc868…` has zero runs; `PRQ_05` is intentionally `NOT_QUALIFIED` until that run happens.
- **Verification hygiene**: edited sources carried `mtime=1980-01-01`, so `cargo` reused stale test binaries and `cargo test` silently listed **zero** `rc2_` tests. Touch the sources (or `cargo clean`) and confirm `cargo test -- --list | grep rc2_` is non-empty before trusting a green run.

//! daemon.rs — WARDEN daemon entry point (library module).
//!
//! M-06: the daemon body lives in the library crate so every module is
//! compiled exactly once for the binary, library, and test targets. The thin
//! `src/main.rs` binary only forwards to [`main`]. Semantics are unchanged
//! from the former root-crate implementation; all module paths resolve
//! through `crate::`.

use crate::*;

use std::collections::HashMap;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Context;

use crate::config::{Config, Mode};
use crate::deliver::Deliverer;
use crate::detect::Detector;
use crate::events::RawEvent;
use crate::loader::Loaded;
use crate::respond::{Action, Responder};

/// How often we re-walk /proc to reconcile the protected-pid set. PIDs churn;
/// this keeps the kernel map honest without a per-event scan.
const PROTECT_REFRESH: Duration = Duration::from_secs(10);

fn monotonic_now_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) } == 0 {
        (ts.tv_sec.max(0) as u64)
            .saturating_mul(1_000_000_000)
            .saturating_add(ts.tv_nsec.max(0) as u64)
    } else {
        0
    }
}

// The volume tick is carried by the loop above, so the cadence the config report
// promises an operator is this period, not `interval_secs`. Live on the
// deployment host: `interval_secs = 5` produced ticks 10.0 s apart. Pinned at
// compile time so a change to the loop period fails the build rather than
// silently invalidating the claim in `net_vol::coverage_line`.
const _: () = assert!(
    PROTECT_REFRESH.as_secs() == crate::config::NET_VOLUME_TICK_GRANULARITY_SECS,
    "PROTECT_REFRESH must equal NET_VOLUME_TICK_GRANULARITY_SECS: the volume tick rides this loop, \
     and the journal line states the deliverable cadence in terms of it"
);

/// Coalescing window for duplicate journal lines (see `FindingLogThrottle`).
const LOG_THROTTLE_WINDOW: Duration = Duration::from_secs(10);

/// epoll_wait slice: short enough that shutdown + refresh + reload stay
/// responsive between events, long enough not to spin.
const POLL_SLICE_MS: i32 = 500;

/// How often the daemon asks the allocator to return free heap pages to the
/// kernel. Bounded data structures (process identities, delivery queues) grow
/// and shrink repeatedly; keeping freed pages resident makes RSS look like a
/// leak even when live memory is flat. Ten seconds matches the existing
/// protection refresh cadence and bounds the heap pages touched by the
/// event-processing churn between trims.
const ALLOCATOR_TRIM_INTERVAL: Duration = Duration::from_secs(10);

/// Pin glibc's allocator thresholds for a long-running daemon.
///
/// glibc raises its dynamic `M_MMAP_THRESHOLD` whenever a large `mmap`-backed
/// block is freed. A large hash table that was `mmap`-backed on first growth
/// can therefore be allocated from the `brk` heap on a later resize and remain
/// resident after it is replaced (the same happens to a drained delivery-queue
/// burst). Pinning the mmap and trim thresholds at their defaults disables that
/// dynamic raise, so large transient allocations are individually unmapped and
/// the heap releases free top pages promptly. The periodic `malloc_trim(0)` in
/// the event loop is a second boundary for multi-threaded arena remnants.
///
/// Returns `false` only if glibc rejects a threshold; allocation remains
/// correct either way, so callers log and continue.
#[cfg(target_env = "gnu")]
fn tune_glibc_allocator() -> bool {
    const THRESHOLD_BYTES: libc::c_int = 128 * 1024;
    unsafe {
        let mmap_ok = libc::mallopt(libc::M_MMAP_THRESHOLD, THRESHOLD_BYTES) != 0;
        let trim_ok = libc::mallopt(libc::M_TRIM_THRESHOLD, THRESHOLD_BYTES) != 0;
        mmap_ok && trim_ok
    }
}

#[cfg(not(target_env = "gnu"))]
fn tune_glibc_allocator() -> bool {
    true
}

#[cfg(target_env = "gnu")]
fn trim_allocator() {
    unsafe {
        let _ = libc::malloc_trim(0);
    }
}

#[cfg(not(target_env = "gnu"))]
fn trim_allocator() {}

pub fn main() -> anyhow::Result<()> {
    let args = Args::parse(std::env::args().skip(1))?;

    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or(if args.debug {
        "debug"
    } else {
        "info"
    }))
    .format_timestamp_millis()
    .init();

    // --broker: privileged eBPF broker. It reads no config file and performs no
    // cloud, event or parser work; its only job is the fixed install/attach
    // manifest over a seqpacket socket, after which it holds the loaded object
    // and serves status/shutdown until the core disconnects.
    if args.broker {
        let socket = args
            .broker_socket
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("--broker needs --broker-socket PATH"))?;
        let core_uid = args
            .broker_core_uid
            .ok_or_else(|| anyhow::anyhow!("--broker needs --broker-core-uid UID"))?;
        let core_gid = args
            .broker_core_gid
            .ok_or_else(|| anyhow::anyhow!("--broker needs --broker-core-gid GID"))?;
        let mode = args.broker_socket_mode.unwrap_or(0o600);
        bump_memlock();
        log::info!(
            "warden broker starting: socket={} peer_uid={core_uid} peer_gid={core_gid} \
             mode={mode:04o} socket_gid={:?}",
            socket.display(),
            args.broker_socket_gid
        );
        return broker::run_broker_with_options(
            socket,
            core_uid,
            core_gid,
            mode,
            args.broker_socket_gid,
        );
    }

    // --priv-broker: optional Phase 1c responder broker. It reads no config,
    // has no network, and only serves fixed pidfd SignalTarget and bounded
    // ReadProcIdentity verbs; the core authenticates it via SO_PEERCRED.
    if args.priv_broker {
        let socket = args
            .priv_socket
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("--priv-broker needs --priv-socket PATH"))?;
        let core_uid = args
            .priv_core_uid
            .ok_or_else(|| anyhow::anyhow!("--priv-broker needs --priv-core-uid UID"))?;
        let core_gid = args
            .priv_core_gid
            .ok_or_else(|| anyhow::anyhow!("--priv-broker needs --priv-core-gid GID"))?;
        let mode = args.priv_socket_mode.unwrap_or(0o600);
        log::info!(
            "warden priv broker starting: socket={} peer_uid={core_uid} peer_gid={core_gid} \
             mode={mode:04o} socket_gid={:?}",
            socket.display(),
            args.priv_socket_gid
        );
        return priv_broker::run_priv_broker_with_options_and_protected(
            socket,
            core_uid,
            core_gid,
            mode,
            args.priv_socket_gid,
            &args.priv_protect_pid,
        );
    }

    // --version answers "which build am I looking at" — a question that has no
    // answer from a file's mtime or a package version alone on this tree. The
    // object digest is the half that identifies what the binary will actually load
    // (see `doctor::report` and §51 of the report), and it is free to print, so it
    // goes here rather than only in `--doctor`. Needs no config file.
    if args.version {
        println!(
            "warden {} — eBPF object {} bytes (fnv-1a {:016x})",
            env!("CARGO_PKG_VERSION"),
            loader::obj_len(),
            loader::obj_fingerprint()
        );
        return Ok(());
    }

    // --health: what a RUNNING agent looks like from outside, read from /proc alone.
    // It is placed before the config load on purpose, for two reasons. First, the
    // question it answers is about the agent's config — the path its own argv names —
    // not about the file this command line points at, so loading ours would be a
    // second narrative (and a failure of our file would hide the answer). Second, it
    // must work on a host whose config is broken: an agent that was started with a
    // file that no longer parses is exactly the case this command exists to notice,
    // and a `--health` that died in `Config::load` would answer a question nobody
    // asked. It loads no kernel object and takes no privilege — see `health`'s module
    // doc for which claims that makes impossible, and the `cannot see/` lines it
    // prints instead of faking them.
    if args.health {
        if args.json {
            // One render pass, two formats: the JSON is parsed from the same
            // rendered lines the text view prints, so they cannot disagree.
            println!(
                "{}",
                serde_json::to_string_pretty(&health::report_json(args.config.as_ref()))?
            );
        } else {
            for line in health::report(args.config.as_ref()) {
                println!("{line}");
            }
        }
        return Ok(());
    }

    // ── M16 configuration engine operations ───────────────────────────────
    // Every branch below prints its answer and returns. They are placed before
    // the daemon's own Config::load because they answer questions *about* that
    // load (generate it, validate it, plan it, migrate it, watch it, restore
    // it) and must remain usable when the deployed file is broken.
    use config_engine::{
        drift_with_config, generate, migrate, plan, profile_docs, rollback, self_test, snapshot,
        validate_file, HostCapabilities, ProfileName,
    };

    if args.profile_list {
        let docs = profile_docs();
        if args.config_json {
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "schema": "warden.profile-catalog.v1",
                    "profiles": docs,
                }))?
            );
        } else {
            for doc in &docs {
                println!("warden: profile: {} — {}", doc.name, doc.summary);
                println!("  enabled: {}", doc.enabled_features.join(", "));
                println!("  disabled: {}", doc.disabled_features.join(", "));
                println!(
                    "  required capabilities: {}",
                    doc.required_capabilities.join(", ")
                );
                println!("  privileges: {}", doc.privilege_requirements);
                println!("  resources: {}", doc.resource_implications);
                println!("  risks: {}", doc.operational_risks);
                println!("  enforcement: {}", doc.enforcement_behavior);
                println!("  degradation: {}", doc.degradation_behavior);
                println!("  use cases: {}", doc.recommended_use_cases);
            }
        }
        return Ok(());
    }

    if let Some(requested) = &args.profile {
        let chosen = ProfileName::parse(requested)?;
        let caps = HostCapabilities::detect();
        if chosen == ProfileName::Custom {
            let path = args.config.as_ref().ok_or_else(|| {
                anyhow::anyhow!(
                    "--profile custom validates an existing file: also pass --config PATH"
                )
            })?;
            let report = validate_file(Some(path), &caps, false);
            if args.config_json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!("warden: custom profile: {}", report.status);
                for d in &report.diagnostics {
                    println!(
                        "  {} {} — {}; fix: {}",
                        d.severity.word(),
                        d.field,
                        d.problem,
                        d.suggested_correction
                    );
                }
            }
            if report.status == "FAIL" {
                anyhow::bail!("custom profile validation failed");
            }
            return Ok(());
        }
        let generated = generate(chosen, &caps)?;
        if args.config_json {
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "schema": "warden.profile.v1",
                    "host_capabilities": caps,
                    "generated": generated,
                }))?
            );
        } else {
            println!("# warden profile: {}", generated.profile.word());
            for note in &generated.capability_notes {
                println!("# {note}");
            }
            println!(
                "# capability summary: {}",
                caps.capabilities
                    .iter()
                    .map(|c| format!("{}={}", c.name, c.state.word()))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            println!(
                "# Save this output to warden.toml, then: warden --check --strict --config PATH"
            );
            print!("{}", generated.toml);
        }
        return Ok(());
    }

    if args.config_validate {
        let caps = HostCapabilities::detect();
        let report = validate_file(args.config.as_deref(), &caps, args.strict);
        if args.config_json {
            println!("{}", serde_json::to_string_pretty(&report)?);
        } else {
            println!("warden: config validation: {}", report.status);
            if let Some(path) = &report.config_path {
                println!("warden: config file: {path}");
            }
            for d in &report.diagnostics {
                println!(
                    "warden: {} {}: {} — security consequence: {}; correction: {}",
                    d.severity.word(),
                    d.field,
                    d.problem,
                    d.security_consequence,
                    d.suggested_correction
                );
            }
            for note in &report.capability_notes {
                println!("warden: note: {note}");
            }
        }
        if report.status == "FAIL" {
            anyhow::bail!("configuration validation failed");
        }
        return Ok(());
    }

    if args.config_plan {
        let caps = HostCapabilities::detect();
        let profile = ProfileName::Custom;
        let cfg = match &args.config {
            Some(p) => {
                Config::load(p).with_context(|| format!("loading config {}", p.display()))?
            }
            None => Config::safe_default(),
        };
        let report = validate_file(args.config.as_deref(), &caps, false);
        let simulation = plan(profile, &cfg, &report, &caps);
        if args.config_json {
            println!("{}", serde_json::to_string_pretty(&simulation)?);
        } else {
            println!("warden: config plan: {}", simulation.status);
            println!("warden: {}", simulation.simulation_notice);
            for section in [
                ("changes", &simulation.changes),
                ("enabled", &simulation.enabled_sensors),
                ("disabled", &simulation.disabled_sensors),
                ("privileges", &simulation.required_privileges),
                ("capabilities", &simulation.required_capabilities),
                ("risks", &simulation.operational_risks),
                ("service", &simulation.service_actions),
                ("policy", &simulation.policy_changes),
            ] {
                println!("warden: plan {}:", section.0);
                for item in section.1 {
                    println!("  - {item}");
                }
            }
        }
        return Ok(());
    }

    if args.config_migrate {
        let path = args
            .config
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("--config-migrate needs --config PATH"))?;
        let report = migrate(
            path,
            args.target_version
                .ok_or_else(|| anyhow::anyhow!("--config-migrate requires target version"))?,
        )?;
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }

    if let Some(path) = &args.config_baseline {
        let config_path = args
            .config
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("--config-baseline needs --config PATH"))?;
        let state = snapshot(config_path)?;
        // W8-M79: Write baseline atomically through `secure_fs` with 0640 max mode.
        let bytes = serde_json::to_vec_pretty(&state)?;
        crate::secure_fs::atomic_write(
            path,
            &bytes,
            0o640,
            crate::secure_fs::TrustPolicy::config(),
        )
        .with_context(|| format!("atomically writing baseline {}", path.display()))?;
        println!(
            "warden: baseline written to {} (schema {})",
            path.display(),
            state.schema
        );
        println!("warden: secret-free: content fingerprint, mode, schema version, host capabilities and service state only");
        return Ok(());
    }

    if let Some(baseline) = &args.config_drift {
        // W8-M79: Honor explicit `--config` when supplied, rejecting mismatched baselines.
        let report = drift_with_config(baseline, args.config.as_deref())?;
        if args.config_json {
            println!("{}", serde_json::to_string_pretty(&report)?);
        } else {
            println!("warden: config drift report: {}", report.config_path);
            for row in &report.rows {
                println!(
                    "warden: {}: {} — desired={}, observed={}",
                    row.status, row.property, row.desired, row.configured_or_observed
                );
            }
            for item in &report.not_measured {
                println!("warden: NOT MEASURED: {item}");
            }
        }
        // RASA-102: Return non-zero exit status on DRIFT (2) or UNKNOWN (3) for CI/automation.
        let has_drift = report.rows.iter().any(|r| r.status == "DRIFT");
        let has_unknown = report.rows.iter().any(|r| r.status == "UNKNOWN");
        if has_drift {
            std::process::exit(2);
        }
        if has_unknown {
            std::process::exit(3);
        }
        return Ok(());
    }

    if args.config_rollback {
        let target = args
            .config
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("--config-rollback needs --config TARGET_PATH"))?;
        let backup = args
            .from
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("--config-rollback requires --from"))?;
        // W8-M82: Validate the backup with `--check --strict` BEFORE overwriting `target`.
        if let Ok(exe) = std::env::current_exe() {
            match std::process::Command::new(&exe)
                .args(["--check", "--strict", "--config"])
                .arg(backup)
                .output()
            {
                Ok(out) if out.status.success() => {}
                Ok(out) => {
                    eprint!("{}", String::from_utf8_lossy(&out.stderr));
                    anyhow::bail!(
                        "pre-rollback strict check failed for backup {}; target {} was not modified",
                        backup.display(),
                        target.display()
                    );
                }
                Err(e) => {
                    anyhow::bail!(
                        "pre-rollback strict check could not run ({e}); target not modified"
                    );
                }
            }
        }
        let result = rollback(target, backup)?;
        // W8-M82: Verify `target` with `--check --strict` BEFORE emitting `"status": "PASS"`.
        // If verification fails, restore `safety_backup` so `target` is never left broken.
        match std::env::current_exe() {
            Ok(exe) => {
                let check = std::process::Command::new(exe)
                    .args(["--check", "--strict", "--config"])
                    .arg(target)
                    .output();
                match check {
                    Ok(out) if out.status.success() => {
                        println!("{}", serde_json::to_string_pretty(&result)?);
                        println!(
                            "warden: post-rollback health check: PASS (warden --check --strict)"
                        );
                    }
                    Ok(out) => {
                        if let Some(safety_str) =
                            result.get("safety_backup").and_then(|v| v.as_str())
                        {
                            let safety_path = std::path::Path::new(safety_str);
                            if let Ok(mut f) = crate::secure_fs::open_trusted_read(
                                safety_path,
                                crate::secure_fs::TrustPolicy::config(),
                            ) {
                                use std::io::Read;
                                // R37-T3-04: Bound safety-backup read to MAX_CONFIG_BYTES and
                                // avoid following symlinks when deriving restore_mode.
                                const MAX_ROLLBACK_BYTES: u64 = 1024 * 1024;
                                let mut buf = Vec::new();
                                let read_ok = (&mut f)
                                    .take(MAX_ROLLBACK_BYTES + 1)
                                    .read_to_end(&mut buf)
                                    .is_ok()
                                    && (buf.len() as u64) <= MAX_ROLLBACK_BYTES;
                                if read_ok {
                                    // V9-L03: Preserve existing config mode (e.g. 0o640 root:warden)
                                    // clamped to non-world-accessible bits instead of hardcoding 0o600.
                                    use std::os::unix::fs::MetadataExt;
                                    let restore_mode = std::fs::symlink_metadata(target)
                                        .ok()
                                        .filter(|m| !m.file_type().is_symlink())
                                        .or_else(|| f.metadata().ok())
                                        .map(|m| m.mode() & 0o640)
                                        .filter(|&m| m >= 0o600)
                                        .unwrap_or(0o640);
                                    let _ = crate::secure_fs::atomic_write(
                                        target,
                                        &buf,
                                        restore_mode,
                                        crate::secure_fs::TrustPolicy::config(),
                                    );
                                }
                            }
                        }
                        println!(
                            "warden: post-rollback health check: FAIL (warden --check --strict)"
                        );
                        eprint!("{}", String::from_utf8_lossy(&out.stderr));
                        anyhow::bail!("post-rollback health check failed; previous config restored from safety backup");
                    }
                    Err(e) => {
                        println!("{}", serde_json::to_string_pretty(&result)?);
                        println!("warden: post-rollback health check: UNKNOWN ({e}); run `warden --check --strict --config {}`", target.display());
                    }
                }
            }
            Err(e) => {
                println!("{}", serde_json::to_string_pretty(&result)?);
                println!("warden: post-rollback health check: UNKNOWN ({e})");
            }
        }
        return Ok(());
    }

    if args.self_test {
        let report = self_test(args.config.as_deref());
        if args.config_json {
            println!("{}", serde_json::to_string_pretty(&report)?);
        } else {
            println!("warden: installation self-test (read-only)");
            for check in &report.checks {
                println!(
                    "warden: {}: {} — {}",
                    check.status, check.name, check.detail
                );
            }
        }
        if report.checks.iter().any(|c| c.status == "FAIL") {
            anyhow::bail!("installation self-test reported one or more failures");
        }
        return Ok(());
    }

    let cfg = match &args.config {
        Some(p) => load_startup_config(p)?,
        None => {
            log::warn!("no --config given; using safe observe-only defaults");
            Config::safe_default()
        }
    };
    // W2K-23: whatever the file contains that this binary cannot read must be in the
    // journal, not just in a `--check` the operator may never have run.
    log_unread_keys(&cfg);

    // Operator replay of refused findings. The dead-letter file is 0600 and
    // never silently truncated; the spool append is what makes the next start
    // deliver the original envelope with its original event id. Refuse to run
    // while the service is up — its sender holds the spool file handle and an
    // in-memory image of the file, which an external append would desync.
    if args.replay_quarantine {
        let Some(bridge) = cfg.bridge.as_ref() else {
            println!("warden: no [bridge] configured — there is nothing to replay");
            return Ok(());
        };
        let dead = deliver::quarantine_path(bridge);
        if !dead.exists() {
            println!(
                "warden: no dead-letter file at {} — nothing to replay",
                dead.display()
            );
            return Ok(());
        }
        let systemctl_bin = if std::path::Path::new("/usr/bin/systemctl").is_file() {
            "/usr/bin/systemctl"
        } else {
            "/bin/systemctl"
        };
        if std::process::Command::new(systemctl_bin)
            .args(["is-active", "--quiet", "warden"])
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
        {
            anyhow::bail!(
                "warden is running: stop it first (systemctl stop warden) — the sender holds \
                 the spool open and an external append would desync its in-memory image"
            );
        }
        let outcome =
            deliver::replay_quarantine_with_cap(&bridge.spool_path, &dead, bridge.spool_max_bytes)?;
        println!(
            "warden: replay queued {} finding(s) for delivery on next start; {} pending; \
             archive durability {}; dead-letter file archived with a .replayed.<ts> suffix",
            outcome.replayed,
            outcome.pending,
            if outcome.archive_durable {
                "CONFIRMED"
            } else {
                "UNCONFIRMED"
            }
        );
        return Ok(());
    }

    // --explain: the dry run. It needs the config (that is the whole question) and
    // nothing else: no kernel, no `/proc` of the actor it is asked about, no map,
    // no privilege. The answer comes from the same `Detector::judge` the event loop
    // calls, so this command cannot state a rule the agent does not follow.
    if let Some(kind) = &args.explain {
        let req = explain::Request::parse(kind, &args.event)
            .with_context(|| format!("explaining a {kind} event"))?;
        for line in explain::run(&cfg, &req)? {
            println!("{line}");
        }
        return Ok(());
    }

    // --socket-snapshot: run the pull path once and exit. This exists because the
    // pull path is the only part of Warden that needs no privilege at all — it
    // reads a world-readable file — so it is also the only part whose live
    // behaviour an operator can prove on a host without starting the agent,
    // loading a kernel object, or touching the running service. The report it
    // prints is byte-for-byte what the periodic tick would write to the journal.
    if args.socket_snapshot {
        let policy = &cfg.network_snapshot;
        println!("{}", net_snap::coverage_line(policy));
        if !policy.enabled {
            // Said explicitly, because the alternative is an operator reading a
            // one-off snapshot as evidence about a reconciler that never runs.
            println!("warden: this snapshot was taken on demand; the periodic reconciler is OFF");
        }
        let mut snap = net_snap::Reconciler::new(policy);
        let (report, notes) = snap.tick(policy, Instant::now());
        for note in notes {
            println!("warden: {note}");
        }
        for line in report.lines(policy) {
            println!("warden: {line}");
        }
        return Ok(());
    }

    // W2K-28: the transport gate that a host NAME could walk around. `validate()`
    // refuses cleartext HTTP to a publicly routable IP literal but cannot classify a
    // name without asking DNS, so this asks — once per configured uplink name, on a
    // helper thread with a 2 s deadline — and makes the same refusal about the
    // answer. It sits down here, after --health, --explain and --socket-snapshot have
    // returned, because those three promise to read nothing but the config file and
    // this does reach the resolver. The call is shared by the --check path and the
    // daemon path, so ExecStartPre and the process cannot disagree about whether this
    // uplink is allowed to start.
    let uplink_notes = config::resolve_uplink_names(&cfg, config::lookup_uplink_host)
        .with_context(|| "uplink identity")?;

    // --check: validate config + toolchain wiring and exit, without touching the
    // kernel. Useful in CI and as a systemd ExecStartPre sanity gate.
    // --doctor: everything --check prints, plus the host facts --check will not
    // claim. The split is deliberate: `--check` is safe to run anywhere because it
    // changes nothing — it reads the config file and, for a NAME uplink, one bounded
    // resolver answer (W2K-28) — and the lines it prints therefore hedge about the
    // kernel (`net_vol::coverage_line` says the hooks are "unknown here"). `--doctor`
    // reads /proc and /sys — world-readable files, no bpf() syscall, no load — to
    // answer the part `--check` cannot. The policy lines below are shared verbatim
    // so the two commands can never print different accounts of the same config.
    if args.check || args.doctor {
        println!("warden: config OK (mode={:?})", cfg.mode);
        // W2K-23 first, because it colours everything printed after it: a key Warden
        // never read means the policy below is what the agent RUNS on, which may not
        // be what the operator wrote. The typical live shape is a bridge key landing
        // under [respond] — the deploy script appends its own [bridge] table at the
        // end of the file, so the sample's commented block belongs to the previous
        // section as far as TOML is concerned.
        if !cfg.unread_keys.is_empty() {
            println!(
                "warden: WARNING: {} config key(s) in this file are not read by Warden: {}. \
                 A key that no field of its section declares is dropped in silence — the value \
                 in effect is Warden's default, not the one written. Check the section the key \
                 is really under (a table written by a deploy marker block can leave the \
                 sample's keys orphaned in the section before it).",
                cfg.unread_keys.len(),
                cfg.unread_keys.join(", ")
            );
        }
        // CI / deploy gate: make the same audit fatal. The warning above still
        // prints first so the operator sees the evidence in the log either way.
        if args.strict {
            enforce_strict_config(&cfg)?;
        }
        println!(
            "warden: embedded bpf object present ({} bytes)",
            loader::obj_len()
        );
        // W2K-13: the ring is a map-creation parameter, so `--check` — which never
        // touches the kernel — reports the arithmetic instead: what policy asks
        // for, and what this host's page size would make of it. `validate` has
        // already refused a request the kernel would resize.
        let page = config::page_size();
        println!(
            "warden: events ring: {} KiB requested, {} KiB on this host's {page}-byte pages",
            cfg.runtime.ring_size_kib,
            cfg.runtime.effective_ring_bytes(page) / 1024
        );
        // Phase 9: a declaration about the shipped unit, not a measurement.
        // `validate()` has already refused a value that disagrees with the unit,
        // and `--doctor` below reports the kernel's own cgroup controls instead.
        println!("{}", cfg.resources.check_line());
        // Coverage, from policy alone — the kernel is never touched here. Both
        // network axes judge only inside the app cgroup by default, so an empty
        // `[app].cgroup_contains` means the connect and listen sensors still emit
        // records and the detector still throws them away. "Quiet" and "off" look
        // identical from the journal, which is why the sanity gate has to say which
        // one it is before the service starts.
        let app_named = !cfg.app.cgroup_contains.is_empty();
        let egress_judged = app_named || !cfg.network_rules.app_egress_only;
        let listeners_judged = app_named || !cfg.listen_rules.app_listen_only;
        println!(
            "warden: network coverage: egress={}, listeners={} (app cgroup matchers: {})",
            if egress_judged { "judged" } else { "OFF" },
            if listeners_judged { "judged" } else { "OFF" },
            cfg.app.cgroup_contains.len()
        );
        if !egress_judged || !listeners_judged {
            println!(
                "warden: WARNING: {} judge only the app cgroup and `[app].cgroup_contains` is \
                 empty, so every CONNECT/LISTEN record is dropped after being read. Name the \
                 app cgroup, or set the flag to false to police the whole host.",
                if !egress_judged && !listeners_judged {
                    "[network_rules].app_egress_only and [listen_rules].app_listen_only"
                } else if !egress_judged {
                    "[network_rules].app_egress_only"
                } else {
                    "[listen_rules].app_listen_only"
                }
            );
        }
        // W2K-18: a comm is settable from inside any process with
        // prctl(PR_SET_NAME), so it can no longer authorize an implant-capable eBPF
        // load. What `allow_loader_exes` empty means is that NOTHING on this host is
        // authorized by identity — every load whose executable could be read is a
        // finding, and only the exited-loader case falls back to the name list. An
        // operator who expects a sanctioned tracer must pin its path, so the gate says
        // which side of that line the config is on.
        if cfg.bpf_rules.allow_loader_exes.is_empty() && !cfg.bpf_rules.allow_loaders.is_empty() {
            println!(
                "warden: bpf loader authorization: allow_loader_exes is empty, so no loader is \
                 authorized by executable identity; a readable-exe implant-capable load always \
                 fires, and [bpf_rules].allow_loaders ({:?}) only carries loads whose \
                 /proc/<pid>/exe could not be read (the loader already exited). Pin the \
                 sanctioned paths to authorize by identity.",
                cfg.bpf_rules.allow_loaders
            );
        }
        // W2K-30: the two suppressors that still have a name in the decision. A comm
        // is settable from inside any process with prctl(PR_SET_NAME), so since this
        // stage a name clears a finding only when the executable Warden read is the
        // binary that name belongs to — which leaves exactly one case where these
        // lists carry weight by themselves: `/proc/<pid>/exe` could not be read. Say
        // which lists those are, because an operator leaning on a name is holding a
        // hole open and should know its size.
        if !cfg.cred_rules.expected_privilege_comms.is_empty()
            || !cfg.ptrace_rules.benign_reader_comms.is_empty()
        {
            println!(
                "warden: name-only suppression: [cred_rules].expected_privilege_comms {:?} and \
                 [ptrace_rules].benign_reader_comms {:?} clear a privilege raise or a READ-mode \
                 ptrace only when /proc/<pid>/exe agrees with the name or could not be read; pin \
                 [cred_rules].expected_privilege_exes / [ptrace_rules].benign_reader_exes to \
                 authorize by identity.",
                cfg.cred_rules.expected_privilege_comms, cfg.ptrace_rules.benign_reader_comms
            );
        }
        // The verdict sensor's coverage is not a policy question — it is a property of
        // how clients dial, measured on the deployment kernel. In a 60-second live
        // sample, 116 of 128 stream connects returned -EINPROGRESS: a non-blocking dial
        // still in flight, which has no outcome to report. The other legitimate absence
        // is structural: the verdict probe sits on __inet_stream_connect, so a datagram
        // dial — CONNECT-recorded, since security_socket_connect sees both — never
        // reaches it at all. An operator who then sees fewer verdicts than dials must be
        // able to tell "expected shape" from "sensor lost records", so the gate names the
        // rule before the service starts.
        println!(
            "warden: egress verdicts: emitted only for a TERMINAL stream connect(); a \
             non-blocking dial (what every connect-with-a-timeout client does) has no outcome \
             yet and a datagram dial never reaches the verdict probe, so fewer verdicts than \
             dials is the normal shape, not a lost sensor"
        );
        // The accept sensor's coverage has the same shape: three absences that are
        // properties of the hook, not losses. Measured on the deployment kernel, 157
        // of 4008 inet_accept() returns in sampled production traffic were -EAGAIN —
        // a non-blocking accept with nothing queued, which took no connection and so
        // has no flow to report. A datagram socket has no accept at all, and the
        // record is a transition: it says a flow existed at an instant and names its
        // actor, never how long it lasted or how much it moved. Saying so at the gate
        // is what stops "no flow records" from reading as "no connections".
        println!(
            "warden: inbound flows: emitted only for an accept() that returned 0; an -EAGAIN \
             poll with nothing queued, and any datagram socket (there is no accept on one), \
             produce no record — and a FLOW record covers the moment of acceptance only, \
             never the close, so it cannot report a flow's duration or volume"
        );
        // The other silent posture switch: an empty destination allowlist is the
        // strictest one (any app egress is a finding), which is right for a worker
        // that should never dial out — but an operator who meant "allow the
        // datastores" and left it blank will get a finding per backing-service
        // connection, so name the count rather than let it be discovered by volume.
        if cfg.network_rules.egress_allow.is_empty() && cfg.network_rules.allow_ports.is_empty() {
            println!(
                "warden: egress policy: no `[network_rules].egress_allow` entries and no \
                 `allow_ports`, so any app dial-out{} is a finding",
                if cfg.network_rules.allow_loopback {
                    " outside loopback"
                } else {
                    ", loopback included"
                }
            );
        }
        // The pull path's own coverage line, from policy only — `--check` does not
        // read /proc/net, and does not need to: the fact worth printing before the
        // service starts is that a pull-less Warden cannot see a socket that was
        // already open when it attached. N-03/N-11 in the report.
        println!("{}", net_snap::coverage_line(&cfg.network_snapshot));
        // N-05: the cumulative counters' line, from policy only, and explicitly
        // without hook status. `--check` never touches the kernel, so it cannot
        // know whether `fexit/tcp_cleanup_rbuf` attached — and `coverage_line`
        // says exactly that instead of implying the totals would be kept. Passing
        // `None` is the whole point: a pre-start check that claimed "3 hooks
        // attached" would be a fabricated reading of a map it never opened.
        println!("{}", net_vol::coverage_line(&cfg.net_volume, None));
        // W2K-19: the transport's trusted-path claim, printed from policy. Validating
        // has already refused a publicly routable IP literal unless the operator
        // attested the path, so what remains to say is which side of the line each
        // configured uplink is on. W2K-28 adds the answer for the case that could
        // only be hedged before: a host NAME now gets exactly one lookup above,
        // before this block, and the lines below are what it said — refused if the
        // address is publicly routable, reported with its class if it answered.
        println!("{}", config::uplink_constraint_line(&cfg));
        for note in &uplink_notes {
            println!("{note}");
        }
        // The bridge is validated here too, and not only its URL: `--check` runs
        // as systemd's ExecStartPre, and the point of it is to fail before the
        // service starts rather than after. An unopenable spool is exactly the
        // kind of misconfiguration that would otherwise only be discovered by a
        // finding that could not be stored.
        match cfg.bridge.as_ref() {
            Some(b) => println!("warden: bridge OK — {}", deliver::check(b)?),
            None => println!("warden: bridge not configured (findings go to the journal only)"),
        }
        if args.doctor {
            // Printed after the policy lines because they are the hedged ones: the
            // operator reads "the hooks are unknown here" and then the host answer.
            for line in doctor::report_with_config(&cfg) {
                println!("{line}");
            }
        }
        return Ok(());
    }

    // W2K-28: what the uplink's address actually is, in the journal rather than
    // only in a `--check` the operator may never have run — the same reason
    // W2K-23 logs unread keys here. Empty for an uplink written as an IP literal,
    // which `validate()` already judged without needing a resolver.
    for note in &uplink_notes {
        log::warn!("{note}");
    }

    log::info!(
        "warden starting: mode={:?}, protect_self={}, bridge={}, heartbeat={}",
        cfg.mode,
        cfg.protect.protect_self,
        cfg.bridge.is_some(),
        cfg.heartbeat.is_some(),
    );
    if cfg.mode == Mode::Enforce {
        log::warn!(
            "ENFORCE mode: kill_reverse_shell={}, kill_takedown_attacker={}, kill_privilege_escalation={}, kill_ransomware={}, require_anchored_identity={} ({})",
            cfg.respond.kill_reverse_shell,
            cfg.respond.kill_takedown_attacker,
            cfg.respond.kill_privilege_escalation,
            cfg.respond.kill_ransomware,
            cfg.respond.require_anchored_identity,
            if cfg.respond.require_anchored_identity {
                "a kill whose target the event cannot anchor is WITHHELD"
            } else {
                "W2K-25 opt-in: an unanchored target is still signalled, by choice"
            }
        );
    }
    // Phase 3: state the network policy posture out loud at startup. A deny
    // rule is a decision in this build, not a firewall: the summary says so
    // even when mode=enforce, so no reader can mistake a rule for protection.
    log::info!(
        "{}",
        policy::PolicyPosture::new(cfg.mode, cfg.network_rules.deny_destinations.len()).summary()
    );
    warn_if_peer_instance();

    run(cfg, args).context("warden event loop")
}

/// W2K-43: another Warden already on this host is the one producer of findings
/// that needs no attacker. Both agents enrich their signal/ptrace records from
/// /proc, both protect themselves, so each one's reads arrive at the other as
/// activity at a protected pid — measured on the lab VM at ~166 records/s with
/// 26.5% of the kernel ring dropped. Say it at startup, before the records
/// start arriving, rather than leaving it to be inferred from a flood.
///
/// This only says. Which of the two instances folds, stands down, or is refused
/// is the operator's call, and nothing here changes either agent's policy. The
/// observer's own kind is measured rather than assumed, in
/// [`procscan::peer_warning`]: by the time this runs the ask-and-exit modes have
/// all returned, so it answers `true` here — and it keeps answering correctly
/// for any mode added later that reaches `run()`.
fn warn_if_peer_instance() {
    if let Some(notice) = procscan::peer_warning(&procscan::peer_instances()) {
        log::warn!("{notice}");
    }
}

/// With no app cgroup there is no way to tell "the application" from an admin
/// session, so every app-attributed detector stays silent by design. That is a
/// safe default on a dev box and a blind default on a server: the install looks
/// healthy while shell, egress, privilege-change, listener and file-burst
/// findings can never fire. Say so at startup instead of leaving it to be
/// inferred from an empty sample config.
fn warn_if_no_app_cgroup(cfg: &Config) {
    if cfg.app.cgroup_contains.iter().any(|n| !n.trim().is_empty()) {
        return;
    }
    log::warn!(
        "[app].cgroup_contains is empty — shell-in-app, egress, privilege-change, \
         listener and file-burst findings cannot be attributed to the application and \
         will NOT fire. Active detections are limited to deleted-exe executions, \
         signal/ptrace at protected pids, module/BPF loads, watched mounts, and \
         persistence creation. Set [app].cgroup_contains (e.g. [\"app.service\"]) to \
         enable the app-scoped detectors."
    );
}

/// Translate the daemon's startup policy into the fixed broker attach request.
/// Every target list is copied from the validated config; the broker validates
/// the same bounds again because it never reads the config file.
fn path_spec_string(path: &Path) -> anyhow::Result<String> {
    path.to_str().map(str::to_owned).ok_or_else(|| {
        anyhow::anyhow!(
            "broker attach target is not valid UTF-8: {}",
            path.display()
        )
    })
}

fn broker_attach_spec(cfg: &Config) -> anyhow::Result<broker::AttachSpec> {
    let (egress_cgroup, extra_egress_cgroups, egress_arm) = if cfg.egress.enabled {
        (
            cfg.egress
                .cgroup_path
                .as_deref()
                .map(path_spec_string)
                .transpose()?,
            cfg.egress
                .extra_cgroups
                .iter()
                .map(|p| path_spec_string(p))
                .collect::<anyhow::Result<Vec<_>>>()?,
            cfg.egress.arm,
        )
    } else {
        (None, Vec::new(), false)
    };
    let wire_tap_cgroups = if cfg.dpi.in_kernel_tap {
        cfg.dpi
            .tap_cgroups
            .iter()
            .map(|p| path_spec_string(p))
            .collect::<anyhow::Result<Vec<_>>>()?
    } else {
        Vec::new()
    };
    let (xdp_interfaces, xdp_offload, xdp_allow_generic_fallback) = if cfg.xdp.enabled {
        (
            cfg.xdp.interfaces.clone(),
            matches!(cfg.xdp.attach_mode, crate::xdp::XdpAttachModePref::Offload),
            cfg.xdp.allow_generic_fallback,
        )
    } else {
        (Vec::new(), false, false)
    };
    let spec = broker::AttachSpec {
        ring_bytes: cfg.runtime.ring_bytes(),
        egress_cgroup,
        extra_egress_cgroups,
        egress_arm,
        wire_tap_cgroups,
        xdp_interfaces,
        xdp_offload,
        xdp_allow_generic_fallback,
    };
    spec.validate()
        .map_err(|e| anyhow::anyhow!("invalid broker attach request: {e}"))?;
    Ok(spec)
}

fn run(cfg: Config, args: Args) -> anyhow::Result<()> {
    // Fix allocator thresholds before worker threads and large tables exist;
    // otherwise glibc's dynamic mmap-threshold adjustment can keep freed
    // process-identity tables and delivery bursts in the heap for the life of
    // the daemon.
    if !tune_glibc_allocator() {
        log::warn!(
            "allocator: glibc rejected mmap/trim threshold pinning; relying on periodic malloc_trim"
        );
    }

    // Raise the memlock rlimit — older kernels charge BPF maps against it.
    bump_memlock();

    // Signals: SIGTERM/SIGINT → shutdown; SIGHUP → policy reload.
    let shutdown = Arc::new(AtomicBool::new(false));
    let reload = Arc::new(AtomicBool::new(false));
    signal_hook::flag::register(signal_hook::consts::SIGTERM, shutdown.clone())?;
    signal_hook::flag::register(signal_hook::consts::SIGINT, shutdown.clone())?;
    signal_hook::flag::register(signal_hook::consts::SIGHUP, reload.clone())?;

    // Load + attach the kernel sensors. The ring's capacity is a map-creation
    // parameter, so policy has exactly one moment to name it: here.
    let egress_attach = cfg
        .egress
        .cgroup_path
        .as_deref()
        .filter(|_| cfg.egress.enabled)
        .map(|p| (p, cfg.egress.extra_cgroups.as_slice(), cfg.egress.arm));
    let wire_tap_attach = cfg
        .dpi
        .in_kernel_tap
        .then_some(cfg.dpi.tap_cgroups.as_slice());
    let xdp_attach = cfg.xdp.enabled.then_some((
        cfg.xdp.interfaces.as_slice(),
        cfg.xdp.attach_mode,
        cfg.xdp.allow_generic_fallback,
    ));
    let broker_attached = args.broker_socket.is_some();
    let mut loaded = match args.broker_socket.as_ref() {
        Some(socket) => {
            let spec = broker_attach_spec(&cfg)?;
            let expected_uid = args.broker_uid.unwrap_or(0);
            let expected_gid = args.broker_gid.unwrap_or(0);
            log::info!(
                "attaching eBPF sensors through broker {} (expected peer uid={expected_uid} gid={expected_gid})",
                socket.display()
            );
            broker::attach_via_broker(socket, expected_uid, expected_gid, spec)
                .context("attaching eBPF sensors through broker")?
        }
        None => Loaded::attach_v4(
            cfg.runtime.ring_bytes(),
            egress_attach,
            wire_tap_attach,
            xdp_attach,
        )
        .context("attaching eBPF sensors")?,
    };
    // Capability hygiene: CAP_SYS_ADMIN, CAP_PERFMON and CAP_NET_ADMIN are
    // setup-only. Drop them (and the ambient set) now, before any untrusted
    // input is processed or a worker thread exists, and fail closed if the
    // kernel state cannot be verified. See src/privilege.rs. In broker mode the
    // core should never have received them at all; this is a verified no-op
    // that still clears ambient bits and fails closed if it cannot prove that.
    let priv_broker_configured = args.priv_socket.is_some();
    // The same broker choice selects how enrichment and protection resolution
    // read process identity: direct `/proc` when no broker is configured, or
    // bounded `ReadProcIdentity` requests when `--priv-socket` is set (the core
    // has just dropped CAP_SYS_PTRACE in that mode and must not read cross-user
    // exe/cgroup metadata locally).
    let priv_proc_reader = match args.priv_socket.as_ref() {
        Some(socket) => proc_reader::ProcReader::with_broker(priv_broker::PrivBrokerClient::new(
            socket.clone(),
            args.priv_uid.unwrap_or(0),
            args.priv_gid.unwrap_or(0),
        )),
        None => proc_reader::ProcReader::local(),
    };
    let privilege_report = if priv_broker_configured {
        privilege::drop_capabilities_for_priv_broker()
            .context("dropping setup-only and responder capabilities after sensor attach")?
    } else {
        privilege::drop_setup_capabilities()
            .context("dropping setup-only capabilities after sensor attach")?
    };
    if broker_attached {
        log::info!(
            "privilege: core attached through broker; {}",
            privilege_report.summary()
        );
    } else if priv_broker_configured {
        log::info!(
            "privilege: responder and cross-user process metadata delegated to priv broker (CAP_KILL and CAP_SYS_PTRACE dropped from core); {}",
            privilege_report.summary()
        );
    } else {
        log::info!("privilege: {}", privilege_report.summary());
    }
    // RASA-087: Snapshot (dev, ino) of every cgroup directory we attached egress
    // hooks to at startup so SIGHUP detects directory replacement even if the
    // string path stays identical.
    let boot_egress_cgroup_ids: Vec<(std::path::PathBuf, (u64, u64))> = if cfg.egress.enabled {
        use std::os::unix::fs::MetadataExt as _;
        cfg.egress
            .cgroup_path
            .iter()
            .chain(cfg.egress.extra_cgroups.iter())
            .filter_map(|p| {
                let f = loader::open_validated_cgroup(p).ok()?;
                let m = f.metadata().ok()?;
                Some((p.clone(), (m.dev(), m.ino())))
            })
            .collect()
    } else {
        Vec::new()
    };
    // W2K-13: report the capacity the kernel actually built, because every drop
    // number below is a fraction of it. A size that disagrees with policy means
    // the request was rounded — validation is supposed to make that impossible,
    // so it is a warning rather than a footnote.
    match loaded.ring_capacity_bytes {
        Some(actual) if actual != cfg.runtime.ring_bytes() => log::warn!(
            "events ring is {} bytes although [runtime].ring_size_kib = {} asks for {}; the \
             drop counters are measured against the ring the kernel built, not the one \
             policy named.",
            actual,
            cfg.runtime.ring_size_kib,
            cfg.runtime.ring_bytes()
        ),
        Some(actual) => log::info!("events ring buffer: {} KiB", actual / 1024),
        None => log::info!(
            "events ring buffer: {} KiB requested (kernel capacity unreadable)",
            cfg.runtime.ring_bytes() / 1024
        ),
    }
    log::info!("eBPF sensors attached (exec, task_kill, ptrace, connect, connect_result, accept_flow, commit_creds, module_load, inode_rename, inode_unlink, inode_create, socket_listen, bpf, sb_mount)");
    if loaded.lsm_attached {
        log::info!("BPF-LSM enforcing programs attached (file_open, file_permission, mmap_file, file_mprotect, inode_unlink, inode_rename, inode_setattr)");
    } else {
        log::warn!(
            "BPF-LSM enforcing programs NOT attached — running detection-only. \
             The guarded-files policy will be resolved and logged but nothing is \
             denied in-kernel. Enable the `bpf` LSM (add it to the boot `lsm=` list \
             and reboot) to arm enforcement."
        );
    }
    // Per-hook truth, not just one boolean. These lines are DEBUG because the
    // actionable WARN above and the telemetry claim carry the state machine;
    // they exist so an operator can name the exact hook that did not attach.
    for (prog, _) in loader::LSM_PROGRAMS {
        log::debug!("lsm hook {prog}: {}", loaded.lsm_hooks.state(prog).as_str());
    }
    if let Some(reason) = loaded.lsm_hooks.reason() {
        log::debug!("lsm attachment reason: {reason}");
    }
    for slot in [
        "connect_start",
        "connect_result",
        "accept_start",
        "accept_flow",
    ] {
        log::debug!(
            "network probe {slot}: {}",
            loaded.network_hooks.state(slot).as_str()
        );
    }

    // RASA-091: Seed policy state (`volume_emit`, `cred_*_emit`, static egress
    // rules, XDP allow/shun CIDRs, guarded inodes, and protected PIDs) while
    // enforcement ARM gates and event EMIT gates remain `0` (muted/shadow).
    // Arming and unmuting event emission occur right before entering the epoll
    // drain loop, preventing pre-policy ring overflows or unguarded denials.
    let mut volume_emit = cfg.net_volume.enabled;
    let mut cred_state_emit =
        cfg.credential_detection.enabled && cfg.credential_detection.state_emit;
    let mut cred_attempt_emit =
        cfg.credential_detection.enabled && cfg.credential_detection.attempt_emit;
    match loaded.cred_hooks.missing_claim() {
        Some(missing) => log::warn!(
            "credential_detection: set*id attempt coverage DEGRADED ({}/6 probes attached): {}. \
             Verified commit_creds state remains available; no_new_privs is not observable from \
             the available BTF and is never claimed.",
            loaded.cred_hooks.attached_count(),
            missing
        ),
        None => log::info!(
            "credential_detection: all six set*id LSM probes attached; commit_creds state gate={}, \
             attempt gate={}, no_new_privs remains unobservable (no claim made)",
            yes_no(cred_state_emit),
            yes_no(cred_attempt_emit)
        ),
    }
    if !loaded.optional_hook_warnings.is_empty() {
        log::warn!(
            "optional/sensor hooks had {} non-fatal attach degradation(s): {}",
            loaded.optional_hook_warnings.len(),
            loaded.optional_hook_warnings.join("; ")
        );
    }

    if cfg.egress.enabled {
        let installed = loaded.sync_egress_policy(&cfg.egress.deny)?;
        let (lpm4_n, lpm6_n) = loaded.sync_egress_lpm_policy(&cfg.egress.cidr_deny)?;
        log::info!(
            "egress: staged {installed} exact deny rule(s) + {lpm4_n}/{lpm6_n} LPM(v4/v6) rule(s) (pre-arm)"
        );
    }
    if cfg.dpi.in_kernel_tap {
        let wt_state = if loaded.wire_tap_attached {
            "ATTACHED"
        } else if loaded.wire_tap_any_attached {
            "PARTIAL (active hooks will drain)"
        } else {
            "UNATTACHED"
        };
        log::info!(
            "wire_tap: native eBPF metadata capture {wt_state} (dns_pin_deny={}, dns_pin_enforce={})",
            cfg.dpi.dns_pin_deny.len(),
            cfg.dpi.dns_pin_enforce
        );
    }
    let mut xdp_rotator = xdp::CookieSecretRotator::new()?;
    let mut last_xdp_secret_rot = Instant::now();
    #[cfg(feature = "network")]
    let mut net_sketch = net_sketch::NetSketchAggregator::new();
    let mut sock_lifecycle = blind_spots::SocketLifecycleTracker::new();
    let mut flow_reassembler = blind_spots::FlowReassembler::new();
    let mut behav_edns = blind_spots::BehavioralEncryptedDnsDetector::new();
    if cfg.xdp.enabled {
        let infra_ips = extract_infra_ips(&cfg);
        let (allow4, allow6) = loaded.sync_xdp_allow(&cfg.xdp.allow_cidrs, &infra_ips)?;
        loaded.sync_xdp_shun_static(&cfg.xdp.shun_cidrs)?;
        let xdp_cfg_val = xdp_rotator.current_cfg(
            cfg.xdp.per_ip_pps,
            cfg.xdp.per_ip_burst,
            cfg.xdp.synproxy_strict_ack,
        );
        loaded.push_xdp_policy_cfg(xdp_cfg_val)?;
        log::info!(
            "xdp: staged allow(v4={allow4},v6={allow6}) static_shun={} (pre-arm)",
            cfg.xdp.shun_cidrs.len()
        );
    } else {
        loaded.set_xdp_synproxy_arm(false)?;
        loaded.set_xdp_mode(xdp::XdpMode::Disabled)?;
    }

    // Resolve the guarded-files policy to (dev, ino) → guard policy and push it
    // into the kernel map BEFORE `set_enforce_arm` is enabled.
    let mut guarded = guard::resolve_with(&cfg.enforce.guarded_files, &cfg.sensitive_files.files);
    // W8-HI-10: Enroll absolute canary/watch paths into kernel `WARDEN_INTENT_WRITE`
    // observation so in-place writes without unlink/rename still trigger alerts.
    guard::enroll_canary_observe_inodes(&mut guarded, &cfg.file_rules.watch_names);
    guard::enroll_self_cgroup_control_guards(&mut guarded);
    let observed_inodes = guarded.values().filter(|p| p.observe_intents != 0).count();
    let tracked_guard_paths = configured_guard_paths(&cfg);
    let g = loaded.sync_guarded_inodes(&guarded, &tracked_guard_paths)?;
    let startup_storage_sync_ok = match loaded.sync_guarded_storage_paths(
        &cfg.enforce.guarded_files,
        &cfg.sensitive_files.files,
        &guarded,
    ) {
        Ok(()) => true,
        Err(e) => {
            log::error!(
                "startup sync_guarded_storage_paths failed (degraded; skipping enforce_arm): {e}"
            );
            false
        }
    };
    if loaded.lsm_attached {
        log::info!(
            "enforce: staged {} guarded inode(s) ({} sensitive observe-only); arm pending post-hydration ({})",
            g,
            observed_inodes,
            if cfg.enforce.arm {
                "ARMED — denials return -EPERM"
            } else {
                "SHADOW — would-denies logged, allowed through"
            }
        );
    } else if !cfg.sensitive_files.files.is_empty() {
        log::warn!(
            "credential_detection: {} sensitive file(s) configured but BPF-LSM is not attached; \
             no inode observation will occur until the `bpf` LSM is active",
            cfg.sensitive_files.files.len()
        );
    }

    let resolution = procscan::resolve_protected_with(&priv_proc_reader, &cfg.protect);
    let n = loaded.sync_protected_prioritized(&resolution.prioritized_pids(4096))?;
    let kernel_identity = resolution.kernel_identity();
    log_protect_policy(&cfg.protect, &resolution);
    log::info!(
        "protecting {} immune pid(s), {} tripwire-only pid(s) ({} pushed to kernel)",
        resolution.protected.len(),
        resolution.tripwire_only_pids().len(),
        n
    );
    let mut protected = resolution.protected;
    // Seed the "already reported" marker so the first refresh tick does not
    // repeat what startup just said.
    let mut last_unmatched = resolution.unmatched_targets;

    // Heartbeat (off-box dead-man's-switch).
    let host = cfg
        .bridge
        .as_ref()
        .map(|b| b.host.clone())
        .unwrap_or_else(config::hostname);
    // W8-M35: Couple dead-man's-switch heartbeat to main event-loop liveness.
    let main_loop_liveness = Arc::new(std::sync::atomic::AtomicU64::new(
        heartbeat::monotonic_now_ns(),
    ));
    let mut hb = heartbeat::spawn_with_liveness(
        cfg.heartbeat.clone(),
        host,
        Some(Arc::clone(&main_loop_liveness)),
    )?;
    if hb.is_some() {
        log::info!("heartbeat thread running (coupled to main event-loop liveness)");
    }

    // Delivery to WardenCloud (optional). A bad URL — or an unopenable spool — is
    // fatal here, not silently per-event: this process is the only place a
    // finding exists, and a bridge that cannot keep one should not come up
    // looking healthy. `Deliverer` owns the queue, the retry loop and the
    // on-disk spool, so the drain loop below never touches the network (W-05,
    // W-R6). On the healthy path `enqueue` is a bounded, non-blocking send; when
    // the queue is full it fsyncs the record to the spool on this thread, so a
    // long outage with a full queue can delay the drain loop by disk latency.
    let mut deliverer = match cfg.bridge.clone() {
        Some(b) => Some(Deliverer::start(b).context("starting WardenCloud bridge delivery")?),
        None => None,
    };
    if !loaded.optional_hook_warnings.is_empty() {
        let degraded_finding = detect::Finding {
            source_ts_ns: monotonic_now_ns(),
            event_type: detect::FindingType::SelfDegraded,
            severity: detect::Severity::Medium,
            summary: format!(
                "optional BPF hooks unavailable at startup ({}): {}",
                loaded.optional_hook_warnings.len(),
                loaded.optional_hook_warnings.join("; ")
            ),
            detail: serde_json::json!({
                "reason": "optional_hook_degraded",
                "warnings": &loaded.optional_hook_warnings,
            }),
            process: detect::ProcessInfo {
                pid: std::process::id(),
                ppid: 0,
                uid: 0,
                comm: "warden".into(),
                exe: std::env::current_exe()
                    .ok()
                    .map(|p| p.to_string_lossy().into_owned()),
                cmdline: None,
                cgroup: None,
                starttime: events::starttime_of(std::process::id()),
            },
            target_pid: None,
            wants_kill: false,
        };
        if let Some(d) = deliverer.as_ref() {
            d.enqueue(&degraded_finding, respond::Action::Observed);
        }
    }
    // RC7-243: Verify and hydrate persisted cloud state synchronously BEFORE
    // spawning `cloud_sync` or `posture_worker` so corrupt state files cannot
    // race daemon startup hydration vs. background state quarantining.
    #[cfg(feature = "enterprise")]
    let (preloaded_cloud_bundle, preloaded_cloud_shun) = if cfg.cloud_control.enabled {
        let wall_now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        cloud_sync::hydrate_active_cloud_state_from_disk(&cfg.cloud_control, wall_now_secs)
    } else {
        (None, None)
    };

    #[cfg(feature = "enterprise")]
    let mut cloud_control_handle = if cfg.cloud_control.enabled {
        match cfg.bridge.as_ref() {
            Some(b) => match cloud_sync::spawn(&cfg.cloud_control, b) {
                Ok(h) => {
                    log::info!(
                        "cloud_control: polling WardenCloud every {}s (bundles={}, remote_cmds={})",
                        cfg.cloud_control.poll_interval_secs,
                        cfg.cloud_control.apply_signed_bundles,
                        cfg.cloud_control.allow_remote_commands
                    );
                    Some(h)
                }
                Err(e) => {
                    log::error!("cloud_control: startup failed: {e}");
                    None
                }
            },
            None => None,
        }
    } else {
        None
    };
    #[cfg(not(feature = "enterprise"))]
    if cfg.cloud_control.enabled {
        log::warn!(
            "cloud_control.enabled = true in config, but this binary was compiled with profile '{}' (without `enterprise` feature); cloud control plane disabled",
            crate::BUILD_PROFILE
        );
    }
    let mut cloud_emergency_disarmed = false;

    let hostname = std::fs::read_to_string("/etc/hostname")
        .map(|h| h.trim().to_string())
        .unwrap_or_else(|_| "warden-host".to_string());

    #[cfg(feature = "enterprise")]
    let mut posture_worker = match cloud_control_handle.as_ref() {
        Some(cc) if cfg.cloud_control.posture_enabled => {
            let cloud_sd = cloud_control_state_dir(&cfg);
            let node_id = cfg
                .cloud_control
                .node_id
                .clone()
                .unwrap_or_else(|| hostname.clone());
            Some(spawn_posture_worker(
                node_id,
                hostname.clone(),
                cfg.cloud_control.posture_interval_secs.max(30),
                cfg.cloud_control.posture_full_resync_secs,
                cc.posture_tx.clone(),
                std::sync::Arc::clone(&cc.posture_resync_requested),
                cis_audit::AgentRuntimeContext {
                    enforce_mode: cfg.mode,
                    egress_armed: loaded.egress_runtime().armed,
                    xdp_armed: loaded.xdp_effective(),
                    state_degraded: cloud_sync::is_state_degraded_locked(&cloud_sd),
                    os_hardening: cfg.os_hardening.clone(),
                },
            ))
        }
        _ => None,
    };

    let mut detector = Detector::new(cfg.clone());
    detector.set_proc_reader(priv_proc_reader.clone());
    // D3: resume the tamper-evident audit chain from its persisted head instead
    // of restarting at seq 1, which a Cloud verifier correctly reads as a chain
    // reset. The path is derived here, in the daemon, not in `Detector::new`,
    // so tests and library users never write to `/var/lib/warden`.
    let audit_head = cfg
        .cloud_control
        .replay_state_path
        .as_deref()
        .and_then(|p| {
            crate::blind_spots::DurableSpool::<String>::derive_sibling_path(
                Some(p),
                "audit_chain_head.json",
            )
        })
        .or_else(|| {
            Some(std::path::PathBuf::from(
                "/var/lib/warden/audit_chain_head.json",
            ))
        });
    detector.set_audit_chain_state_path(audit_head);
    // D4: teach the detector which addresses its OWN control-plane sockets go
    // to. IP literals are already known from config; resolve only the NAME
    // uplinks, with the same bounded lookup `--check` uses.
    for url in [
        cfg.bridge.as_ref().map(|b| b.url.as_str()),
        cfg.heartbeat.as_ref().map(|h| h.url.as_str()),
    ]
    .into_iter()
    .flatten()
    {
        if let Some(host) = config::url_host(url) {
            if host.parse::<std::net::IpAddr>().is_err() {
                if let Ok(ips) = config::lookup_uplink_host(&host) {
                    detector.seed_own_uplink_ips(ips);
                }
            }
        }
    }

    // W2K-10 / F09: the kernel's protected map is pid-keyed, so the judges need
    // the start times this map was written from — including tripwire-only pids —
    // to tell a takedown from a recycled pid. The responder still receives only
    // `protected`, never this broader table.
    detector.set_protected(kernel_identity);
    #[cfg(feature = "enterprise")]
    let mut siem_exporter = {
        let mut s = siem_export::SiemFileExporter::with_max_bytes(
            cfg.siem_export.enabled,
            cfg.siem_export.format.clone(),
            cfg.siem_export.output_path.clone(),
            cfg.siem_export.prometheus_path.clone(),
            cfg.siem_export.max_bytes,
        );
        s.enable_async_worker();
        s
    };
    if let Some(path) = args.config.as_ref() {
        report_config_integrity(
            path,
            &detector,
            #[cfg(feature = "enterprise")]
            &siem_exporter,
            #[cfg(feature = "enterprise")]
            &hostname,
            &mut deliverer,
        );
    }
    warn_if_no_app_cgroup(&cfg);
    // The pull path. Its state is the previous snapshot plus everything the
    // sensors named, because the report is a comparison of those two and not a
    // dump of /proc.
    let mut snap = net_snap::Reconciler::new(&cfg.network_snapshot);
    // W8-M24: Offload periodic `/proc/net/*` & `/proc/<pid>/fd` snapshot walks to
    // a dedicated background worker thread so the eBPF ring-buffer event loop never stalls.
    let (net_snap_req_tx, net_snap_req_rx) =
        std::sync::mpsc::sync_channel::<(config::NetworkSnapshot, net_snap::Sightings, Instant)>(1);
    let (net_snap_res_tx, net_snap_res_rx) =
        std::sync::mpsc::sync_channel::<(net_snap::Report, Vec<String>, config::NetworkSnapshot)>(
            2,
        );
    {
        let initial_policy = cfg.network_snapshot.clone();
        let _ = std::thread::Builder::new()
            .name("warden-net-snap".to_string())
            .spawn(move || {
                let mut worker_snap = net_snap::Reconciler::new(&initial_policy);
                while let Ok((policy, sightings, now)) = net_snap_req_rx.recv() {
                    worker_snap.merge_sightings(sightings);
                    let (report, notes) = worker_snap.tick(&policy, now);
                    let _ = net_snap_res_tx.try_send((report, notes, policy));
                }
            });
    }
    // One readlink at start-up, not one per accepted flow: FLOW records carry the
    // namespace inode the kernel saw, and this is the only number it can be
    // compared against to say "this accept happened here" vs "…in a namespace
    // whose sockets this process cannot enumerate". `None` if the link is
    // unreadable, and the journal line then declines to classify rather than
    // defaulting to host.
    let own_netns = net_snap::self_netns_ino();
    if cfg.network_snapshot.enabled {
        log::info!(
            "socket snapshot (pull path) ON: every {}s, attribution {} — it sees only Warden's \
             own network namespace, so container sockets are out of scope, and it writes to the \
             journal only.",
            cfg.network_snapshot.interval_secs,
            if cfg.network_snapshot.attribute {
                "on"
            } else {
                "off"
            }
        );
    }
    let mut log_throttle = FindingLogThrottle::new(LOG_THROTTLE_WINDOW);
    // Rebuilt on reload when the mode or the anchoring policy changes — see the
    // SIGHUP block below. The policy is read from config here, not defaulted, so
    // `--check` and the running process cannot disagree about what would be
    // refused (W2K-25).
    let mut responder = Responder::with_action(
        cfg.mode,
        cfg.respond.require_anchored_identity,
        cfg.respond.action,
    );
    if let Some(socket) = args.priv_socket.as_ref() {
        let expected_uid = args.priv_uid.unwrap_or(0);
        let expected_gid = args.priv_gid.unwrap_or(0);
        log::info!(
            "responder: routing anchored signals through priv broker {} (expected peer uid={expected_uid} gid={expected_gid}; no local fallback)",
            socket.display()
        );
        responder = responder.with_priv_broker(priv_broker::PrivBrokerClient::new(
            socket.clone(),
            expected_uid,
            expected_gid,
        ));
    }
    // The cumulative network counters (N-05). Their state is the previous
    // absolute read per cgroup, because the kernel only ever reports totals and
    // the number an operator acts on is the movement between two of them. The
    // first tick lands one full interval after start rather than immediately: at
    // t=0 the map is legitimately empty, and a "0 cgroup(s) tracked" line in the
    // same second as the coverage line would read as a contradiction.
    detector.load_host_provenance_databases();
    let boot_procs = detector.bootstrap_process_identity(monotonic_now_ns());
    // WZ-11: Probe and log truthful runtime enforcement scope & host-firewall coexistence.
    let mut scope_cgroups: Vec<String> = cfg
        .egress
        .cgroup_path
        .iter()
        .chain(cfg.egress.extra_cgroups.iter())
        .map(|p| p.display().to_string())
        .collect();
    scope_cgroups.sort();
    scope_cgroups.dedup();
    let scope_report = coverage_upgrade::probe_enforcement_scope(
        crate::BUILD_PROFILE,
        scope_cgroups,
        cfg.xdp.interfaces.clone(),
    );
    log::info!(
        "enforcement scope (profile={}): host_wide_egress={} egress_cgroups={} xdp_ifaces={} coexisting_firewalls={:?}",
        scope_report.build_profile,
        scope_report.host_wide_egress,
        scope_report.egress_cgroups.len(),
        scope_report.xdp_interfaces.len(),
        scope_report.coexisting_firewalls,
    );
    for w in &scope_report.coexistence_warnings {
        log::warn!("enforcement scope notice: {w}");
    }
    let hw_plan = stage3_hardening::build_host_wide_egress_plan(
        std::path::Path::new("/sys/fs/cgroup"),
        cfg.bridge.as_ref().map(|b| b.url.as_str()),
        &cfg.xdp.allow_cidrs,
    );
    log::info!(
        "host-wide egress planner: cgroup_v2_available={} ready={} mandatory_allow_cidrs={} control_plane_hosts={:?}",
        hw_plan.cgroup_v2_available,
        hw_plan.host_wide_ready,
        hw_plan.mandatory_allow_cidrs.len(),
        hw_plan.protected_control_plane_hosts,
    );
    let wall_epoch_now = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    };
    detector.reload_intel_and_rules(&cfg, wall_epoch_now());
    // W8-H19: Apply synchronously pre-hydrated signed cloud policy bundle and
    // non-expired fleet XDP shuns immediately on startup so restarts never
    // wipe active fleet policy while anti-rollback versions are persisted.
    #[cfg(feature = "enterprise")]
    if cfg.cloud_control.enabled {
        let (cached_bundle, cached_shun) = (preloaded_cloud_bundle, preloaded_cloud_shun);
        if let Some(b) = cached_bundle {
            match detector.apply_signed_cloud_bundle(&b.rules_toml, &b.ioc_csv, &b.exceptions_json)
            {
                Ok((r, i, ex)) => {
                    log::info!(
                        "cloud_control: hydrated cached signed bundle {} v{} on startup (rules={}, iocs={}, exceptions={})",
                        b.bundle_id, b.version, r, i, ex
                    );
                }
                Err(e) => {
                    log::error!(
                        "cloud_control: failed to apply hydrated cached bundle {}: {e}",
                        b.bundle_id
                    );
                }
            }
        }
        if let Some(delta) = cached_shun {
            // V9-M02: Require effective XDP attachment before applying cached shuns.
            if cfg.xdp.enabled && loaded.xdp_effective() && !cloud_emergency_disarmed {
                let now_ns = monotonic_now_ns();
                let mut applied = 0usize;
                for (cidr, ttl_secs, _reason) in &delta.entries {
                    let exp_ns = now_ns.saturating_add(ttl_secs.saturating_mul(1_000_000_000));
                    if loaded
                        .xdp_upsert_shun_cidr(*cidr, exp_ns, xdp::SHUN_REASON_AUTO)
                        .is_ok()
                    {
                        applied += 1;
                    }
                }
                log::info!(
                    "cloud_control: hydrated cached signed shun-delta {} v{} on startup ({applied}/{} active CIDRs)",
                    delta.id,
                    delta.version,
                    delta.entries.len()
                );
            }
        }
    }

    let dpi_tap =
        cfg.dpi.socket_path.as_deref().and_then(
            |sock_path| match dpi_meta::DpiUnixSocketTap::bind(std::path::Path::new(sock_path)) {
                Ok(tap) => {
                    log::info!("dpi: listening for bounded wire headers on {sock_path}");
                    Some(tap)
                }
                Err(e) => {
                    log::warn!("dpi: failed to bind unix tap {sock_path}: {e}");
                    None
                }
            },
        );
    let mut last_dpi_unauth_drops = 0u64;
    let mut last_dpi_malformed_drops = 0u64;
    log::info!("process_identity: bootstrapped {boot_procs} pre-existing process(es) from /proc");
    let mut kernel_monitor = kernel_integrity::KernelIntegrityMonitor::new();
    if !kernel_monitor.capture_live_baseline() {
        if let Some(ref d) = deliverer {
            let f = detect::Finding {
                source_ts_ns: monotonic_now_ns(),
                event_type: detect::FindingType::SelfDegraded,
                severity: detect::Severity::High,
                summary: "kernel integrity startup baseline incomplete; missing domains will backfill on subsequent polls".to_string(),
                detail: serde_json::json!({
                    "reason": "kernel_integrity_startup_baseline_incomplete",
                }),
                process: detector.resolve_process_for_pid(std::process::id()),
                target_pid: None,
                wants_kill: false,
            };
            let _ = d.enqueue(&f, respond::Action::Observed);
        }
    }
    let mut os_hardening_monitor = os_hardening::OsHardeningMonitor::new();
    #[cfg(feature = "network")]
    let mut socket_cov_monitor = {
        let mut m = socket_coverage::SocketCoverageMonitor::new();
        m.capture_live_baseline();
        m
    };
    let mut provenance_monitor = binary_provenance::BinaryProvenanceEngine::with_host_databases();
    provenance_monitor.capture_suid_cap_baseline();
    let mut volume_sampler = net_vol::VolumeSampler::default();
    let initial_q_mode = if cfg.mode == Mode::Enforce
        && loaded.egress_runtime().enabled
        && loaded.egress_runtime().armed
    {
        quarantine::QuarantineMode::Armed
    } else {
        quarantine::QuarantineMode::Shadow
    };
    let mut quarantine_ctrl = quarantine::QuarantineController::new(initial_q_mode);
    // WRD-02: Seed static egress_policy keys so dynamic quarantine never overwrites
    // or deletes static DENY rules on TTL expiry or disarm.
    // W8-H05: Export only enforcing static DENY keys (rule.deny == 1), excluding
    // non-enforcing port=0 lookup hints (rule.deny == 2 = WARDEN_EGRESS_HINT_PORT_DENY).
    if let Ok(static_map) = egress::EgressPolicy::plan(&cfg.egress.deny, 1) {
        quarantine_ctrl.set_static_keys(
            static_map
                .into_iter()
                .filter(|(_, rule)| rule.deny == 1)
                .map(|(k, _)| k),
        );
    }
    let mut dns_pin_engine = wire_tap::DnsPinnedPolicyEngine::new(
        cfg.dpi.dns_pin_deny.clone(),
        cfg.dpi.dns_pin_allow.clone(),
        cfg.dpi.dns_pin_enforce,
    );
    let mut tcp_dns_assembler = wire_tap::TcpDnsStreamAssembler::new();
    let mut tcp_dns_dpi_assembler = wire_tap::TcpDnsStreamAssembler::new();
    dns_pin_engine.load_trusted_resolvers(&cfg.dpi.dns_trusted_resolvers);
    // W8-M13 / V9-M08: Protect all resolved infrastructure IPs (bridge/cloud-control,
    // heartbeat, /etc/resolv.conf, and dns_trusted_resolvers) from quarantine and
    // DNS-pin self-lockout (passing resolved IPs rather than raw hostnames).
    for infra_ip in extract_infra_ips(&cfg) {
        let ip_s = infra_ip.to_string();
        quarantine_ctrl.protect_ip(&ip_s);
        dns_pin_engine.protect_ip(&ip_s);
    }
    #[cfg(feature = "enterprise")]
    let cloud_state_dir = cfg
        .cloud_control
        .replay_state_path
        .as_deref()
        .and_then(|p| p.parent())
        .filter(|d| !d.as_os_str().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/var/lib/warden"));
    #[cfg(feature = "enterprise")]
    let mut containment_ctrl =
        containment::ContainmentController::with_state_dir(Some(&cloud_state_dir));
    #[cfg(feature = "enterprise")]
    let mut boot_contained = false;
    #[cfg(not(feature = "enterprise"))]
    let boot_contained = false;
    #[cfg(feature = "enterprise")]
    if containment_ctrl.is_contained() && !cloud_emergency_disarmed {
        let now_u = wall_epoch_now() as i64;
        if !containment_ctrl.reconcile_auto_lift(&mut loaded, now_u) {
            if let Some(active_st) = containment_ctrl.active_state().cloned() {
                let remaining_secs = active_st
                    .auto_lift_at_unix
                    .map(|exp| exp.saturating_sub(now_u).max(1) as u64)
                    .unwrap_or(0);
                let lifeline =
                    build_containment_lifeline(detector.config(), &active_st.lifeline_cidrs);
                match containment_ctrl.engage_loaded(
                    &mut loaded,
                    &lifeline,
                    &active_st.command_id,
                    &active_st.reason,
                    now_u,
                    monotonic_now_ns(),
                    remaining_secs,
                ) {
                    Ok(rep) => {
                        // R46-T3-01: Only set boot_contained when re-hydration
                        // actually applied to the kernel; otherwise fall back to
                        // baseline egress/XDP/quarantine arming.
                        boot_contained = true;
                        log::warn!(
                            "containment: re-hydrated host isolation across startup (reason={}, egress={}, xdp={})",
                            active_st.reason, rep.egress_armed, rep.xdp_armed
                        );
                    }
                    Err(e) => log::error!(
                        "endpoint:self_degraded: containment startup re-hydration failed ({e}); applying baseline egress/XDP/quarantine arming"
                    ),
                }
            }
        }
    }

    // RASA-091 / R46-T1-01: Arm LSM, egress, and XDP ONLY AFTER static maps,
    // guarded inodes, guarded_inode_storage, protected PIDs, cached cloud
    // bundles/shuns, and host containment are completely populated.
    loaded.set_enforce_arm(cfg.enforce.arm && startup_storage_sync_ok)?;
    if cfg.egress.enabled {
        if !boot_contained {
            loaded.set_egress_arm(cfg.egress.arm)?;
            let confirmed = loaded.egress_armed()?;
            loaded.egress_runtime.armed = confirmed;
            if confirmed != cfg.egress.arm {
                log::warn!(
                    "egress arm read back {} after writing {}; the kernel's value is authoritative",
                    confirmed,
                    cfg.egress.arm
                );
            }
            loaded.set_egress_pkt_arm(cfg.egress.pkt_arm)?;
            let pkt_confirmed = loaded.egress_pkt_armed()?;
            loaded.egress_runtime.pkt_armed = pkt_confirmed;
            if pkt_confirmed != cfg.egress.pkt_arm {
                log::warn!(
                    "egress pkt_arm read back {} after writing {}; the kernel's value is authoritative",
                    pkt_confirmed,
                    cfg.egress.pkt_arm
                );
            }
        }
        log::info!("{}", loaded.egress_runtime().summary());
    }
    let egress_startup_preflight = loaded.egress_runtime().preflight();
    // Phase 7: hand the judge kernel-verified capability facts AFTER arming.
    detector.set_egress_preflight(cfg.egress.enabled.then_some(egress_startup_preflight));
    log::info!(
        "{}",
        policy::PolicyPosture::with_preflight(
            cfg.mode,
            cfg.egress.deny.len() + cfg.egress.cidr_deny.len(),
            egress_startup_preflight,
        )
        .summary()
    );
    log::debug!(
        "egress policy generation at startup: exact={}, lpm={}",
        loaded.egress_runtime().policy().generation(),
        loaded.egress_runtime().lpm_policy().generation,
    );
    if cfg.xdp.enabled && !boot_contained {
        let is_contained_boot = {
            #[cfg(feature = "enterprise")]
            {
                containment_ctrl.is_contained()
            }
            #[cfg(not(feature = "enterprise"))]
            {
                false
            }
        };
        let synproxy_arm =
            sync_xdp_synproxy_arm(&mut loaded, &cfg, is_contained_boot, false, cfg.xdp.mode)?;
        loaded.set_xdp_mode(cfg.xdp.mode)?;
        let attached_summary: Vec<String> = loaded
            .xdp_attached
            .iter()
            .map(|(ifn, kind)| format!("{ifn}={kind}"))
            .collect();
        log::info!(
            "xdp: {} mode={} synproxy={} strict_ack={} rate_pps={} burst={}",
            attached_summary.join(","),
            cfg.xdp.mode,
            synproxy_arm,
            cfg.xdp.synproxy_strict_ack,
            cfg.xdp.per_ip_pps,
            cfg.xdp.per_ip_burst
        );
    }
    if !boot_contained
        && cfg.mode == Mode::Enforce
        && loaded.egress_runtime().enabled
        && loaded.egress_runtime().armed
    {
        quarantine_ctrl.set_mode(quarantine::QuarantineMode::Armed);
    }

    let mut last_volume = Instant::now();
    // Said once here, and again by `--check`, because the six fexit programs may
    // have attached only partially and a half-counted total is not a measurement.
    log::info!(
        "{}",
        net_vol::coverage_line(&cfg.net_volume, Some(&loaded.volume_hooks))
    );

    // epoll on both the main event ring buffer and the isolated Phase 2 wire_meta_ring.
    let epfd = Epoll::new()?;
    epfd.add(loaded.events.as_raw_fd())?;
    if loaded.wire_tap_any_attached {
        epfd.add(loaded.wire_meta_ring.as_raw_fd())?;
    }

    // RASA-091: Unmute ringbuf/wire-tap telemetry emission gates ONLY AFTER epoll
    // is registered and ready to drain.
    loaded.set_exec_emit(true)?;
    loaded.set_connect_emit(true)?;
    loaded.set_connect_result_emit(true)?;
    loaded.set_flow_emit(true)?;
    loaded.set_net_volume_emit(cfg.net_volume.enabled)?;
    loaded.set_module_emit(true)?;
    loaded.set_file_emit(true)?;
    loaded.set_service_emit(true)?;
    loaded.set_listen_emit(true)?;
    loaded.set_bpf_emit(true)?;
    loaded.set_mount_emit(true)?;
    loaded.set_access_emit(true)?;
    loaded.set_cred_state_emit(cred_state_emit)?;
    loaded.set_cred_attempt_emit(cred_attempt_emit)?;
    loaded.set_wire_tap_emit(cfg.dpi.in_kernel_tap && loaded.wire_tap_any_attached)?;

    let mut last_refresh = Instant::now();
    let mut last_guard_event_refresh = Instant::now() - Duration::from_secs(1);
    let mut pending_guard_refresh_path: Option<String> = None;
    let mut stats = Stats::default();
    // W-02 sampling state. The kernel's drop counter is monotonic, so the report
    // below is built from deltas over one window; seeding both at 0 makes the
    // first tick cover everything since load, which is the honest first reading.
    let mut last_drops = 0u64;
    let mut last_received = 0u64;
    // Phase 3: decode failures are counted as a delta for the same reason —
    // a lifetime total turned into "3 rejected events every tick" would be a
    // false statement about the current window.
    let mut last_undecodable = 0u64;
    // Phase 4: incomplete `/proc` attributions are cumulative too. The tick
    // reports the delta so a past enrichment failure is not presented as one
    // happening now; the counter itself is always available in-process.
    let mut last_enrichment_failed = 0u64;
    // W-05: the delivery-loss counter is cumulative for the same reason, so the
    // tick reports the delta and the lifetime total separately rather than
    // repeating one cumulative number until it stops meaning anything.
    // Self-observability: the previous delivery snapshot, so a self-finding
    // reports what CHANGED rather than a cumulative total every tick.
    let mut last_delivery: Option<deliver::DeliveryStats> = None;
    let mut last_suppressed = 0u64;

    if let Some(posture) = poll_os_hardening_posture(
        &mut os_hardening_monitor,
        &detector.config().os_hardening,
        monotonic_now_ns(),
        &detector,
        &deliverer,
        #[cfg(feature = "enterprise")]
        &siem_exporter,
        #[cfg(feature = "enterprise")]
        &hostname,
        &mut log_throttle,
        &mut stats,
    ) {
        log::info!(
            "os_hardening: startup posture {} (report-only attestation)",
            os_hardening::posture_summary(&posture)
        );
    }
    log::info!("entering event loop");
    // Startup is complete: tell systemd PID 1 we are ready. The shipped unit
    // uses Type=notify-reload so reloads signal this process directly rather
    // than spawning an ExecReload helper in the guarded service cgroup.
    crate::systemd_notify::notify_ready();
    // W7-04: Coalescing SIGHUP cooldown (2s) prevents rapid SIGHUP floods from
    // starving the main ringbuf event loop while guaranteeing that any reload
    // arriving during cooldown executes once the window elapses.
    // W8-01: Track Warden's initial cgroup v2 path so any unauthorized cgroup
    // migration is flagged immediately as `endpoint:self_tamper` and re-guarded.
    let mut tracked_self_cgroup: Option<String> = std::fs::read_to_string("/proc/self/cgroup")
        .ok()
        .and_then(|s| guard::parse_proc_cgroup_v2_path(&s));
    const SIGHUP_MIN_INTERVAL: Duration = Duration::from_secs(2);
    let mut last_sighup_reload: Option<Instant> = None;
    let mut deferred_sighup: bool = false;
    let mut suppressed_sighups: u64 = 0;
    let mut broker_loss_reported = false;
    let mut last_allocator_trim = Instant::now();

    main_loop_liveness.store(heartbeat::monotonic_now_ns(), Ordering::Relaxed);
    while !shutdown.load(Ordering::Relaxed) {
        // W8-M35: Record forward progress of the main eBPF event loop.
        main_loop_liveness.store(heartbeat::monotonic_now_ns(), Ordering::Relaxed);
        if last_allocator_trim.elapsed() >= ALLOCATOR_TRIM_INTERVAL {
            trim_allocator();
            last_allocator_trim = Instant::now();
        }
        // Policy reload on SIGHUP (with W7-04 flood rate-limiting & coalescing).
        // BUG-02: NEVER clear `cloud_emergency_disarmed` automatically on SIGHUP;
        // an emergency disarm is a sticky safety latch that must not be silently
        // undone by a routine config reload.
        let sighup_arrived = reload.swap(false, Ordering::Relaxed);
        let run_sighup_reload = if sighup_arrived {
            match last_sighup_reload {
                Some(prev) if prev.elapsed() < SIGHUP_MIN_INTERVAL => {
                    suppressed_sighups = suppressed_sighups.saturating_add(1);
                    if !deferred_sighup {
                        log::warn!(
                            "SIGHUP: rate-limiting rapid reload burst (cooldown {}s); coalescing pending reload",
                            SIGHUP_MIN_INTERVAL.as_secs()
                        );
                    }
                    deferred_sighup = true;
                    false
                }
                _ => {
                    last_sighup_reload = Some(Instant::now());
                    deferred_sighup = false;
                    suppressed_sighups = 0;
                    true
                }
            }
        } else if deferred_sighup
            && last_sighup_reload.is_none_or(|prev| prev.elapsed() >= SIGHUP_MIN_INTERVAL)
        {
            if suppressed_sighups > 1 {
                log::warn!(
                    "SIGHUP: executing coalesced reload after suppressing {} rapid signal(s)",
                    suppressed_sighups
                );
            }
            last_sighup_reload = Some(Instant::now());
            deferred_sighup = false;
            suppressed_sighups = 0;
            true
        } else {
            false
        };
        if run_sighup_reload {
            crate::systemd_notify::notify_reloading(monotonic_now_ns() / 1_000);
            if cloud_emergency_disarmed {
                log::warn!(
                    "SIGHUP: emergency disarm latch is ACTIVE; reloading detection policy only                      while keeping ALL in-kernel enforcement gates disarmed"
                );
            }
            match args.config.as_ref().map(|p| Config::load(p)) {
                Some(Ok(fresh)) => {
                    // W2K-23 on reload too: an edit that introduces an unread key is
                    // exactly the edit whose effect the operator is checking for.
                    log_unread_keys(&fresh);
                    // W-04: read the mode out before `fresh` is moved into the
                    // detector, so the responder below can be rebuilt from it.
                    let fresh_mode = fresh.mode;
                    // Likewise the arm flag: `fresh` is moved into the detector
                    // before the "applied" summary below is logged.
                    let fresh_arm = fresh.enforce.arm;
                    // Phase 7 + Phase 1 V3: capture the egress fields before `fresh` moves.
                    let fresh_egress_enabled = fresh.egress.enabled;
                    let fresh_egress_arm = fresh.egress.arm;
                    let fresh_egress_pkt_arm = fresh.egress.pkt_arm;
                    let fresh_egress_denies = fresh.egress.deny.clone();
                    let fresh_egress_cidr_denies = fresh.egress.cidr_deny.clone();
                    let fresh_egress_cgroup_path = fresh.egress.cgroup_path.clone();
                    let fresh_egress_extra_cgroups = fresh.egress.extra_cgroups.clone();
                    // …and the W2K-13 cache window, for the same reason.
                    let fresh_enrich_cache_ms = fresh.runtime.enrich_cache_ms;
                    // Credential gates are plain map slots, so SIGHUP applies
                    // them completely. Capture before `fresh` is moved below.
                    let fresh_cred_state_emit =
                        fresh.credential_detection.enabled && fresh.credential_detection.state_emit;
                    let fresh_cred_attempt_emit = fresh.credential_detection.enabled
                        && fresh.credential_detection.attempt_emit;
                    // W2K-25: the anchoring policy lives on the responder, which
                    // is rebuilt further down — capture it before `fresh` is
                    // moved into the new Detector.
                    let fresh_require_anchored = fresh.respond.require_anchored_identity;
                    let fresh_respond_action = fresh.respond.action;
                    // W-R7: work out what will NOT take effect while `fresh` is
                    // still borrowed — it is moved into the Detector below. This
                    // is compared against `cfg`, which deliberately keeps holding
                    // the values the running threads were started with, so the
                    // warning repeats on every reload until the restart happens
                    // rather than going quiet after one report.
                    let unapplied = unapplied_reload_changes(&cfg, &fresh);
                    let protect_resolution =
                        procscan::resolve_protected_with(&priv_proc_reader, &fresh.protect);
                    if let Err(e) = loaded
                        .sync_protected_prioritized(&protect_resolution.prioritized_pids(4096))
                    {
                        log::error!("SIGHUP: sync_protected failed: {e}");
                    }
                    let reload_kernel_identity = protect_resolution.kernel_identity();
                    log_protect_policy(&fresh.protect, &protect_resolution);
                    protected = protect_resolution.protected;
                    last_unmatched = protect_resolution.unmatched_targets;
                    // Re-arm and re-resolve the guarded set from the fresh policy.
                    // Re-stat on reload is also how a guarded file rewritten in
                    // place (new inode) gets re-pinned to its current inode.
                    // RASA-027: While host containment is actively engaged, keep
                    // egress, pkt_arm, and XDP Armed intact across SIGHUP reloads
                    // unless emergency disarm latch is active.
                    let contained = {
                        #[cfg(feature = "enterprise")]
                        {
                            containment_ctrl.is_contained()
                        }
                        #[cfg(not(feature = "enterprise"))]
                        {
                            false
                        }
                    };
                    let arms = compute_effective_arms(
                        fresh_arm,
                        fresh_egress_arm,
                        fresh_egress_pkt_arm,
                        contained,
                        cloud_emergency_disarmed,
                    );
                    let eff_enforce_arm = arms.enforce_arm;
                    let eff_egress_arm = arms.egress_arm;
                    let eff_egress_pkt_arm = arms.egress_pkt_arm;
                    // R25-T1-02: Disarm immediately if turning enforce OFF, but defer arming
                    // until guarded inodes & inode-storage maps are reconciled below.
                    if !eff_enforce_arm {
                        if let Err(e) = loaded.set_enforce_arm(false) {
                            log::error!("SIGHUP: set_enforce_arm(false) failed: {e}");
                        }
                    }
                    // Phase 7: classify the reload against the CONFIG THIS
                    // PROCESS BOOTED WITH. Hook attachment is a load-time fact,
                    // so a new cgroup_path or a disabled→enabled flip must be
                    // reported as restart-required, never silently armed.
                    // RASA-087: Also verify boot cgroup (dev, ino) still matches live cgroupfs.
                    let egress_cgroup_inodes_changed = {
                        use std::os::unix::fs::MetadataExt as _;
                        boot_egress_cgroup_ids.iter().any(|(p, boot_id)| {
                            match loader::open_validated_cgroup(p).and_then(|f| Ok(f.metadata()?)) {
                                Ok(m) => {
                                    let cur_id = (m.dev(), m.ino());
                                    if cur_id != *boot_id {
                                        log::error!(
                                            "SIGHUP: attached cgroup {} inode changed ({boot_id:?} -> {cur_id:?}); cgroup bpf_links are detached and require restart",
                                            p.display()
                                        );
                                        true
                                    } else {
                                        false
                                    }
                                }
                                Err(e) => {
                                    log::error!(
                                        "SIGHUP: attached cgroup {} no longer accessible ({e}); cgroup bpf_links require restart",
                                        p.display()
                                    );
                                    true
                                }
                            }
                        })
                    };
                    let egress_cgroups_changed = cfg.egress.cgroup_path != fresh_egress_cgroup_path
                        || cfg.egress.extra_cgroups != fresh_egress_extra_cgroups
                        || egress_cgroup_inodes_changed;
                    let raw_transition = egress::EgressReloadTransition::classify(
                        cfg.egress.enabled,
                        fresh_egress_enabled,
                        egress_cgroups_changed,
                    );
                    // R13-H-01: While host containment is actively engaged, refuse to
                    // disarm egress or purge LPM quarantine rules on SIGHUP even if
                    // egress.enabled=false or cgroup_path changed (restart_required).
                    let egress_transition = if contained
                        && matches!(
                            raw_transition,
                            egress::EgressReloadTransition::EnabledToDisabled
                                | egress::EgressReloadTransition::CgroupPathChanged
                        ) {
                        log::warn!(
                            "SIGHUP: refusing egress disarm/purge ({raw_transition:?}) while host containment is active; keeping containment engaged (restart_required)"
                        );
                        egress::EgressReloadTransition::EnabledToEnabled
                    } else {
                        raw_transition
                    };
                    match loaded.apply_egress_reload(
                        egress_transition,
                        eff_egress_arm,
                        &fresh_egress_denies,
                    ) {
                        Ok(report) => {
                            if egress_transition == egress::EgressReloadTransition::EnabledToEnabled
                            {
                                if let Err(e) = loaded.set_egress_pkt_arm(eff_egress_pkt_arm) {
                                    log::error!("SIGHUP: set_egress_pkt_arm failed: {e}");
                                }
                                if let Err(e) =
                                    loaded.sync_egress_lpm_policy(&fresh_egress_cidr_denies)
                                {
                                    log::error!("SIGHUP: sync_egress_lpm_policy failed: {e}");
                                }
                            }
                            // WRD-02 / R38-T1-04: Refresh protected static egress_policy keys ONLY
                            // when the kernel egress reload actually applied in EnabledToEnabled.
                            if report.applied
                                && egress_transition
                                    == egress::EgressReloadTransition::EnabledToEnabled
                            {
                                if let Ok(static_map) =
                                    egress::EgressPolicy::plan(&fresh_egress_denies, 1)
                                {
                                    quarantine_ctrl.set_static_keys(
                                        static_map
                                            .into_iter()
                                            .filter(|(_, rule)| rule.deny == 1)
                                            .map(|(k, _)| k),
                                    );
                                }
                            }
                            if !loaded.egress_runtime().enabled && !contained {
                                let purged_lpm = quarantine_ctrl
                                    .emergency_disarm_lpm_all(Some(loaded.lpm_maps_ungated()));
                                if purged_lpm > 0 {
                                    log::info!(
                                        "SIGHUP: purged {purged_lpm} dynamic LPM entry/entries after egress disable/change"
                                    );
                                }
                            }
                            let q_now = monotonic_now_ns();
                            let shunt_targets =
                                quarantine_ctrl.prune_and_collect_shun_targets(q_now);
                            let synced_q = quarantine_ctrl
                                .sync_active_to_map(loaded.armed_egress_policy_map());
                            let synced_lpm = quarantine_ctrl.sync_ttl_lpm(loaded.armed_lpm_maps());
                            if quarantine_ctrl.mode() == quarantine::QuarantineMode::Armed
                                && !cloud_emergency_disarmed
                                && fresh.xdp.enabled
                                && loaded.xdp_effective()
                            {
                                for (ip, exp) in shunt_targets {
                                    let _ = loaded.xdp_upsert_shun_ip(
                                        ip,
                                        exp,
                                        xdp::SHUN_REASON_QUARANTINE,
                                    );
                                }
                            }
                            log::info!(
                                "SIGHUP: egress reload {}: {}; {}; quarantine_resynced={}+{}lpm",
                                egress_transition.label(),
                                if report.applied {
                                    "applied from kernel-verified writes"
                                } else {
                                    "no kernel state changed"
                                },
                                loaded.egress_runtime().summary(),
                                synced_q,
                                synced_lpm,
                            );
                            if !report.restart_required.is_empty() {
                                log::warn!(
                                    "SIGHUP: egress restart required: {}",
                                    report.restart_required.join("; ")
                                );
                            }
                        }
                        Err(e) => {
                            // E: an aborted reload must not take the daemon down
                            // or leave a half-written policy presented as live.
                            if !loaded.egress_runtime().enabled && !contained {
                                let purged_lpm = quarantine_ctrl
                                    .emergency_disarm_lpm_all(Some(loaded.lpm_maps_ungated()));
                                if purged_lpm > 0 {
                                    log::info!(
                                        "SIGHUP: purged {purged_lpm} dynamic LPM entry/entries after failed egress reload"
                                    );
                                }
                            }
                            log::error!(
                                "SIGHUP: egress reload {} FAILED; old runtime preserved: {e}; {}",
                                egress_transition.label(),
                                loaded.egress_runtime().summary()
                            );
                        }
                    }
                    // R39-T3-05: Snapshot existing authorized_exe pins and clear them
                    // BEFORE guard::resolve_with so legitimately upgraded binaries re-pin
                    // immediately on SIGHUP; restore the snapshot if sync_guarded_inodes fails.
                    let prev_exe_pins = guard::snapshot_authorized_exe_pins();
                    guard::reset_authorized_exe_pins_for_reload();
                    let mut guarded = guard::resolve_with(
                        &fresh.enforce.guarded_files,
                        &fresh.sensitive_files.files,
                    );
                    guard::enroll_canary_observe_inodes(
                        &mut guarded,
                        &fresh.file_rules.watch_names,
                    );
                    guard::enroll_self_cgroup_control_guards(&mut guarded);
                    let observed_inodes =
                        guarded.values().filter(|p| p.observe_intents != 0).count();
                    let tracked_guard_paths = configured_guard_paths(&fresh);
                    // R25-T1-02 / R38-T1-05 / R39-T3-05: Sync guarded_inodes and guarded_inode_storage;
                    // if sync_guarded_inodes fails, restore pre-reload authorized_exe pins and
                    // do NOT re-arm enforce_arm — surface explicit degraded/restart-required status.
                    let (g, guarded_sync_ok) = match loaded
                        .sync_guarded_inodes(&guarded, &tracked_guard_paths)
                    {
                        Ok(n) => (n, true),
                        Err(e) => {
                            log::error!(
                                    "SIGHUP: sync_guarded_inodes failed (degraded, restart_required; restoring authorized_exe pins and skipping enforce_arm re-arm): {e}"
                                );
                            (0, false)
                        }
                    };
                    if !guarded_sync_ok {
                        guard::restore_authorized_exe_pins(prev_exe_pins);
                    }
                    // R46-T1-01: Only sync guarded_inode_storage when guarded_inodes
                    // succeeded, and gate set_enforce_arm(true) on BOTH succeeding.
                    let storage_sync_ok = if guarded_sync_ok {
                        match loaded.sync_guarded_storage_paths(
                            &fresh.enforce.guarded_files,
                            &fresh.sensitive_files.files,
                            &guarded,
                        ) {
                            Ok(()) => true,
                            Err(e) => {
                                log::error!(
                                    "SIGHUP: sync_guarded_storage_paths failed (degraded, restart_required; skipping enforce_arm re-arm): {e}"
                                );
                                false
                            }
                        }
                    } else {
                        false
                    };
                    if eff_enforce_arm && guarded_sync_ok && storage_sync_ok {
                        if let Err(e) = loaded.set_enforce_arm(true) {
                            log::error!("SIGHUP: set_enforce_arm(true) failed: {e}");
                        }
                    }
                    if loaded.lsm_attached {
                        log::info!(
                            "SIGHUP: guarding {} inode(s); arm={}; observing {} sensitive inode(s) \
                             metadata-only (no denial)",
                            g,
                            fresh_arm,
                            observed_inodes
                        );
                    }
                    if fresh_cred_state_emit != cred_state_emit
                        || fresh_cred_attempt_emit != cred_attempt_emit
                    {
                        match (
                            loaded.set_cred_state_emit(fresh_cred_state_emit),
                            loaded.set_cred_attempt_emit(fresh_cred_attempt_emit),
                        ) {
                            (Ok(()), Ok(())) => {
                                log::warn!(
                                    "SIGHUP: credential emit gates {} → {}, {} → {}, applied now",
                                    yes_no(cred_state_emit),
                                    yes_no(fresh_cred_state_emit),
                                    yes_no(cred_attempt_emit),
                                    yes_no(fresh_cred_attempt_emit)
                                );
                                cred_state_emit = fresh_cred_state_emit;
                                cred_attempt_emit = fresh_cred_attempt_emit;
                            }
                            (Err(e), _) | (_, Err(e)) => {
                                log::error!("SIGHUP: credential emit gate update failed: {e}");
                            }
                        }
                    }
                    // W2K-31: the volume gate is one map slot, so — unlike `[bridge]`
                    // — a reload can apply it completely. It has to be WRITTEN, though:
                    // the tick further down already reads the FRESH policy out of the
                    // new detector, so a gate left at its boot value is the half of the
                    // pair that does not move. Measured on the deployment host: an
                    // enabled → disabled reload kept counting in the kernel for a report
                    // that had gone quiet, and disabled → enabled printed a tick whose
                    // totals could not have moved.
                    if fresh.net_volume.enabled != volume_emit {
                        // DEFECT-09: Log SIGHUP BPF map error instead of propagating `?`
                        // out of the main loop and bypassing graceful shutdown / spool flush.
                        if let Err(e) = loaded.set_net_volume_emit(fresh.net_volume.enabled) {
                            log::error!(
                                "SIGHUP: failed to update net_volume emit gate ({e}); keeping previous state"
                            );
                        } else {
                            log::warn!(
                                "SIGHUP: net_volume emit gate {} → {}, applied now",
                                yes_no(volume_emit),
                                yes_no(fresh.net_volume.enabled)
                            );
                            volume_emit = fresh.net_volume.enabled;
                        }
                        // The coverage line is the sentence that says what the gate costs
                        // and what question it answers. It was stated once at boot, about
                        // the posture that has now changed, so state it again about this
                        // one — with the hooks this process really attached.
                        log::info!(
                            "{}",
                            net_vol::coverage_line(&fresh.net_volume, Some(&loaded.volume_hooks))
                        );
                    }
                    // Phase 7: rebuild the judge's capability proof from the
                    // arm/policy state just confirmed against the kernel. A
                    // reload that only edits `[egress]` cannot attach hooks, so
                    // the hook bits stay whatever the kernel verified at load.
                    let fresh_egress_proof = loaded.egress_runtime().preflight();
                    // VULN-18 & GAP-2: preserve cryptographic audit_chain across SIGHUP,
                    // drop the previous Detector before allocating the replacement to avoid
                    // peak double-allocation of host provenance tables, and trim glibc arenas.
                    if let Err(e) = loaded
                        .set_wire_tap_emit(fresh.dpi.in_kernel_tap && loaded.wire_tap_any_attached)
                    {
                        log::error!(
                            "SIGHUP: set_wire_tap_emit failed ({e}); keeping previous applied gate"
                        );
                    }
                    if !loaded.xdp_attached.is_empty()
                        && (fresh.xdp.enabled || (contained && !cloud_emergency_disarmed))
                    {
                        let infra_ips = extract_infra_ips(&fresh);
                        let allow_synced = match loaded
                            .sync_xdp_allow(&fresh.xdp.allow_cidrs, &infra_ips)
                        {
                            Ok(_) => true,
                            Err(e) => {
                                // RASA-048: Refuse to arm XDP without a verified anti-lockout
                                // allowlist (risking cloud-control / SSH lockout on failure).
                                log::error!("SIGHUP: sync_xdp_allow failed (refusing XDP Armed transition): {e}");
                                false
                            }
                        };
                        if let Err(e) = loaded.sync_xdp_shun_static(&fresh.xdp.shun_cidrs) {
                            log::error!("SIGHUP: sync_xdp_shun_static failed: {e}");
                        }
                        let xdp_cfg_val = xdp_rotator.current_cfg(
                            fresh.xdp.per_ip_pps,
                            fresh.xdp.per_ip_burst,
                            fresh.xdp.synproxy_strict_ack,
                        );
                        if let Err(e) = loaded.push_xdp_policy_cfg(xdp_cfg_val) {
                            log::error!("SIGHUP: push_xdp_policy_cfg failed: {e}");
                        }
                        let eff_mode = if cloud_emergency_disarmed {
                            xdp::XdpMode::Disabled
                        } else if contained {
                            xdp::XdpMode::Armed
                        } else if !allow_synced && fresh.xdp.mode == xdp::XdpMode::Armed {
                            xdp::XdpMode::Shadow
                        } else {
                            fresh.xdp.mode
                        };
                        let eff_synproxy = !cloud_emergency_disarmed
                            && !contained
                            && allow_synced
                            && fresh.xdp.synproxy
                            && eff_mode == xdp::XdpMode::Armed
                            && xdp::synproxy_kernel_ready().is_ok();
                        if let Err(e) = loaded.set_xdp_synproxy_arm(eff_synproxy) {
                            log::error!("SIGHUP: set_xdp_synproxy_arm failed: {e}");
                        }
                        if let Err(e) = loaded.set_xdp_mode(eff_mode) {
                            log::error!("SIGHUP: set_xdp_mode failed: {e}");
                        }
                        log::warn!(
                            "SIGHUP: xdp policy updated (mode={}, synproxy={}, allow={}, shun={})",
                            eff_mode,
                            eff_synproxy,
                            fresh.xdp.allow_cidrs.len(),
                            fresh.xdp.shun_cidrs.len()
                        );
                    } else if !loaded.xdp_attached.is_empty() && !fresh.xdp.enabled {
                        if let Err(e) = loaded.set_xdp_synproxy_arm(false) {
                            log::error!("SIGHUP: set_xdp_synproxy_arm(false) failed: {e}");
                        }
                        if let Err(e) = loaded.set_xdp_mode(xdp::XdpMode::Disabled) {
                            log::error!("SIGHUP: set_xdp_mode(Disabled) failed: {e}");
                        }
                        log::warn!("SIGHUP: xdp disabled -> set CFG_XDP_MODE=disabled");
                    }
                    quarantine_ctrl.clear_protected_ips();
                    dns_pin_engine.clear_protected_ips();
                    dns_pin_engine.reload(
                        fresh.dpi.dns_pin_deny.clone(),
                        fresh.dpi.dns_pin_allow.clone(),
                        fresh.dpi.dns_pin_enforce,
                    );
                    dns_pin_engine.load_trusted_resolvers(&fresh.dpi.dns_trusted_resolvers);
                    // V9-M08: Re-protect all resolved infrastructure IPs (bridge/cloud-control,
                    // heartbeat, and DNS resolvers) on every SIGHUP reload.
                    for infra_ip in extract_infra_ips(&fresh) {
                        let ip_s = infra_ip.to_string();
                        quarantine_ctrl.protect_ip(&ip_s);
                        dns_pin_engine.protect_ip(&ip_s);
                    }
                    let preserved_audit_chain = detector.take_audit_chain();
                    drop(detector);
                    detector = Detector::new(fresh);
                    detector.set_proc_reader(priv_proc_reader.clone());
                    detector.restore_audit_chain(preserved_audit_chain);
                    // Wave-5 W5-06: propagate the reloaded [os_hardening] policy
                    // into the posture worker context instead of keeping the
                    // startup snapshot for the life of the process.
                    #[cfg(feature = "enterprise")]
                    if let Some(ref pw) = posture_worker {
                        let cloud_sd = cloud_control_state_dir(detector.config());
                        pw.update_ctx(cis_audit::AgentRuntimeContext {
                            enforce_mode: detector.config().mode,
                            egress_armed: loaded.egress_runtime().armed,
                            xdp_armed: loaded.xdp_effective(),
                            state_degraded: cloud_sync::is_state_degraded_locked(&cloud_sd),
                            os_hardening: detector.config().os_hardening.clone(),
                        });
                    }
                    detector
                        .set_egress_preflight(fresh_egress_enabled.then_some(fresh_egress_proof));
                    detector.load_host_provenance_databases();
                    let _ = detector.bootstrap_process_identity(monotonic_now_ns());
                    detector.reload_intel_and_rules(detector.config(), wall_epoch_now());
                    // W8-H19: Re-verify and re-hydrate persisted signed cloud policy
                    // bundle and non-expired fleet XDP shuns across SIGHUP reload.
                    #[cfg(feature = "enterprise")]
                    if detector.config().cloud_control.enabled {
                        let (cached_bundle, cached_shun) =
                            cloud_sync::hydrate_active_cloud_state_from_disk(
                                &detector.config().cloud_control,
                                wall_epoch_now() as i64,
                            );
                        if let Some(b) = cached_bundle {
                            match detector.apply_signed_cloud_bundle(
                                &b.rules_toml,
                                &b.ioc_csv,
                                &b.exceptions_json,
                            ) {
                                Ok((r, i, ex)) => {
                                    log::info!(
                                        "SIGHUP: re-hydrated cached signed bundle {} v{} (rules={}, iocs={}, exceptions={})",
                                        b.bundle_id, b.version, r, i, ex
                                    );
                                }
                                Err(e) => {
                                    log::error!(
                                        "SIGHUP: failed to re-hydrate cached bundle {}: {e}",
                                        b.bundle_id
                                    );
                                }
                            }
                        }
                        if let Some(delta) = cached_shun {
                            // V9-M02: Require effective XDP attachment before re-applying cached shuns.
                            if detector.config().xdp.enabled
                                && loaded.xdp_effective()
                                && !cloud_emergency_disarmed
                            {
                                let now_ns = monotonic_now_ns();
                                let mut applied = 0usize;
                                for (cidr, ttl_secs, _reason) in &delta.entries {
                                    let exp_ns = now_ns
                                        .saturating_add(ttl_secs.saturating_mul(1_000_000_000));
                                    if loaded
                                        .xdp_upsert_shun_cidr(*cidr, exp_ns, xdp::SHUN_REASON_AUTO)
                                        .is_ok()
                                    {
                                        applied += 1;
                                    }
                                }
                                log::info!(
                                    "SIGHUP: re-hydrated cached signed shun-delta {} v{} ({applied}/{} active CIDRs)",
                                    delta.id,
                                    delta.version,
                                    delta.entries.len()
                                );
                            }
                        }
                    }
                    #[cfg(feature = "enterprise")]
                    {
                        let now_u = wall_epoch_now() as i64;
                        if containment_ctrl.reconcile_auto_lift(&mut loaded, now_u) {
                            let target_xdp =
                                if cloud_emergency_disarmed || !detector.config().xdp.enabled {
                                    xdp::XdpMode::Disabled
                                } else {
                                    detector.config().xdp.mode
                                };
                            let _ = sync_xdp_synproxy_arm(
                                &mut loaded,
                                detector.config(),
                                false,
                                cloud_emergency_disarmed,
                                target_xdp,
                            );
                        } else if containment_ctrl.is_contained() && !cloud_emergency_disarmed {
                            if let Some(active_st) = containment_ctrl.active_state().cloned() {
                                let lifeline = build_containment_lifeline(
                                    detector.config(),
                                    &active_st.lifeline_cidrs,
                                );
                                if let Err(e) = containment_ctrl.rehydrate_loaded(
                                    &mut loaded,
                                    &lifeline,
                                    now_u,
                                    monotonic_now_ns(),
                                ) {
                                    log::error!("SIGHUP: failed re-applying host containment: {e}");
                                }
                            }
                        }
                        siem_exporter = siem_export::SiemFileExporter::with_max_bytes(
                            detector.config().siem_export.enabled,
                            detector.config().siem_export.format.clone(),
                            detector.config().siem_export.output_path.clone(),
                            detector.config().siem_export.prometheus_path.clone(),
                            detector.config().siem_export.max_bytes,
                        );
                        siem_exporter.enable_async_worker();
                    }
                    // A fresh detector means a fresh identity table too — the new
                    // policy's full kernel set was pushed above. Tripwire-only pids
                    // are included for the judges but never for the responder.
                    detector.set_protected(reload_kernel_identity);
                    warn_if_no_app_cgroup(detector.config());
                    // The pull path is the opposite of `[bridge]`: it holds no thread and
                    // no kernel object, so a reload applies it completely. Say what moved,
                    // because a bare "reloaded config" would also be claiming the sections
                    // below that did NOT apply.
                    if let Some(note) = snap.sync_policy(&detector.config().network_snapshot) {
                        log::info!("SIGHUP: socket snapshot policy applied — {note}");
                    }

                    // The responder was previously built once at startup and never
                    // replaced, while this branch still logged "reloaded config
                    // (mode=…)". The log therefore claimed a mode the process had
                    // not adopted: after `enforce → observe`, the old Responder
                    // stayed in Enforce and kept killing, and after
                    // `observe → enforce` it stayed in Observe and killed nothing.
                    // Rebuilding is safe — it holds only `mode` and one bool,
                    // `new()` has no side effects, and it is owned by this
                    // single-threaded loop; the old one is dropped by the
                    // assignment.
                    let current = (responder.mode(), responder.requires_anchored_identity());
                    let wanted = (fresh_mode, fresh_require_anchored);
                    let action_changed = responder.action() != fresh_respond_action;
                    if responder_needs_rebuild(current, wanted) || action_changed {
                        let prev_action = responder.action();
                        let priv_client = responder.priv_broker().cloned();
                        let mut rebuilt =
                            Responder::with_action(wanted.0, wanted.1, fresh_respond_action);
                        if let Some(client) = priv_client {
                            rebuilt = rebuilt.with_priv_broker(client);
                        }
                        responder = rebuilt;
                        if current.0 != wanted.0 {
                            log::warn!(
                                "SIGHUP: responder mode {:?} → {:?}, applied now",
                                current.0,
                                wanted.0
                            );
                        }
                        if current.1 != wanted.1 {
                            log::warn!(
                                "SIGHUP: responder anchoring policy (W2K-25) \
                                 require_anchored_identity {} → {}, applied now",
                                yes_no(current.1),
                                yes_no(wanted.1)
                            );
                        }
                        if prev_action != fresh_respond_action {
                            log::warn!(
                                "SIGHUP: responder containment action {:?} → {:?}, applied now",
                                prev_action,
                                fresh_respond_action
                            );
                        }
                    }
                    // W-R7: name what took effect instead of a bare "reloaded
                    // config". That line read as though the whole file were now
                    // live, which it never was: `[bridge]` and `[heartbeat]` are
                    // fixed for the life of the process.
                    log::info!(
                        "SIGHUP: applied mode={:?}, protect ({} pid(s)), enforce (arm={}{}, \
                         {} guarded inode(s)), runtime (enrich cache = {} ms), net_volume \
                         (kernel gate = {}, interval = {} s)",
                        fresh_mode,
                        protected.len(),
                        eff_enforce_arm,
                        if cloud_emergency_disarmed && fresh_arm && !eff_enforce_arm {
                            " [overridden by cloud_emergency_disarmed]"
                        } else {
                            ""
                        },
                        g,
                        fresh_enrich_cache_ms,
                        yes_no(volume_emit),
                        detector.config().net_volume.interval_secs
                    );
                    trim_allocator();
                    if !unapplied.is_empty() {
                        log::warn!(
                            "SIGHUP: NOT applied (restart required): {}. [bridge] and \
                             [heartbeat] are read once at startup and their threads cannot \
                             take a new configuration mid-flight, and the events ring is \
                             allocated when its map is created. Restart warden to apply them; \
                             this warning repeats on every reload until you do.",
                            unapplied.join("; ")
                        );
                    }
                }
                Some(Err(e)) => {
                    // Never echo the rejected document: a parse error can quote
                    // the line that failed, and that line is exactly where an
                    // api_key or a credential-bearing URL would sit.
                    log::error!(
                        "SIGHUP: config reload failed ({}), keeping old: run `warden --check \
                         --config PATH` for the actionable diagnostic",
                        config_load_failure_class(&e)
                    );
                    if let Some(path) = args.config.as_ref() {
                        report_config_integrity(
                            path,
                            &detector,
                            #[cfg(feature = "enterprise")]
                            &siem_exporter,
                            #[cfg(feature = "enterprise")]
                            &hostname,
                            &mut deliverer,
                        );
                    }
                    let preserved = egress::EgressReloadReport::preserved(
                        egress::EgressReloadTransition::FailedConfig,
                        loaded.egress_runtime(),
                    );
                    log::warn!(
                        "SIGHUP: {}; old runtime preserved: {}",
                        preserved.transition.label(),
                        preserved.summary
                    );
                }
                None => log::warn!("SIGHUP: no config path to reload from"),
            }
            // Every reload outcome (applied, rejected config, no path) completes
            // the Type=notify-reload handshake. The daemon keeps its previous
            // policy on rejection; systemctl reload must not hang waiting for a
            // second READY=1.
            crate::systemd_notify::notify_ready();
        }

        // Periodic protected-set, containment auto-lift, & quarantine TTL reconciliation.
        if last_refresh.elapsed() >= PROTECT_REFRESH {
            if loaded.broker_alive() == Some(false) && !broker_loss_reported {
                broker_loss_reported = true;
                if let Some(h) = hb.as_ref() {
                    h.set_broker_healthy(false);
                }
                log::error!(
                    "broker connection is closed or out of protocol: the attached kernel \
                     sensors and program links are gone, so this process receives no events \
                     and any protection claim is VOID; initiating fail-closed exit for systemd restart"
                );
                // The journal line alone is invisible to WardenCloud/SIEM. Ship
                // the same loss as a sealed self-degraded finding so a dead
                // broker can never look like a quiet, healthy host on the platform.
                let mut f = telemetry::broker_loss_finding();
                detector.seal_and_attach_audit(&mut f);
                #[cfg(feature = "enterprise")]
                siem_exporter.emit_finding(&f, &hostname);
                if let Some(d) = &deliverer {
                    d.enqueue(&f, crate::respond::Action::Observed);
                }
                // R10-H-01: Exit cleanly so systemd restarts warden and re-establishes
                // the broker connection rather than running blind with dead sensors.
                shutdown.store(true, Ordering::Release);
            }
            #[cfg(feature = "enterprise")]
            if containment_ctrl.reconcile_auto_lift(&mut loaded, wall_epoch_now() as i64) {
                let target_xdp = if cloud_emergency_disarmed || !detector.config().xdp.enabled {
                    xdp::XdpMode::Disabled
                } else {
                    detector.config().xdp.mode
                };
                let _ = sync_xdp_synproxy_arm(
                    &mut loaded,
                    detector.config(),
                    false,
                    cloud_emergency_disarmed,
                    target_xdp,
                );
                log::warn!("containment: auto_lift deadline reached; host containment lifted");
            }
            let q_now = monotonic_now_ns();
            let expired_q =
                quarantine_ctrl.reconcile_expired(q_now, Some(loaded.egress_policy_map_ungated()));
            let expired_lpm =
                quarantine_ctrl.purge_expired_lpm(q_now, Some(loaded.lpm_maps_ungated()));
            if expired_q > 0 || expired_lpm > 0 {
                log::info!(
                    "quarantine: expired and removed {} exact + {} LPM TTL egress rule(s)",
                    expired_q,
                    expired_lpm
                );
            }
            if loaded.wire_tap_any_attached {
                if let Ok(wt) = loaded.wire_tap_stats() {
                    if wt.dropped > 0 {
                        log::warn!(
                            "wire_tap: ring dropped={} submitted={} (dns={}, tls={}, quic={}, sock_upd={})",
                            wt.dropped,
                            wt.submitted,
                            wt.dns_packets,
                            wt.tls_hellos,
                            wt.quic_initials,
                            wt.sock_updates
                        );
                    }
                }
            }
            let ki_report = kernel_monitor.poll_live();
            let ki_now_ns = monotonic_now_ns();
            // WRD-12 + RASA-070: Surface any incomplete kernel integrity walk explicitly
            // in the operational log (alongside the `SelfDegraded` `integrity_coverage_gap` finding).
            if !ki_report.completeness.all_complete() {
                let missing = ki_report.completeness.incomplete_domains();
                log::warn!(
                    "kernel_integrity: live poll incomplete in domains [{}] (programs_complete={}, maps_complete={})",
                    missing.join(", "),
                    ki_report.completeness.bpf_programs_complete,
                    ki_report.completeness.bpf_maps_complete
                );
            }
            if !ki_report.drifts.is_empty() {
                log::warn!(
                    "kernel_attestation: seq={} digest={} hidden_lkm={} ftrace_hooks={}",
                    ki_report.attestation.seq,
                    ki_report.attestation.digest_hex,
                    ki_report.attestation.hidden_lkm_count,
                    ki_report.attestation.ftrace_sensitive_count,
                );
            }
            for drift in &ki_report.drifts {
                if let Some(ki_finding) = detector.finalize_auxiliary_finding(
                    kernel_integrity::drift_to_finding(drift, ki_now_ns),
                ) {
                    emit_auxiliary_finding(
                        &ki_finding,
                        &deliverer,
                        #[cfg(feature = "enterprise")]
                        &siem_exporter,
                        #[cfg(feature = "enterprise")]
                        &hostname,
                        &mut log_throttle,
                        &mut stats,
                    );
                }
            }
            #[cfg(feature = "network")]
            for raw_sc in socket_cov_monitor.poll_live(ki_now_ns) {
                if let Some(sc_finding) = detector.finalize_auxiliary_finding(raw_sc) {
                    emit_auxiliary_finding(
                        &sc_finding,
                        &deliverer,
                        #[cfg(feature = "enterprise")]
                        &siem_exporter,
                        #[cfg(feature = "enterprise")]
                        &hostname,
                        &mut log_throttle,
                        &mut stats,
                    );
                }
            }
            for pa in provenance_monitor.poll_suid_cap_inventory() {
                if let Some(pa_finding) = detector
                    .finalize_auxiliary_finding(binary_provenance::alert_to_finding(&pa, ki_now_ns))
                {
                    emit_auxiliary_finding(
                        &pa_finding,
                        &deliverer,
                        #[cfg(feature = "enterprise")]
                        &siem_exporter,
                        #[cfg(feature = "enterprise")]
                        &hostname,
                        &mut log_throttle,
                        &mut stats,
                    );
                }
            }
            let _ = poll_os_hardening_posture(
                &mut os_hardening_monitor,
                &detector.config().os_hardening,
                ki_now_ns,
                &detector,
                &deliverer,
                #[cfg(feature = "enterprise")]
                &siem_exporter,
                #[cfg(feature = "enterprise")]
                &hostname,
                &mut log_throttle,
                &mut stats,
            );
            let expired_iocs = detector.prune_expired_iocs(wall_epoch_now());
            if expired_iocs > 0 {
                log::info!("ioc_engine: pruned {expired_iocs} expired indicator(s)");
            }
            let xdp_stats_snap = if detector.config().xdp.enabled {
                let xcfg = &detector.config().xdp;
                let exp_xdp = loaded.xdp_purge_expired_shuns(q_now);
                if exp_xdp > 0 {
                    log::info!("xdp: purged {exp_xdp} expired dynamic shun entry/entries");
                }
                if last_xdp_secret_rot.elapsed().as_secs() >= xcfg.secret_rotation_secs {
                    if let Err(e) = xdp_rotator.rotate().and_then(|()| {
                        loaded.push_xdp_policy_cfg(xdp_rotator.current_cfg(
                            xcfg.per_ip_pps,
                            xcfg.per_ip_burst,
                            xcfg.synproxy_strict_ack,
                        ))
                    }) {
                        log::warn!("xdp: cookie secret rotation failed: {e}");
                    } else {
                        last_xdp_secret_rot = Instant::now();
                    }
                }
                loaded.xdp_stats().unwrap_or_default()
            } else {
                xdp::XdpStats::default()
            };
            #[cfg(feature = "enterprise")]
            {
                siem_exporter.write_prometheus_snapshot(&siem_export::FleetMetricsSnapshot {
                    findings_emitted: stats.findings,
                    alerts_suppressed_budget: detector.alerts_suppressed_budget(),
                    alerts_suppressed_exception: detector.alerts_suppressed_exception(),
                    active_quarantines: quarantine_ctrl.active_count(),
                    audit_chain_seq: detector.audit_chain_seq(),
                    ring_loss_ratio: detector.c2_ring_loss_ratio(),
                    xdp_rx_total: xdp_stats_snap.rx_total,
                    xdp_dropped_total: xdp_stats_snap.total_dropped(),
                    xdp_shadow_would_drop: xdp_stats_snap.shadow_would_drop,
                    xdp_tx_synack: xdp_stats_snap.tx_synack,
                });
                #[cfg(feature = "enterprise")]
                if let Some(ref cc) = cloud_control_handle {
                    let node_id = detector
                        .config()
                        .cloud_control
                        .node_id
                        .as_deref()
                        .unwrap_or(&hostname);
                    let digest = net_sketch.drain_digest(
                        node_id,
                        &hostname,
                        wall_epoch_now() as i64,
                        PROTECT_REFRESH.as_secs(),
                        xdp_stats_snap,
                        1_000_000,
                    );
                    let _ = cc.digest_tx.try_send(digest);
                }
                #[cfg(feature = "enterprise")]
                if let Some(ref pw) = posture_worker {
                    let cloud_sd = cloud_control_state_dir(detector.config());
                    pw.update_ctx(cis_audit::AgentRuntimeContext {
                        enforce_mode: detector.config().mode,
                        egress_armed: loaded.egress_runtime().armed,
                        xdp_armed: loaded.xdp_effective(),
                        state_degraded: cloud_sync::is_state_degraded_locked(&cloud_sd),
                        os_hardening: detector.config().os_hardening.clone(),
                    });
                }
            }
            let fresh =
                procscan::resolve_protected_with(&priv_proc_reader, &detector.config().protect);
            let pids = fresh.prioritized_pids(4096);
            // Reconcile unconditionally. `sync_protected` diffs against the
            // kernel map itself, so an unchanged set costs no writes; comparing
            // against the userspace *immunity* set here would silently leave a
            // removed tripwire-only pid in the kernel map (F09).
            match loaded.sync_protected_prioritized(&pids) {
                Ok(added) if added > 0 => {
                    log::debug!(
                        "protected set reconciled: {} pid(s), {} newly pushed",
                        pids.len(),
                        added
                    );
                }
                Ok(_) => {}
                Err(e) => log::warn!("periodic sync_protected failed: {e}"),
            }
            // W-R4: adopt the new resolution even when the pid set is identical.
            // A pid recycled by a new process has a later start time, and
            // kill-immunity is bound to that start time — skipping the
            // assignment would keep the dead process's value and could shield
            // the very process that reused the number. Report a change in the
            // unmatched-target list only when it actually changes, so a policy
            // that matches nothing is not re-warned every tick.
            if fresh.unmatched_targets != last_unmatched {
                log_protect_policy(&detector.config().protect, &fresh);
                last_unmatched = fresh.unmatched_targets.clone();
            }
            // W2K-10 / F09: keep the judges' view in step with the whole map
            // the kernel holds, tripwire-only pids included. The responder's
            // `protected` below stays immunity-only.
            detector.set_protected(fresh.kernel_identity());
            protected = fresh.protected;
            // Re-resolve the guarded set on the same tick. A guarded file rewritten
            // in place gets a NEW inode; without this re-stat the kernel map would
            // keep pointing at the old, now-unlinked inode and silently guard
            // nothing. Re-running resolve() each tick is what makes protection track
            // the file's CURRENT inode within one PROTECT_REFRESH of it changing.
            // W8-01: Detect unauthorized cgroup migration of Warden itself.
            let cur_self_cg = std::fs::read_to_string("/proc/self/cgroup")
                .ok()
                .and_then(|s| guard::parse_proc_cgroup_v2_path(&s));
            if tracked_self_cgroup.is_some() && cur_self_cg != tracked_self_cgroup {
                log::error!(
                    "endpoint:self_tamper: Warden cgroup path drifted ({:?} -> {:?}); re-enrolling cgroup.kill/freeze/procs guards",
                    tracked_self_cgroup,
                    cur_self_cg
                );
                tracked_self_cgroup = cur_self_cg;
            }
            let mut guarded = guard::resolve_with(
                &detector.config().enforce.guarded_files,
                &detector.config().sensitive_files.files,
            );
            guard::enroll_canary_observe_inodes(
                &mut guarded,
                &detector.config().file_rules.watch_names,
            );
            guard::enroll_self_cgroup_control_guards(&mut guarded);
            let tracked_guard_paths = configured_guard_paths(detector.config());
            // R27-T3-03: Always run sync_guarded_storage_paths even if stale-key
            // removal in sync_guarded_inodes reported an error, and emit SelfDegraded.
            let mut guard_sync_errs: Vec<String> = Vec::new();
            if let Err(e) = loaded.sync_guarded_inodes(&guarded, &tracked_guard_paths) {
                log::warn!("periodic sync_guarded_inodes failed: {e}");
                guard_sync_errs.push(format!("guarded_inodes: {e}"));
            } else if loaded.last_guarded_inodes_overflow() > 0 {
                guard_sync_errs.push(format!(
                    "guarded_inodes capacity overflow ({} inode(s) dropped)",
                    loaded.last_guarded_inodes_overflow()
                ));
            }
            if let Err(e) = loaded.sync_guarded_storage_paths(
                &detector.config().enforce.guarded_files,
                &detector.config().sensitive_files.files,
                &guarded,
            ) {
                log::error!("periodic sync_guarded_storage_paths failed: {e}");
                guard_sync_errs.push(format!("guarded_inode_storage: {e}"));
            }
            if !guard_sync_errs.is_empty() {
                if let Some(ref d) = deliverer {
                    let f = detect::Finding {
                        source_ts_ns: monotonic_now_ns(),
                        event_type: detect::FindingType::SelfDegraded,
                        severity: detect::Severity::High,
                        summary: format!(
                            "periodic guarded-inode sync degraded: {}",
                            guard_sync_errs.join("; ")
                        ),
                        detail: serde_json::json!({
                            "reason": "periodic_guard_sync_degraded",
                            "errors": guard_sync_errs,
                        }),
                        process: detector.resolve_process_for_pid(std::process::id()),
                        target_pid: None,
                        wants_kill: false,
                    };
                    let _ = d.enqueue(&f, respond::Action::Observed);
                }
            }
            // W8-HI-01: Detect and restore any out-of-band tampering of runtime_cfg
            // BPF map slots (e.g. enforce/egress/XDP arming bits) on every tick.
            let cfg_now = detector.config();
            let contained_now = {
                #[cfg(feature = "enterprise")]
                {
                    containment_ctrl.is_contained()
                }
                #[cfg(not(feature = "enterprise"))]
                {
                    false
                }
            };
            let eff_arms = compute_effective_arms(
                cfg_now.enforce.arm && loaded.enforce_arm_effective(),
                loaded.egress_runtime.armed,
                loaded.egress_runtime.pkt_armed,
                contained_now,
                cloud_emergency_disarmed,
            );
            let expected_cfg_slots = [
                (loader::CFG_AGENT_TGID, loaded.expected_agent_tgid()),
                (loader::CFG_ENFORCE_ARM, u32::from(eff_arms.enforce_arm)),
                (loader::CFG_EXEC_EMIT, 1u32),
                (loader::CFG_CONNECT_EMIT, 1u32),
                (loader::CFG_MODULE_EMIT, 1u32),
                (loader::CFG_FILE_EMIT, 1u32),
                (loader::CFG_SERVICE_EMIT, 1u32),
                (loader::CFG_LISTEN_EMIT, 1u32),
                (loader::CFG_BPF_EMIT, 1u32),
                (loader::CFG_MOUNT_EMIT, 1u32),
                (loader::CFG_ACCESS_EMIT, 1u32),
                (loader::CFG_CONNECT_RESULT_EMIT, 1u32),
                (loader::CFG_FLOW_EMIT, 1u32),
                (
                    loader::CFG_NET_VOLUME_EMIT,
                    u32::from(loaded.net_volume_emit_applied()),
                ),
                (egress::CFG_EGRESS_ARM, u32::from(eff_arms.egress_arm)),
                (
                    loader::CFG_CRED_STATE_EMIT,
                    u32::from(loaded.cred_state_emit_applied()),
                ),
                (
                    loader::CFG_CRED_ATTEMPT_EMIT,
                    u32::from(loaded.cred_attempt_emit_applied()),
                ),
                (
                    egress::CFG_EGRESS_PKT_ARM,
                    u32::from(eff_arms.egress_pkt_arm),
                ),
                (
                    wire_tap::CFG_WIRE_TAP_EMIT,
                    u32::from(loaded.wire_tap_emit_applied()),
                ),
                (xdp::CFG_XDP_MODE, loaded.xdp_mode_applied().as_u32()),
                (
                    xdp::CFG_XDP_SYNPROXY_ARM,
                    u32::from(loaded.xdp_synproxy_arm_applied()),
                ),
                (
                    loader::CFG_CONTAINMENT_ARM,
                    u32::from(loaded.containment_arm_applied()),
                ),
            ];
            let cfg_drifts = loaded.verify_and_restore_runtime_cfg(&expected_cfg_slots);
            if !cfg_drifts.is_empty() {
                log::error!(
                    "self_tamper: restored {} drifted runtime_cfg slot(s): {:?}",
                    cfg_drifts.len(),
                    cfg_drifts
                );
                let tamper_finding = detect::Finding {
                    source_ts_ns: 0,
                    event_type: detect::FindingType::SelfTamper,
                    severity: detect::Severity::Critical,
                    summary: format!(
                        "Warden runtime_cfg BPF map tampered out-of-band ({} slot(s) restored)",
                        cfg_drifts.len()
                    ),
                    detail: serde_json::json!({
                        "reason": "runtime_cfg_out_of_band_tamper",
                        "drifted_slots": cfg_drifts,
                    }),
                    process: detector.resolve_process_for_pid(std::process::id()),
                    target_pid: None,
                    wants_kill: false,
                };
                if let Some(d) = deliverer.as_ref() {
                    let _ = d.enqueue(&tamper_finding, respond::Action::Observed);
                }
            }
            last_refresh = Instant::now();

            // Journal-side coalescing: repeat findings from the same actor and
            // type are counted, not re-logged. Report the count at the tick so
            // the journal states what it omitted instead of implying the burst
            // was one event. Delivery is unaffected — every finding still went
            // to the bridge or spool above.
            log_throttle.prune(Instant::now());
            let suppressed = stats.suppressed_logs.saturating_sub(last_suppressed);
            last_suppressed = stats.suppressed_logs;
            if suppressed > 0 {
                log::warn!(
                    "journal: {suppressed} repeated finding line(s) suppressed in the last {}s — \
                     only the first of each (type, pid) was logged. Every finding was still \
                     judged and delivered; this throttle is on the journal line, not on \
                     detection.",
                    PROTECT_REFRESH.as_secs(),
                );
            }

            // W-02: report ring-buffer loss. The kernel counter is monotonic, so
            // the delta over this tick is what happened during it; a non-zero
            // delta means the sensors produced more than the ring could hold and
            // the surplus is gone — not queued, not retried, gone. Logged at warn,
            // because under flood this is the entire difference between a quiet
            // host and a deaf one, and the whole point of the counter is that the
            // second must never look like the first.
            match loaded.sensor_counters() {
                Ok(counters) => {
                    let total = counters.drops.iter().sum::<u64>();
                    let dropped = total.saturating_sub(last_drops);
                    let received = stats.received.saturating_sub(last_received);
                    last_drops = total;
                    last_received = stats.received;
                    if dropped > 0 {
                        // Drops are counted in the kernel at reserve time and
                        // `received` in userspace at drain time, so this ratio is
                        // an estimate over the window rather than per-event
                        // accounting. It is the right order of magnitude for "how
                        // much am I losing", which is the question; the absolute
                        // counts on either side are exact. Both the rate and the
                        // dropped/received ratio are reported, because they answer
                        // different questions: the rate says how bad it is now, the
                        // ratio says what fraction of the host's activity this
                        // process is blind to.
                        //
                        // W2K-14 names the sensor. The advice below is "mute the
                        // noisiest sensor" — which a bare total cannot act on — so
                        // the largest per-kind loss rides on the same line.
                        let window = PROTECT_REFRESH.as_secs_f64();
                        let attempted = dropped.saturating_add(received);
                        // Phase 4 ← Phase 1: the beaconing detector must weaken
                        // its confidence when this window lost events. A window
                        // with no events at all is None, never 0.0 — the same
                        // discipline as the health JSON, so a quiet host cannot
                        // claim clean data.
                        let loss_ratio =
                            (attempted > 0).then_some(dropped as f64 / attempted as f64);
                        detector.set_ring_loss_ratio(loss_ratio);
                        // W2K-13: quote the capacity this loss is a fraction of,
                        // and name the knob that changes it. The advice used to be
                        // "raise `events` in bpf/warden.bpf.c" — accurate about the
                        // source, and unusable by anyone running the shipped binary.
                        let ring_note = match loaded.ring_capacity_bytes {
                            Some(bytes) => format!("{} KiB ring", bytes / 1024),
                            None => format!(
                                "{} KiB ring (requested; capacity unreadable)",
                                cfg.runtime.ring_size_kib
                            ),
                        };
                        let worst = counters
                            .worst_drop()
                            .map(|(kind, n)| {
                                format!("worst: {} ({} since start)", kind.as_str(), n)
                            })
                            .unwrap_or_else(|| "worst: unknown".to_string());
                        log::warn!(
                            "ringbuf: {dropped} event(s) DROPPED in the last {window:.0}s — \
                             {received} of {attempted} reached userspace: {rate:.0}/s lost, \
                             ratio {dropped} dropped : {received} received ({pct:.1}%), {total} \
                             dropped since start ({worst}). The {ring_note} is too small for this \
                             event rate: raise `[runtime] ring_size_kib` and restart (the ring is \
                             sized when its map is created, so SIGHUP cannot apply it), or mute \
                             the noisiest sensor.",
                            rate = dropped as f64 / window,
                            pct = (dropped as f64 / attempted as f64) * 100.0,
                        );
                        // Phase 1: the journal line above is invisible to
                        // WardenCloud. Ship the same loss as a self-degraded
                        // finding so a sensor that went deaf never looks like
                        // a quiet host on the platform. It takes the ordinary
                        // enqueue path (spools if the bridge is the broken
                        // thing) and carries no kill intent or credential.
                        // W8-M38: Seal SelfDegraded finding and emit to SIEM even if deliverer is None.
                        let mut f = telemetry::ring_loss_finding(
                            dropped,
                            received,
                            total,
                            worst.as_str(),
                            &ring_note,
                        );
                        detector.seal_and_attach_audit(&mut f);
                        #[cfg(feature = "enterprise")]
                        siem_exporter.emit_finding(&f, &hostname);
                        if let Some(d) = &deliverer {
                            d.enqueue(&f, crate::respond::Action::Observed);
                        }
                    } else {
                        // P1 #12: Reset ring_loss_ratio on clean/quiet windows so stale loss
                        // never sticks in Detector across ticks (Some(0.0) if received > 0, else None).
                        detector.set_ring_loss_ratio(compute_ring_loss_ratio(true, received, 0));
                        // N-02: the verdict sensor's coverage is the one thing the drop
                        // counters cannot say. A dial with no CONNECT_RESULT record is the
                        // EXPECTED shape in two cases — a stream connect still in flight
                        // (-EINPROGRESS, what every connect-with-a-timeout client does) and
                        // a datagram dial, which the verdict probe cannot see because it
                        // sits on __inet_stream_connect. So "fewer verdicts than dials" is
                        // either normal or a dead kretprobe, and only the pair of submit
                        // counters side by side distinguishes them. Put on the debug line
                        // because it is a diagnostic, not an alert: this number cannot be
                        // compared to a threshold — it moves with how the apps on this host
                        // choose to dial, and with how much of their traffic is UDP.
                        let dials = counters.submitted[crate::events::Kind::Connect as usize];
                        let verdicts =
                            counters.submitted[crate::events::Kind::ConnectResult as usize];
                        let verdict_note = if dials == 0 {
                            String::new()
                        } else {
                            format!("; {verdicts} of {dials} dial(s) had a terminal verdict")
                        };
                        log::debug!(
                            "ringbuf: clean — {received} received, 0 dropped in the last {}s \
                             ({total} dropped since start; {} record(s) submitted by the kernel \
                             since start){verdict_note})",
                            PROTECT_REFRESH.as_secs(),
                            counters.submitted.iter().sum::<u64>(),
                        );
                    }
                    // Phase 1: one structured trust state for this tick, from
                    // the same counters the prose above just reported. The
                    // declared blind spots are included, so a clean ring never
                    // reads as full coverage. Debug level: the journal already
                    // has the actionable lines; this is the machine summary.
                    // Only the counters that exist are measured. The remaining
                    // pipeline stages stay `None`/UNKNOWN; a missing counter is
                    // never rounded down to zero. Delivery and decode numbers
                    // are deltas over this window so a past failure does not
                    // read as a failure happening now.
                    let delivery_now = deliverer.as_ref().map(|d| d.stats());
                    let enrichment_now = detector.enrichment_counts().2;
                    let pipeline = telemetry::PipelineCounters::measured(
                        Some(stats.undecodable.saturating_sub(last_undecodable)),
                        Some(enrichment_now.saturating_sub(last_enrichment_failed)),
                        delivery_now.map(|s| {
                            s.queue_full
                                .saturating_sub(last_delivery.map_or(0, |p| p.queue_full))
                        }),
                        delivery_now.map(|s| {
                            s.spool_failed
                                .saturating_sub(last_delivery.map_or(0, |p| p.spool_failed))
                        }),
                        delivery_now.map(|s| {
                            s.quarantined
                                .saturating_sub(last_delivery.map_or(0, |p| p.quarantined))
                        }),
                        delivery_now.map(|s| {
                            s.replay_failed
                                .saturating_sub(last_delivery.map_or(0, |p| p.replay_failed))
                        }),
                    );
                    let lost_now = delivery_now.map_or(0, |s| {
                        s.dropped
                            .saturating_sub(last_delivery.map_or(0, |p| p.dropped))
                    });
                    // Sensor attachment is a fact about this process's loaded
                    // object, not an inference from a quiet ring. It joins the
                    // reduction below with its own claim. Phase 5 adds a
                    // read-only kernel inventory comparison over programs,
                    // links, link→program identity and map shapes: it can say
                    // DRIFT, INCOMPLETE or UNAVAILABLE, but it never reattaches
                    // or repairs anything.
                    let (observed_tamper, findings_from_tamper) = detector.visibility_counts();
                    log::debug!(
                        "visibility: {observed_tamper} tamper-shaped kernel event(s) observed, \
                         {findings_from_tamper} finding(s) emitted; an exemption is a verdict, \
                         never an erased observation"
                    );
                    if !loaded.on_exit_attached() {
                        let reaped = loaded.drain_stale_stash_maps();
                        if reaped > 0 {
                            log::info!("wrd-22: reaped {reaped} stale BPF stash entry/entries");
                        }
                    }
                    let reconciliation = loaded.reconcile_bpf();
                    if !reconciliation.detached_cgroup_links.is_empty() {
                        loaded.mark_egress_cgroups_detached();
                    }
                    if reconciliation.verdict != loader::BpfReconciliationVerdict::Matched {
                        log::warn!("{}", reconciliation.summary());
                    }
                    let mut sensor_claims = vec![
                        telemetry::CoverageClaim::verified(
                            "lsm_hook_attachment",
                            !loaded.lsm_hooks.complete(),
                        ),
                        telemetry::CoverageClaim::verified(
                            "optional_hook_attachment",
                            !loaded.optional_hook_warnings.is_empty(),
                        ),
                        telemetry::CoverageClaim::verified(
                            "network_hook_attachment",
                            !(loaded.network_hooks.connect_pair_complete()
                                && loaded.network_hooks.accept_pair_complete()),
                        ),
                        telemetry::CoverageClaim::verified("tamper_shaped_observation", false),
                    ];
                    sensor_claims.extend(reconciliation.claims());
                    let live = telemetry::TelemetryReport::live(
                        telemetry::RingLoss::observed(
                            total,
                            counters.submitted.iter().sum::<u64>(),
                        ),
                        pipeline,
                        lost_now > 0,
                        false,
                        &sensor_claims,
                    );
                    last_undecodable = stats.undecodable;
                    last_enrichment_failed = enrichment_now;
                    log::debug!(
                        "warden telemetry state: {} (op={}, coverage={}, confidence={}, maintenance={})",
                        live.state.word(),
                        live.dimensions.operational_health.word(),
                        live.dimensions.coverage_completeness.word(),
                        live.dimensions.measurement_confidence.word(),
                        live.dimensions.maintenance_state.word(),
                    );
                    // Phase 5: the same reading travels with every finding
                    // enqueued from here on. A clean ring still reports the
                    // declared blind spots, so the platform never reads a
                    // healthy counter as full host coverage.
                    if let Some(d) = &deliverer {
                        d.set_sensor_health(&live);
                    }
                }
                // Deliberately loud, and deliberately NOT folded into "zero
                // loss". "I could not read the counter" and "nothing was
                // dropped" are different facts, and zero is the reassuring one,
                // so it is the one an unreadable counter must never report. The
                // cursors are left unadvanced on purpose: the next successful
                // read then covers this blind window too, instead of skipping it.
                Err(e) => {
                    log::warn!(
                        "ringbuf: drop counter unreadable ({e}); loss for this window is UNKNOWN, \
                         not zero."
                    );
                    // Phase 5: an unreadable counter also invalidates the last
                    // health snapshot — a stale HEALTHY on the wire would be a
                    // false claim about the current window.
                    // P1 #12: Unreadable counter -> None/Unknown so stale ratio never persists.
                    detector.set_ring_loss_ratio(compute_ring_loss_ratio(false, 0, 0));
                    // W8-M39: Escalate unreadable ring drop counter via TelemetryReport::live
                    // with ring_counter_unreadable = true (CRITICAL) rather than UNKNOWN.
                    if let Some(d) = &deliverer {
                        let delivery_now = Some(d.stats());
                        let enrichment_now = detector.enrichment_counts().2;
                        let pipeline = telemetry::PipelineCounters::measured(
                            Some(stats.undecodable.saturating_sub(last_undecodable)),
                            Some(enrichment_now.saturating_sub(last_enrichment_failed)),
                            delivery_now.map(|s| {
                                s.queue_full
                                    .saturating_sub(last_delivery.map_or(0, |p| p.queue_full))
                            }),
                            delivery_now.map(|s| {
                                s.spool_failed
                                    .saturating_sub(last_delivery.map_or(0, |p| p.spool_failed))
                            }),
                            delivery_now.map(|s| {
                                s.quarantined
                                    .saturating_sub(last_delivery.map_or(0, |p| p.quarantined))
                            }),
                            delivery_now.map(|s| {
                                s.replay_failed
                                    .saturating_sub(last_delivery.map_or(0, |p| p.replay_failed))
                            }),
                        );
                        let delivery_degraded = delivery_now.map_or(0, |s| {
                            s.dropped
                                .saturating_sub(last_delivery.map_or(0, |p| p.dropped))
                        }) > 0;
                        let reconciliation = loaded.reconcile_bpf();
                        if !reconciliation.detached_cgroup_links.is_empty() {
                            loaded.mark_egress_cgroups_detached();
                        }
                        let mut sensor_claims = vec![
                            telemetry::CoverageClaim::verified(
                                "lsm_hook_attachment",
                                !loaded.lsm_hooks.complete(),
                            ),
                            telemetry::CoverageClaim::verified(
                                "optional_hook_attachment",
                                !loaded.optional_hook_warnings.is_empty(),
                            ),
                            telemetry::CoverageClaim::verified(
                                "network_hook_attachment",
                                !(loaded.network_hooks.connect_pair_complete()
                                    && loaded.network_hooks.accept_pair_complete()),
                            ),
                            telemetry::CoverageClaim::verified("tamper_shaped_observation", false),
                        ];
                        sensor_claims.extend(reconciliation.claims());
                        let live = telemetry::TelemetryReport::live(
                            telemetry::RingLoss::unknown(),
                            pipeline,
                            delivery_degraded,
                            true,
                            &sensor_claims,
                        );
                        d.set_sensor_health(&live);
                    }
                }
            }

            // Phase 7: sample the egress counters on the same cadence as the
            // ring counters. The four numbers answer four different questions:
            // "a rule matched and allowed" (an explicit ALLOW entry), "a DENY
            // matched but SHADOW let it through", "an ARMED DENY really refused
            // an operation", and "a rule insert was refused so coverage is
            // incomplete". Only the third is a block, and the first two are
            // reported separately so a shadow hit can never be misread as a
            // denial. With egress disabled these counters stay at zero and
            // nothing is logged — a disabled feature must not look active.
            if loaded.egress_runtime().enabled {
                match loaded.egress_stats() {
                    Ok(s) => {
                        let verdict = if s.has_verified_denial() {
                            "VERIFIED DENIAL(S) — an armed rule returned -EPERM"
                        } else if s.hit_deny > 0 {
                            "SHADOW would-deny hit(s) — traffic was allowed through"
                        } else {
                            "no DENY match in this window"
                        };
                        log::debug!(
                            "egress: allow_hit={} shadow_deny={} armed_denied={} map_full={} \
                             ({verdict})",
                            s.hit_allow,
                            s.hit_deny,
                            s.denied,
                            s.map_full,
                        );
                        if s.map_full > 0 {
                            log::warn!(
                                "egress: {} rule insert(s) were refused by the kernel map — \
                                 the exact-policy coverage is INCOMPLETE, not fully enforced",
                                s.map_full
                            );
                        }
                    }
                    Err(e) => {
                        // An unreadable counter is unknown, never zero — the
                        // same discipline as the ring-drop counter above.
                        log::warn!("egress: counters unreadable ({e}); disposition UNKNOWN");
                    }
                }
            }

            // W-05: delivery health, on the same tick and for the same reason as
            // the ring-drop report — the failure this exists to break is silence.
            // A non-empty spool means findings exist that WardenCloud has not seen;
            // a non-zero `lost` means some never will. Both are stated plainly
            // rather than folded into one "bridge: ok".
            if let Some(d) = &deliverer {
                let s = d.stats();
                let lost_now = s
                    .dropped
                    .saturating_sub(last_delivery.map_or(0, |p| p.dropped));
                if lost_now > 0 {
                    log::error!(
                        "bridge: {lost_now} finding(s) LOST in the last {}s — never accepted by \
                         WardenCloud and not on disk ({total} lost since start). The spool is full, \
                         or cannot be written; see the preceding spool error. The platform's \
                         record of this host now has gaps.",
                        PROTECT_REFRESH.as_secs(),
                        total = s.dropped,
                    );
                }
                // Self-observability: the same degradation the journal reports
                // is also shipped to WardenCloud as a finding, so a sensor whose
                // uplink is failing does not look like a healthy quiet host.
                // Only on a tick where something actually changed — a healthy
                // steady state mints no row. The finding takes the ordinary
                // enqueue path: if the bridge is what is broken, it spools and
                // waits exactly like any other finding.
                if let Some(prev) = last_delivery {
                    if let Some(mut f) = s.self_finding(&prev) {
                        detector.seal_and_attach_audit(&mut f);
                        #[cfg(feature = "enterprise")]
                        siem_exporter.emit_finding(&f, &hostname);
                        d.enqueue(&f, crate::respond::Action::Observed);
                    }
                }
                last_delivery = Some(s);
                if s.pending_on_disk > 0 {
                    log::warn!(
                        "bridge: WardenCloud has not accepted {} finding(s) — {} bytes buffered on \
                         disk, {} waiting in memory. Retrying with backoff; nothing is lost \
                         unless the spool fills.",
                        s.pending_on_disk,
                        s.spool_bytes,
                        s.queue_depth,
                    );
                } else {
                    log::debug!("bridge: uplink healthy — {}", s.summary());
                }
            }

            // The pull path, on the same tick and for the same reason as the two
            // reports above: the failure it exists to break is a quiet one. A
            // listener that predates this process, or one whose record was lost to
            // a full ring, produces no journal line ever — and the journal cannot
            // tell "nothing is listening" from "nothing was listening while I was
            // watching". Its own interval gates it, so a 10s tick loop can carry a
            // 5-minute snapshot without either number moving the other.
            // Drain any completed background network snapshot reports without blocking.
            while let Ok((report, notes, report_policy)) = net_snap_res_rx.try_recv() {
                for note in notes {
                    log::warn!("{note}");
                }
                for line in report.lines(&report_policy) {
                    // `info`, not `debug`: these lines are the evidence that the
                    // pull path ran and what it found. A coverage report nobody can
                    // see at a default log level is the silence N-11 describes.
                    log::info!("{line}");
                }
            }
            let snap_policy = &detector.config().network_snapshot;
            let now = Instant::now();
            if snap.due(snap_policy, now) {
                match net_snap_req_tx.try_send((snap_policy.clone(), snap.sightings(), now)) {
                    Ok(()) => snap.mark_dispatched(now),
                    Err(std::sync::mpsc::TrySendError::Full(_)) => {
                        log::debug!("net_snap background worker busy; deferring tick");
                    }
                    Err(std::sync::mpsc::TrySendError::Disconnected(_)) => {
                        log::warn!("net_snap background worker disconnected");
                        snap.mark_dispatched(now);
                    }
                }
            }

            // The cumulative counters (N-05) ride the same refresh loop and gate
            // on their own interval, exactly as the pull path above does — the
            // failure they exist to break is the same silence. A cgroup that moved
            // 4 GB while nobody read the map is indistinguishable from one that
            // moved nothing unless the read happens on a cadence and says which of
            // the two it was. Skipped entirely when policy has them off, so an
            // intentionally uncounted host never prints an empty report.
            let vol_policy = &detector.config().net_volume;
            if vol_policy.enabled
                && last_volume.elapsed() >= Duration::from_secs(vol_policy.interval_secs)
            {
                last_volume = Instant::now();
                // One walk per tick, bounded by policy: it names the ids, it does
                // not decide whether they were counted.
                let paths =
                    net_vol::cgroup_paths(&vol_policy.cgroup_root, vol_policy.cgroup_walk_max);
                match loaded.net_volume_totals(&paths) {
                    Ok(totals) => {
                        let (rows, gone) =
                            volume_sampler.tick(&totals, vol_policy.report_min_bytes);
                        let now_vol_ns = monotonic_now_ns();
                        for row in &rows {
                            let cg_label = row.cgroup.as_deref().unwrap_or("unknown-cgroup");
                            if let Some(exfil_finding) = detector.evaluate_volume_exfil(
                                cg_label,
                                row.delta.bytes_out,
                                row.delta.bytes_in,
                                now_vol_ns,
                            ) {
                                emit_auxiliary_finding(
                                    &exfil_finding,
                                    &deliverer,
                                    #[cfg(feature = "enterprise")]
                                    &siem_exporter,
                                    #[cfg(feature = "enterprise")]
                                    &hostname,
                                    &mut log_throttle,
                                    &mut stats,
                                );
                            }
                        }
                        let moved = rows.len();
                        let mut shown = rows;
                        shown.truncate(vol_policy.max_rows_per_tick);
                        // `info`, like the snapshot lines: this is the evidence the
                        // counter ran and what it saw, and a report nobody reads at
                        // the default level is the thing the whole sensor replaced.
                        log::info!("{}", net_vol::tick_line(&shown, moved, &totals, &gone));
                        // The one state this sensor must never leave ambiguous.
                        // An empty map and a host that moved nothing print the same
                        // quiet tick, so when NO bump has ever landed the two are
                        // distinguished by the only evidence available: whether the
                        // programs are attached at all. Attached-but-silent is an
                        // idle host; not-attached is a counter that will read zero
                        // for as long as this process lives, which an operator who
                        // just enabled it needs told in those words.
                        if totals.bumps == 0 && totals.rows.is_empty() {
                            if totals.hooks.all_attached() {
                                log::warn!(
                                    "net_volume: enabled and all 6 hooks attached, but 0 bumps \
                                     since start — nothing has sent or received a byte through \
                                     tcp_sendmsg/tcp_cleanup_rbuf/udp_sendmsg/udp_recvmsg since \
                                     this agent started. Trusting this as an idle host depends on \
                                     the hooks being real; a host that moves traffic and still \
                                     shows this line is a kernel the fexit attach did not take."
                                );
                            } else {
                                log::warn!(
                                    "net_volume: enabled but NO cgroup has ever been counted \
                                     ({} hook(s) attached) — the totals will stay empty this \
                                     run regardless of traffic.",
                                    totals.hooks.attached_count()
                                );
                            }
                        }
                        if let Some(missing) = totals.hooks.missing_claim() {
                            // Repeated on purpose. The startup line states it once
                            // and scrolls away; a total read weeks later has to
                            // carry its own caveat or it becomes a measurement.
                            log::warn!(
                                "net_volume: this report is INCOMPLETE — {missing} did not \
                                 attach, so those directions contributed nothing above."
                            );
                        }
                        if totals.refused > 0 {
                            log::warn!(
                                "net_volume: {} bump(s) refused for want of a map slot \
                                 (max {} cgroups) — bytes moved on this host that are in NO \
                                 total above. The map is a bound, not a census.",
                                totals.refused,
                                loader::NET_VOLUME_MAX
                            );
                        }
                    }
                    Err(e) => log::warn!(
                        "net_volume: totals unreadable ({e}); the volume moved in this window is \
                         UNKNOWN, not zero."
                    ),
                }
            }
        }

        // Block for events (or wake on the slice to re-check flags/refresh).
        if let Err(e) = epfd.wait(POLL_SLICE_MS) {
            log::error!("epoll wait failed: {e}");
            break;
        }

        let live_q_mode = if !cloud_emergency_disarmed
            && detector.config().mode == Mode::Enforce
            && loaded.egress_runtime().enabled
            && loaded.egress_runtime().armed
        {
            quarantine::QuarantineMode::Armed
        } else {
            quarantine::QuarantineMode::Shadow
        };
        let prev_q_mode = quarantine_ctrl.mode();
        if prev_q_mode == quarantine::QuarantineMode::Armed
            && live_q_mode != quarantine::QuarantineMode::Armed
        {
            // BUG-01 + RASA-104: Flush ONLY dynamic quarantine rules on Armed -> Shadow
            // transitions so host containment (`u32::MAX` / `SHUN_REASON_CONTAINMENT`)
            // and DNS pins remain intact.
            let flushed_q =
                quarantine_ctrl.emergency_disarm_all(Some(loaded.egress_policy_map_ungated()));
            let flushed_lpm = quarantine_ctrl.emergency_disarm_lpm(Some(loaded.lpm_maps_ungated()));
            let flushed_xdp = loaded.xdp_clear_quarantine_shuns();
            if flushed_q > 0 || flushed_lpm > 0 || flushed_xdp > 0 {
                log::info!(
                    "quarantine: disarmed Armed->Shadow and flushed {flushed_q}+{flushed_lpm}lpm+{flushed_xdp}xdp quarantine rule(s)"
                );
            }
        }
        quarantine_ctrl.set_mode(live_q_mode);
        if prev_q_mode != quarantine::QuarantineMode::Armed
            && live_q_mode == quarantine::QuarantineMode::Armed
        {
            let q_now = monotonic_now_ns();
            let shunt_targets = quarantine_ctrl.prune_and_collect_shun_targets(q_now);
            let resynced = quarantine_ctrl.sync_active_to_map(loaded.armed_egress_policy_map());
            let resynced_lpm = quarantine_ctrl.sync_ttl_lpm(loaded.armed_lpm_maps());
            let mut resynced_xdp = 0usize;
            if !cloud_emergency_disarmed && detector.config().xdp.enabled && loaded.xdp_effective()
            {
                for (ip, exp) in shunt_targets {
                    if loaded
                        .xdp_upsert_shun_ip(ip, exp, xdp::SHUN_REASON_QUARANTINE)
                        .is_ok()
                    {
                        resynced_xdp += 1;
                    }
                }
            }
            if resynced > 0 || resynced_lpm > 0 || resynced_xdp > 0 {
                log::info!(
                    "quarantine: armed and synced {resynced}+{resynced_lpm}lpm+{resynced_xdp}xdp active rule(s) to kernel maps"
                );
            }
        }
        let mut pending_quarantine: Vec<(serde_json::Value, u64)> = Vec::new();

        // Drain up to MAX_RING_BATCH events per loop slice so floods cannot starve
        // signal handling, timers, DPI tap polling, or quarantine TTL checks.
        const MAX_RING_BATCH: usize = 512;
        let mut drained = 0usize;
        while drained < MAX_RING_BATCH {
            let Some(item) = loaded.events.next() else {
                break;
            };
            drained += 1;
            stats.received += 1;
            let Some(event) = RawEvent::decode(&item) else {
                stats.undecodable += 1;
                continue;
            };
            // The pull path keeps its own account of what the sensors said, so the
            // next snapshot can name the sockets they never explained. Fed for
            // every decoded record, judged or not — see `Reconciler::note`.
            snap.note(&event);
            // The verdict sensor (N-02) has one consumer in this build: the journal.
            // That is a statement about the build, not an oversight — `judge` raises no
            // finding for this record because the dial-time CONNECT record already owns
            // the egress finding, and the path that would take `conn_state` is the
            // platform's flow ingest, which is not wired here. Until it is, this line is
            // how a live host shows the kretprobe pair fired and paired at all. Debug
            // level: a completed dial is routine, and a routine line per dial on a 2-CPU
            // box is the log flood this pipeline was tuned to avoid.
            if let Some(outcome) = event.connect_outcome {
                log::debug!(
                    "egress verdict: pid {} ({}) dialed {} -> {}{}",
                    event.actor_pid,
                    event.comm,
                    event.dest.as_deref().unwrap_or("(endpoint not decodable)"),
                    outcome.as_str(),
                    match outcome.conn_state_hint() {
                        Some(state) => format!(" (conn_state={state})"),
                        None => String::new(),
                    }
                );
            }
            // The accept sensor (N-03's inbound half) has the same single consumer in
            // this build: the journal, and again that is a statement about the build.
            // `judge` returns None for FLOW because an accepted connection on a host
            // whose job is serving them is routine — the deployment host measured ≈3.9
            // accepts/s in a quiet window, so a finding per accept is the flood this
            // pipeline was tuned away from, and the judgement worth making ("this peer
            // is not one of that listener's sanctioned peers") needs the platform's
            // allowlist. Debug level for the same volume reason. The line is what
            // proves on a live host that the pair fired, paired, and decoded.
            if let Some(flow) = event.flow {
                let netns = match (flow.netns_ino, own_netns) {
                    (0, _) => "netns unreadable in-kernel".to_string(),
                    (ino, Some(mine)) if ino == mine => format!("{ino} (this namespace)"),
                    (ino, Some(_)) => format!("{ino} (NOT enumerable from /proc/net here)"),
                    (ino, None) => format!("{ino} (agent namespace unknown)"),
                };
                log::debug!(
                    "inbound flow: pid {} ({}) accepted {} on port {}{} via {}",
                    event.actor_pid,
                    event.comm,
                    event.dest.as_deref().unwrap_or("(endpoint not decodable)"),
                    flow.local_port,
                    match event.protocol {
                        Some(p) => format!("/{}", p.as_str()),
                        None => String::new(),
                    },
                    netns
                );
            }
            // One event can produce a normal finding, a persistence-lifecycle
            // finding, both, or neither. Drain the tracker unconditionally —
            // an early `continue` here would strand a chain advance that the
            // ordinary judges intentionally do not report.
            // Phase 5: one seam, one fixed order. The detector owns the
            // primary verdict and the two bounded supplemental trackers; this
            // call drains all of them through the same `Finding` stream so no
            // branch can be skipped and no signal is judged a second time.
            // P1 #13 (R-11) + RC7-091: Event-driven Guard inode refresh when a File event OR
            // write/setattr/unlink/rename Access event (OverlayFS copy-up) touches a guarded/sensitive path.
            // R24-T2-03 + R26-T1-05: Enforce a leading '/' path-segment boundary when
            // matching leaves against guarded/sensitive paths, and restrict Kind::Access
            // refreshes to events whose filename matches a watched path or parent directory
            // (with a 500ms debounce so benign host writes cannot churn the main loop).
            let matches_guarded_leaf = |raw_name: &str| -> bool {
                if raw_name.is_empty() {
                    return false;
                }
                let leaf = raw_name.rsplit('/').next().unwrap_or(raw_name);
                if leaf.is_empty() {
                    return false;
                }
                let path_matches = |p: &str| -> bool {
                    p == raw_name
                        || p == leaf
                        || (p.ends_with(leaf)
                            && p.as_bytes().get(p.len().saturating_sub(leaf.len() + 1))
                                == Some(&b'/'))
                };
                let cfg_ref = detector.config();
                cfg_ref
                    .enforce
                    .guarded_files
                    .iter()
                    .any(|g| path_matches(&g.path))
                    || cfg_ref
                        .sensitive_files
                        .files
                        .iter()
                        .any(|s| path_matches(&s.path))
            };
            let triggers_guard_refresh =
                if event.kind == events::Kind::File && !event.filename.is_empty() {
                    matches_guarded_leaf(&event.filename)
                } else if event.kind == events::Kind::Access {
                    event.access.as_ref().is_some_and(|a| {
                        !a.denied
                            && ((a.intent & events::WARDEN_INTENT_WRITE) != 0
                                || matches!(
                                    a.hook,
                                    events::AccessHook::Setattr
                                        | events::AccessHook::Unlink
                                        | events::AccessHook::Rename
                                ))
                            && (event.filename.is_empty() || matches_guarded_leaf(&event.filename))
                    })
                } else {
                    false
                };
            if triggers_guard_refresh
                && last_guard_event_refresh.elapsed() >= Duration::from_millis(500)
            {
                pending_guard_refresh_path = Some(if event.filename.is_empty() {
                    "<access_copyup>".to_string()
                } else {
                    event.filename.clone()
                });
            }
            if event.kind == events::Kind::ProcExit {
                behav_edns.on_exit(event.actor_pid);
            }
            let findings = detector.judge_and_drain(&event);

            for finding in findings {
                stats.findings += 1;

                let action = if cloud_emergency_disarmed {
                    respond::Action::Observed
                } else {
                    responder.act_with_protect(
                        &finding,
                        &protected,
                        Some(&detector.config().protect),
                    )
                };
                if finding.detail.get("containment_proposal").is_some() {
                    pending_quarantine.push((finding.detail.clone(), finding.source_ts_ns));
                }
                // Enqueue first so the local line can carry the same stable event id
                // as the remote envelope. The journal gets an allowlisted summary;
                // `Finding.summary`/`detail` remain in the remote record only.
                #[cfg(feature = "enterprise")]
                siem_exporter.emit_finding(&finding, &hostname);
                let event_id = deliverer.as_ref().map(|d| d.enqueue(&finding, action));
                if log_throttle.admit_with_severity(
                    finding.process.pid,
                    finding.event_type_str(),
                    Instant::now(),
                    finding.severity == detect::Severity::Critical,
                ) {
                    log::warn!(
                        "{}",
                        safe_log::FindingLog::new(
                            event_id.as_deref(),
                            finding.severity_str(),
                            finding.event_type_str(),
                            action.as_str(),
                            finding.process.pid,
                        )
                    );
                } else {
                    stats.suppressed_logs += 1;
                }
            }
        }
        if let Some(changed_path) = pending_guard_refresh_path.take() {
            let mut guarded = guard::resolve_with(
                &detector.config().enforce.guarded_files,
                &detector.config().sensitive_files.files,
            );
            guard::enroll_canary_observe_inodes(
                &mut guarded,
                &detector.config().file_rules.watch_names,
            );
            guard::enroll_self_cgroup_control_guards(&mut guarded);
            let tracked_guard_paths = configured_guard_paths(detector.config());
            // R27-T3-03: Always run sync_guarded_storage_paths on event-driven
            // refresh even if stale-key removal reported an error, and emit SelfDegraded.
            let mut ev_guard_errs: Vec<String> = Vec::new();
            if let Err(e) = loaded.sync_guarded_inodes(&guarded, &tracked_guard_paths) {
                log::warn!("event-driven sync_guarded_inodes failed: {e}");
                ev_guard_errs.push(format!("guarded_inodes: {e}"));
            } else if loaded.last_guarded_inodes_overflow() > 0 {
                ev_guard_errs.push(format!(
                    "guarded_inodes capacity overflow ({} inode(s) dropped)",
                    loaded.last_guarded_inodes_overflow()
                ));
            }
            if let Err(e) = loaded.sync_guarded_storage_paths(
                &detector.config().enforce.guarded_files,
                &detector.config().sensitive_files.files,
                &guarded,
            ) {
                log::error!("event-driven sync_guarded_storage_paths failed: {e}");
                ev_guard_errs.push(format!("guarded_inode_storage: {e}"));
            }
            if ev_guard_errs.is_empty() {
                log::info!(
                    "guard: event-driven inode refresh completed for `{changed_path}` ({} guarded inode(s))",
                    guarded.len()
                );
            } else if let Some(ref d) = deliverer {
                let f = detect::Finding {
                    source_ts_ns: monotonic_now_ns(),
                    event_type: detect::FindingType::SelfDegraded,
                    severity: detect::Severity::High,
                    summary: format!(
                        "event-driven guarded-inode sync degraded for `{changed_path}`: {}",
                        ev_guard_errs.join("; ")
                    ),
                    detail: serde_json::json!({
                        "reason": "event_guard_sync_degraded",
                        "path": changed_path,
                        "errors": ev_guard_errs,
                    }),
                    process: detector.resolve_process_for_pid(std::process::id()),
                    target_pid: None,
                    wants_kill: false,
                };
                let _ = d.enqueue(&f, respond::Action::Observed);
            }
            last_guard_event_refresh = Instant::now();
        }
        if loaded.wire_tap_any_attached {
            let mut wire_budget = 0usize;
            while wire_budget < 256 {
                let decoded = {
                    let Some(item) = loaded.wire_meta_ring.next() else {
                        break;
                    };
                    wire_tap::WireMetaRecord::decode(&item)
                };
                wire_budget += 1;
                let Some(rec) = decoded else {
                    continue;
                };
                let peer_str = rec.peer_ip.to_string();
                let wire_proc = if rec.pid > 0 {
                    detector.resolve_process_for_pid(rec.pid)
                } else {
                    detect::ProcessInfo {
                        pid: 0,
                        ppid: 0,
                        uid: rec.uid,
                        comm: format!("cg:{}", rec.cgroup_id),
                        exe: None,
                        cmdline: None,
                        cgroup: Some(format!("cgroup_id:{}", rec.cgroup_id)),
                        starttime: None,
                    }
                };
                if rec.hint == wire_tap::WireProtoHint::DnsIngress && rec.sport == 53 {
                    if dns_pin_engine.record_dns_truncation(&rec) {
                        log::warn!(
                            "wire_tap [dns_truncated]: pid={} cgroup={} resolver={} wire_len={} captured={} total_truncated={}",
                            rec.pid,
                            rec.cgroup_id,
                            peer_str,
                            rec.wire_len,
                            rec.payload.len(),
                            dns_pin_engine.truncated_dns_count()
                        );
                    }
                    // W8-HI-13: For TCP DNS (proto == 6), reassemble split length
                    // prefixes and drain all RFC 7766 pipelined DNS messages.
                    let dns_sets: Vec<wire_tap::DnsAnswerSet> = if rec.proto == 6 {
                        tcp_dns_assembler.push_tcp_chunk_for_dir(
                            true,
                            rec.socket_cookie,
                            rec.peer_ip,
                            rec.cgroup_id,
                            &rec.payload,
                            rec.ts_ns,
                        )
                    } else {
                        wire_tap::parse_dns_answers(&rec.payload, rec.proto)
                            .into_iter()
                            .collect()
                    };
                    for ans in dns_sets {
                        // R46-T3-02: Never mutate kernel LPM deny maps from wire_tap
                        // DNS pinning while cloud_emergency_disarmed is latched.
                        let pin_lpm_maps = if cloud_emergency_disarmed {
                            None
                        } else {
                            loaded.armed_lpm_maps()
                        };
                        if let Some(pin_out) = dns_pin_engine.apply_dns_answers_scoped(
                            rec.peer_ip,
                            rec.cgroup_id,
                            &ans,
                            rec.ts_ns,
                            pin_lpm_maps,
                        ) {
                            log::warn!(
                                "wire_tap [dns_pin enforce={}]: {} -> {} IP(s) (ttl={}s, skipped_protected={})",
                                pin_out.enforced,
                                pin_out.domain,
                                pin_out.pinned_ips.len(),
                                pin_out.ttl_secs,
                                pin_out.skipped_protected
                            );
                        }
                    }
                } else if rec.hint == wire_tap::WireProtoHint::QuicInitial {
                    if let Some(qdeep) = coverage_upgrade::parse_quic_deep(&rec.payload, rec.dport)
                    {
                        if qdeep.anomalous {
                            log::warn!(
                                "wire_tap [quic_anomalous]: pid={} cookie={} peer={}:{} ver={} (0x{:08x}) dcid={} token={}B conf={:?}",
                                rec.pid,
                                rec.socket_cookie,
                                peer_str,
                                rec.dport,
                                qdeep.version_label,
                                qdeep.version,
                                qdeep.dcid_hex,
                                qdeep.token_len,
                                qdeep.confidence
                            );
                        } else {
                            log::debug!(
                                "wire_tap [quic]: pid={} cookie={} peer={}:{} ver={} dcid={} scid={} token={}B payload={}B conf={:?}",
                                rec.pid,
                                rec.socket_cookie,
                                peer_str,
                                rec.dport,
                                qdeep.version_label,
                                qdeep.dcid_hex,
                                qdeep.scid_hex,
                                qdeep.token_len,
                                qdeep.payload_len,
                                qdeep.confidence
                            );
                        }
                    }
                }
                let proto_str = if rec.proto == 17 { "udp" } else { "tcp" };
                let sock_life = sock_lifecycle.observe(
                    rec.socket_cookie,
                    blind_spots::AnchoredActor {
                        pid: wire_proc.pid,
                        starttime: wire_proc.starttime,
                        uid: wire_proc.uid,
                        comm: wire_proc.comm.clone(),
                        cgroup: wire_proc.cgroup.clone(),
                    },
                    Some(wire_proc.ppid),
                    rec.ts_ns,
                );
                if sock_life.confidence == blind_spots::AttributionConfidence::SharedOrTransferred {
                    log::warn!(
                        "wire_tap [shared_socket]: cookie={} creator_pid={} ({}) last_actor_pid={} ({}) peer={}:{} shared_pids={:?}",
                        rec.socket_cookie,
                        sock_life.creator.pid,
                        sock_life.creator.comm,
                        sock_life.last_actor.pid,
                        sock_life.last_actor.comm,
                        peer_str,
                        rec.dport,
                        sock_life.shared_actor_pids
                    );
                }
                // Reassemble fragmented/truncated TLS ClientHello & QUIC Initial streams (bounded 2048B/flow).
                let (effective_payload, frags_merged) = if matches!(
                    rec.hint,
                    wire_tap::WireProtoHint::TlsHello | wire_tap::WireProtoHint::QuicInitial
                ) {
                    flow_reassembler.ingest(
                        rec.socket_cookie,
                        &peer_str,
                        rec.dport,
                        rec.proto,
                        &rec.payload,
                        rec.ts_ns,
                    )
                } else {
                    (rec.payload.clone(), 1)
                };
                let tls_insp = if rec.hint == wire_tap::WireProtoHint::TlsHello {
                    let insp = blind_spots::inspect_tls_handshake(&effective_payload);
                    if matches!(
                        insp.confidence,
                        blind_spots::TlsParseConfidence::EncryptedClientHelloEch
                            | blind_spots::TlsParseConfidence::TruncatedOrFragmented
                    ) || frags_merged > 1
                    {
                        log::info!(
                            "wire_tap [tls_confidence={:?} ech={} frags={}]: pid={} ({}) peer={}:{} outer_sni={:?} alpn={:?} buf={}B",
                            insp.confidence,
                            insp.ech_present,
                            frags_merged,
                            wire_proc.pid,
                            wire_proc.comm,
                            peer_str,
                            rec.dport,
                            insp.sni,
                            insp.alpn_protocols,
                            effective_payload.len()
                        );
                    }
                    Some(insp)
                } else {
                    None
                };
                let tls_conf = tls_insp.as_ref().map(|i| i.confidence);
                let live_sni = tls_insp.as_ref().and_then(|i| i.sni.as_deref());
                let live_alpn: &[String] = tls_insp
                    .as_ref()
                    .map(|i| i.alpn_protocols.as_slice())
                    .unwrap_or(&[]);
                if rec.dport == 53 || rec.sport == 53 {
                    behav_edns.record_port53_anchored(
                        wire_proc.pid,
                        wire_proc.starttime,
                        rec.ts_ns,
                    );
                }
                let encrypted_dns = blind_spots::classify_encrypted_dns_deep(
                    proto_str,
                    &peer_str,
                    rec.dport,
                    live_sni,
                    live_alpn,
                    Some(&effective_payload),
                )
                .or_else(|| {
                    behav_edns.observe_small_443_exchange_anchored(
                        wire_proc.pid,
                        wire_proc.starttime,
                        &peer_str,
                        rec.dport,
                        effective_payload.len(),
                        rec.ts_ns,
                    )
                });
                if let Some(edns) = encrypted_dns {
                    log::info!(
                        "wire_tap [encrypted_dns={edns:?}]: pid={} ({}) peer={}:{} sni={:?} alpn={:?} cookie={} attr={:?}",
                        wire_proc.pid,
                        wire_proc.comm,
                        peer_str,
                        rec.dport,
                        live_sni,
                        live_alpn,
                        rec.socket_cookie,
                        sock_life.confidence
                    );
                }
                #[cfg(feature = "network")]
                net_sketch.record_flow(
                    wire_proc.pid,
                    &wire_proc.comm,
                    &peer_str,
                    rec.dport,
                    proto_str,
                    rec.socket_cookie,
                );
                // W8-H10: Pass reassembled `effective_payload` (not raw `&rec.payload`)
                // to DPI, deferring still-fragmented TLS ClientHellos until reassembly
                // finishes or hits the 4-segment cap, and strip the 2-byte RFC 1035 TCP
                // length prefix on DNS-over-TCP frames.
                let defer_tls_frag = rec.hint == wire_tap::WireProtoHint::TlsHello
                    && tls_conf == Some(blind_spots::TlsParseConfidence::TruncatedOrFragmented)
                    && frags_merged < 16
                    && effective_payload.len() < dpi_meta::MAX_PAYLOAD_BYTES;
                // W8-HI-13: For TCP/53 (egress queries & ingress responses), reassemble
                // split 2-byte length prefixes and inspect ALL pipelined DNS frames via DPI.
                let tcp_dns_frames: Vec<Vec<u8>> = if rec.proto == 6
                    && matches!(
                        rec.hint,
                        wire_tap::WireProtoHint::DnsEgress | wire_tap::WireProtoHint::DnsIngress
                    ) {
                    // W8-HI-13: Direction is an explicit key component (not a
                    // bit-flip on the opaque 64-bit cookie, which could collide
                    // with another flow's real cookie).
                    tcp_dns_dpi_assembler.push_tcp_raw_frames_for_dir(
                        rec.hint == wire_tap::WireProtoHint::DnsIngress,
                        rec.socket_cookie,
                        rec.peer_ip,
                        rec.cgroup_id,
                        &effective_payload,
                        rec.ts_ns,
                    )
                } else {
                    Vec::new()
                };
                let dpi_slice: &[u8] = if let Some(first) = tcp_dns_frames.first() {
                    first.as_slice()
                } else if rec.proto == 6
                    && matches!(
                        rec.hint,
                        wire_tap::WireProtoHint::DnsEgress | wire_tap::WireProtoHint::DnsIngress
                    )
                {
                    // Incomplete TCP/53 fragment buffered in tcp_dns_dpi_assembler; wait for completion.
                    &[]
                } else {
                    &effective_payload
                };
                // W8-M37: Build wire-tap attribution/TLS/encrypted-DNS metadata
                // *before* calling inspect_wire_payload_with_extra so all detail
                // keys are sealed inside audit_chain::seal_and_attach_audit().
                let mut wt_extra = serde_json::Map::new();
                wt_extra.insert(
                    "socket_attribution_confidence".to_string(),
                    serde_json::json!(sock_life.confidence),
                );
                wt_extra.insert(
                    "socket_creator_pid".to_string(),
                    serde_json::json!(sock_life.creator.pid),
                );
                if let Some(edns) = encrypted_dns {
                    wt_extra.insert("encrypted_dns".to_string(), serde_json::json!(edns));
                }
                if let Some(conf) = tls_conf {
                    wt_extra.insert("tls_parse_confidence".to_string(), serde_json::json!(conf));
                }
                let wire_proto = match rec.hint {
                    wire_tap::WireProtoHint::DnsEgress | wire_tap::WireProtoHint::DnsIngress => {
                        dpi_meta::WireProtocol::Dns
                    }
                    wire_tap::WireProtoHint::TlsHello => dpi_meta::WireProtocol::Tls,
                    wire_tap::WireProtoHint::QuicInitial => dpi_meta::WireProtocol::Quic,
                };
                let is_dns_hint = matches!(
                    rec.hint,
                    wire_tap::WireProtoHint::DnsEgress | wire_tap::WireProtoHint::DnsIngress
                );
                // W8-HI-13: If RFC 7766 pipelining yielded >1 TCP/53 frame in this
                // segment, inspect frames #2..N in addition to frame #1 and route
                // them through the same delivery/logging/containment handling.
                for extra_frame in tcp_dns_frames.iter().skip(1) {
                    if let Some(extra_f) = detector.inspect_wire_payload_typed(
                        &wire_proc,
                        &peer_str,
                        Some(rec.dport),
                        Some(wire_proto),
                        extra_frame,
                        rec.ts_ns,
                        Some(&wt_extra),
                    ) {
                        if !is_dns_hint && extra_f.detail.get("containment_proposal").is_some() {
                            #[cfg(feature = "network")]
                            net_sketch.record_flood_suspect(rec.peer_ip);
                            pending_quarantine.push((extra_f.detail.clone(), extra_f.source_ts_ns));
                        }
                        emit_auxiliary_finding(
                            &extra_f,
                            &deliverer,
                            #[cfg(feature = "enterprise")]
                            &siem_exporter,
                            #[cfg(feature = "enterprise")]
                            &hostname,
                            &mut log_throttle,
                            &mut stats,
                        );
                    }
                }
                if let Some(dpi_f) = if defer_tls_frag || dpi_slice.is_empty() {
                    None
                } else {
                    detector.inspect_wire_payload_typed(
                        &wire_proc,
                        &peer_str,
                        Some(rec.dport),
                        Some(wire_proto),
                        dpi_slice,
                        rec.ts_ns,
                        Some(&wt_extra),
                    )
                } {
                    if !is_dns_hint && dpi_f.detail.get("containment_proposal").is_some() {
                        #[cfg(feature = "network")]
                        net_sketch.record_flood_suspect(rec.peer_ip);
                        pending_quarantine.push((dpi_f.detail.clone(), dpi_f.source_ts_ns));
                    }
                    emit_auxiliary_finding(
                        &dpi_f,
                        &deliverer,
                        #[cfg(feature = "enterprise")]
                        &siem_exporter,
                        #[cfg(feature = "enterprise")]
                        &hostname,
                        &mut log_throttle,
                        &mut stats,
                    );
                }
            }
        }
        if let Some(ref tap) = dpi_tap {
            let dpi_now_ns = monotonic_now_ns();
            for pkt in tap.poll_packets(32, dpi_now_ns) {
                let dpi_proc = detector.resolve_process_for_pid(pkt.pid);
                if let Some(dpi_f) = detector.inspect_wire_payload(
                    &dpi_proc,
                    &pkt.dest_ip,
                    pkt.dest_port,
                    &pkt.payload,
                    pkt.ts_ns,
                ) {
                    if dpi_f.detail.get("containment_proposal").is_some() {
                        pending_quarantine.push((dpi_f.detail.clone(), dpi_f.source_ts_ns));
                    }
                    emit_auxiliary_finding(
                        &dpi_f,
                        &deliverer,
                        #[cfg(feature = "enterprise")]
                        &siem_exporter,
                        #[cfg(feature = "enterprise")]
                        &hostname,
                        &mut log_throttle,
                        &mut stats,
                    );
                }
            }
            let (unauth_drops, malformed_drops) = tap.drop_counts();
            if unauth_drops > last_dpi_unauth_drops {
                let delta = unauth_drops - last_dpi_unauth_drops;
                last_dpi_unauth_drops = unauth_drops;
                let tamper_raw = detect::Finding {
                    source_ts_ns: dpi_now_ns,
                    event_type: detect::FindingType::SelfTamper,
                    severity: detect::Severity::High,
                    summary: format!(
                        "DPI Unix tap rejected {delta} unauthorized peer datagram(s) (total={unauth_drops})"
                    ),
                    detail: serde_json::json!({
                        "reason": "dpi_tap_unauthorized_peer",
                        "unauth_drops_delta": delta,
                        "unauth_drops_total": unauth_drops,
                        "mitre_techniques": "T1562.001",
                    }),
                    process: detect::ProcessInfo {
                        pid: std::process::id(),
                        ppid: 0,
                        uid: 0,
                        comm: "warden".into(),
                        exe: std::env::current_exe()
                            .ok()
                            .map(|p| p.to_string_lossy().into_owned()),
                        cmdline: None,
                        cgroup: None,
                        starttime: events::starttime_of(std::process::id()),
                    },
                    target_pid: None,
                    wants_kill: false,
                };
                if let Some(tamper_f) = detector.finalize_auxiliary_finding(tamper_raw) {
                    emit_auxiliary_finding(
                        &tamper_f,
                        &deliverer,
                        #[cfg(feature = "enterprise")]
                        &siem_exporter,
                        #[cfg(feature = "enterprise")]
                        &hostname,
                        &mut log_throttle,
                        &mut stats,
                    );
                }
            }
            if malformed_drops > last_dpi_malformed_drops {
                let delta = malformed_drops - last_dpi_malformed_drops;
                last_dpi_malformed_drops = malformed_drops;
                log::warn!(
                    "dpi: dropped {delta} malformed datagram(s) on unix tap (total={malformed_drops})"
                );
            }
        }
        #[cfg(feature = "enterprise")]
        if let Some(ref cc) = cloud_control_handle {
            // R24-T2-01: Bound cloud update/command processing per ringbuf loop
            // iteration so queued remote commands never starve eBPF event draining.
            const MAX_CLOUD_UPDATES_PER_TICK: usize = 4;
            let mut cloud_budget = 0usize;
            while cloud_budget < MAX_CLOUD_UPDATES_PER_TICK {
                let Ok(upd) = cc.updates_rx.try_recv() else {
                    break;
                };
                cloud_budget += 1;
                match upd {
                    cloud_sync::ControlPlaneUpdate::Bundle(b) => {
                        let etag = format!("\"{}\"", b.sha256_hex);
                        match detector.apply_signed_cloud_bundle(
                            &b.rules_toml,
                            &b.ioc_csv,
                            &b.exceptions_json,
                        ) {
                            Ok((r, i, ex)) => {
                                log::info!(
                                    "cloud_control: applied signed bundle {} v{} (tenant={}, scope={}/{}, rules={}, iocs={}, exceptions={})",
                                    b.bundle_id, b.version, b.tenant_id, b.scope_type, b.scope_id, r, i, ex
                                );
                                let _ = cc.receipt_tx.send(cloud_sync::ApplyReceipt::Bundle {
                                    bundle_id: b.bundle_id,
                                    version: b.version,
                                    etag,
                                    succeeded: true,
                                    error: None,
                                });
                            }
                            Err(e) => {
                                log::error!(
                                    "cloud_control: failed to apply verified bundle {}: {e}",
                                    b.bundle_id
                                );
                                let _ = cc.receipt_tx.send(cloud_sync::ApplyReceipt::Bundle {
                                    bundle_id: b.bundle_id,
                                    version: b.version,
                                    etag,
                                    succeeded: false,
                                    error: Some(e.to_string()),
                                });
                            }
                        }
                    }
                    cloud_sync::ControlPlaneUpdate::ShunDelta(delta) => {
                        let etag = format!("\"shun-v{}\"", delta.version);
                        let total = delta.entries.len();
                        if !detector.config().xdp.enabled
                            || !loaded.xdp_effective()
                            || cloud_emergency_disarmed
                        {
                            log::warn!(
                                "cloud_control: deferring EphemeralShunDelta {} v{} (xdp_enabled={}, emergency_disarmed={})",
                                delta.id,
                                delta.version,
                                detector.config().xdp.enabled,
                                cloud_emergency_disarmed
                            );
                            let _ = cc.receipt_tx.send(cloud_sync::ApplyReceipt::ShunDelta {
                                delta_id: delta.id,
                                version: delta.version,
                                etag,
                                status: cloud_sync::ShunApplyStatus::Deferred,
                                applied_entries: 0,
                                total_entries: total,
                            });
                        } else {
                            let now_ns = monotonic_now_ns();
                            let mut applied = 0usize;
                            for (cidr, ttl_secs, _reason) in &delta.entries {
                                let exp_ns =
                                    now_ns.saturating_add(ttl_secs.saturating_mul(1_000_000_000));
                                if loaded
                                    .xdp_upsert_shun_cidr(*cidr, exp_ns, xdp::SHUN_REASON_AUTO)
                                    .is_ok()
                                {
                                    applied += 1;
                                }
                            }
                            let status = if applied == total {
                                cloud_sync::ShunApplyStatus::Applied
                            } else {
                                cloud_sync::ShunApplyStatus::PartialFailed
                            };
                            log::warn!(
                                "cloud_control: EphemeralShunDelta {} v{} (tenant={}, {applied}/{total} CIDR entries into XDP, status={status:?})",
                                delta.id,
                                delta.version,
                                delta.tenant_id,
                            );
                            let _ = cc.receipt_tx.send(cloud_sync::ApplyReceipt::ShunDelta {
                                delta_id: delta.id,
                                version: delta.version,
                                etag,
                                status,
                                applied_entries: applied,
                                total_entries: total,
                            });
                        }
                    }
                    cloud_sync::ControlPlaneUpdate::Command(cmd) => {
                        let (succeeded, summary) = match cmd.action {
                            cloud_sync::RemoteAction::ReloadPolicy => {
                                reload.store(true, Ordering::Relaxed);
                                (true, "scheduled SIGHUP policy reload".to_string())
                            }
                            cloud_sync::RemoteAction::QuarantineIp { ip, ttl_secs } => {
                                let proposal = net_defense::propose_egress_containment(
                                    &ip,
                                    None,
                                    "cloud_remote_quarantine",
                                    ttl_secs,
                                );
                                let q_now = monotonic_now_ns();
                                let q_dec = quarantine_ctrl.evaluate_proposal(
                                    &proposal,
                                    q_now,
                                    loaded.armed_egress_policy_map(),
                                );
                                let accepted = matches!(
                                    q_dec.status,
                                    "armed_enforced"
                                        | "already_quarantined_ttl_refreshed"
                                        | "shadow_admitted"
                                );
                                let exp_ns =
                                    q_now.saturating_add(q_dec.ttl_secs.saturating_mul(1_000_000_000));
                                // RASA-029: Only push quarantine IPs into kernel LPM/XDP maps when NOT
                                // emergency-disarmed AND actively in Armed enforcement mode.
                                let armed_quarantine_enforced = !cloud_emergency_disarmed
                                    && q_dec.mode == quarantine::QuarantineMode::Armed
                                    && matches!(
                                        q_dec.status,
                                        "armed_enforced" | "already_quarantined_ttl_refreshed"
                                    );
                                if armed_quarantine_enforced {
                                    quarantine_ctrl.insert_quarantine_lpm(
                                        &q_dec.dest_ip,
                                        q_dec.dest_port,
                                        exp_ns,
                                        loaded.armed_lpm_maps(),
                                    );
                                }
                                if armed_quarantine_enforced
                                    && detector.config().xdp.enabled
                                    && loaded.xdp_effective()
                                {
                                    if let Ok(parsed_ip) = q_dec.dest_ip.parse::<std::net::IpAddr>()
                                    {
                                        if let Err(e) = loaded.xdp_upsert_shun_ip(
                                            parsed_ip,
                                            exp_ns,
                                            xdp::SHUN_REASON_QUARANTINE,
                                        ) {
                                            log::warn!(
                                                "xdp: quarantine shun insert failed for {parsed_ip}: {e}"
                                            );
                                        }
                                    }
                                }
                                (
                                    accepted,
                                    format!(
                                        "quarantine {}: {} (mode={:?}, ttl={}s)",
                                        ip, q_dec.status, q_dec.mode, q_dec.ttl_secs
                                    ),
                                )
                            }
                            cloud_sync::RemoteAction::UnquarantineIp { ip } => {
                                // R24-T2-05: Validate IP upfront instead of silently reporting success on bad input.
                                let trimmed_ip = ip.trim().trim_start_matches('[').trim_end_matches(']');
                                match trimmed_ip.parse::<std::net::IpAddr>() {
                                    Err(e) => (
                                        false,
                                        format!("invalid IP address for unquarantine '{ip}': {e}"),
                                    ),
                                    Ok(parsed_ip) => {
                                        let removed = quarantine_ctrl
                                            .remove_ip(&ip, Some(loaded.egress_policy_map_ungated()));
                                        let removed_lpm = quarantine_ctrl
                                            .remove_ip_lpm(&ip, Some(loaded.lpm_maps_ungated()));
                                        if detector.config().xdp.enabled {
                                            loaded.xdp_remove_shun_ip(parsed_ip);
                                        }
                                        (
                                            true,
                                            format!(
                                                "removed {removed} exact + {removed_lpm} LPM quarantine rule(s) for {parsed_ip}"
                                            ),
                                        )
                                    }
                                }
                            }
                            cloud_sync::RemoteAction::EmergencyDisarm => {
                                cloud_emergency_disarmed = true;
                                // RASA-029: Drop QuarantineController to Shadow immediately so any
                                // queued QuarantineIp command in the same batch cannot push rules.
                                quarantine_ctrl.set_mode(quarantine::QuarantineMode::Shadow);
                                pending_quarantine.clear();
                                let (lift_ok, was_contained, lift_note) =
                                    match containment_ctrl.lift_loaded_checked(&mut loaded, true) {
                                        Ok(was) => (true, was, String::new()),
                                        Err(e) => (false, containment_ctrl.is_contained(), format!(" containment_lift_err={e}")),
                                    };
                                let flushed = quarantine_ctrl
                                    .emergency_disarm_all(Some(loaded.egress_policy_map_ungated()));
                                // R37-T1-02: Only purge permanent containment/DNS-pin LPM rules
                                // when containment lift succeeded; otherwise preserve them.
                                let flushed_lpm = if lift_ok {
                                    quarantine_ctrl
                                        .emergency_disarm_lpm_all(Some(loaded.lpm_maps_ungated()))
                                } else {
                                    quarantine_ctrl
                                        .emergency_disarm_lpm(Some(loaded.lpm_maps_ungated()))
                                };
                                let flushed_xdp = loaded.xdp_clear_dynamic_shuns();
                                let (all_disarmed, gate_report) = loaded.disarm_all_enforcement();
                                let ok = all_disarmed && lift_ok;
                                if !ok {
                                    log::error!("cloud_control: EmergencyDisarm FAILED full verification (lift_ok={lift_ok}): {gate_report}{lift_note}");
                                }
                                (
                                    ok,
                                    format!(
                                        "emergency disarm: containment_lifted={was_contained}{lift_note} flushed {flushed}+{flushed_lpm}lpm+{flushed_xdp}xdp quarantine rule(s); {gate_report}"
                                    ),
                                )
                            }
                            cloud_sync::RemoteAction::CollectDiagnostics => {
                                (
                                    true,
                                    format!(
                                        "mode={:?} containment={} findings={} active_quarantines={} audit_seq={} ring_drops={}",
                                        detector.config().mode,
                                        containment_ctrl.status_summary(),
                                        stats.findings,
                                        quarantine_ctrl.active_count(),
                                        detector.audit_chain_seq(),
                                        last_drops,
                                    ),
                                )
                            }
                            cloud_sync::RemoteAction::ContainHost {
                                reason,
                                kill_sessions,
                                auto_lift_secs,
                                lifeline_cidrs,
                            } => {
                                // R44-T3-02: Eliminate split-brain between ContainHost and
                                // SIGHUP under cloud_emergency_disarmed by refusing containment
                                // until an explicit SetPosture re-arm clears the emergency latch.
                                if cloud_emergency_disarmed {
                                    (
                                        false,
                                        "contain_host refused while cloud_emergency_disarmed is latched; issue SetPosture re-arm first".to_string(),
                                    )
                                } else {
                                let lifeline =
                                    build_containment_lifeline(detector.config(), &lifeline_cidrs);
                                match containment_ctrl.engage_loaded(
                                    &mut loaded,
                                    &lifeline,
                                    &cmd.id,
                                    &reason,
                                    wall_epoch_now() as i64,
                                    monotonic_now_ns(),
                                    auto_lift_secs,
                                ) {
                                    Ok(rep) => {
                                        // R24-T2-06: Keep cloud_emergency_disarmed orthogonal to
                                        // containment (requiring explicit posture re-arm or SIGHUP)
                                        // while reporting the latch state in the ACK.
                                        let emergency_disarm_still_latched = cloud_emergency_disarmed;
                                        let (killed, attempted) = if kill_sessions {
                                            remote_control::sever_interactive_sessions(
                                                &protected,
                                                Some(&detector.config().protect),
                                                responder.priv_broker(),
                                            )
                                        } else {
                                            (0, 0)
                                        };
                                        (
                                            true,
                                            format!(
                                                "host contained (reason={}, egress={}, xdp={}, lifelines={}, severed_sessions={}/{}, auto_lift_at={:?}, emergency_disarmed={})",
                                                reason,
                                                rep.egress_armed,
                                                rep.xdp_armed,
                                                rep.lifeline_entries,
                                                killed,
                                                attempted,
                                                rep.auto_lift_at_unix,
                                                emergency_disarm_still_latched
                                            ),
                                        )
                                    }
                                    Err(e) => (false, format!("contain_host failed: {e}")),
                                }
                                }
                            }
                            cloud_sync::RemoteAction::LiftContainment { reason } => {
                                match containment_ctrl.lift_loaded_checked(&mut loaded, false) {
                                    Ok(was_contained) => {
                                        let target_xdp = if cloud_emergency_disarmed || !detector.config().xdp.enabled {
                                            xdp::XdpMode::Disabled
                                        } else {
                                            detector.config().xdp.mode
                                        };
                                        let syn_err = sync_xdp_synproxy_arm(
                                            &mut loaded,
                                            detector.config(),
                                            containment_ctrl.is_contained(),
                                            cloud_emergency_disarmed,
                                            target_xdp,
                                        )
                                        .err();
                                        if let Some(e) = syn_err {
                                            (
                                                false,
                                                format!(
                                                    "containment lifted (was_contained={was_contained}, reason={reason}) but synproxy sync failed: {e}"
                                                ),
                                            )
                                        } else {
                                            (
                                                true,
                                                format!(
                                                    "containment lifted (was_contained={was_contained}, reason={reason})"
                                                ),
                                            )
                                        }
                                    }
                                    Err(e) => (
                                        false,
                                        format!("lift_containment failed (reason={reason}): {e}"),
                                    ),
                                }
                            }
                            cloud_sync::RemoteAction::KillProcess {
                                pid,
                                start_time,
                                signal,
                            } => remote_control::execute_kill_process(
                                pid,
                                start_time,
                                &signal,
                                &protected,
                                Some(&detector.config().protect),
                                responder.priv_broker(),
                            ),
                            cloud_sync::RemoteAction::FreezeCgroup { cgroup } => {
                                let prot_snap = protected.clone();
                                let pcfg_snap = detector.config().protect.clone();
                                let freeze_reader = priv_proc_reader.clone();
                                run_bounded_remote_op(
                                    std::time::Duration::from_secs(5),
                                    "warden-rc-freeze",
                                    move || {
                                        if let Err(e) =
                                            remote_control::verify_cgroup_has_no_protected_pids_with(
                                                &freeze_reader,
                                                &cgroup,
                                                &prot_snap,
                                                Some(&pcfg_snap),
                                                None,
                                            )
                                        {
                                            return (false, format!("freeze_cgroup refused: {e}"));
                                        }
                                        match remote_control::set_cgroup_freeze_checked(
                                            &cgroup,
                                            true,
                                            None,
                                            &freeze_reader,
                                            &prot_snap,
                                            Some(&pcfg_snap),
                                        ) {
                                            Ok(msg) => (true, msg),
                                            Err(e) => (false, format!("freeze_cgroup failed: {e}")),
                                        }
                                    },
                                )
                            }
                            cloud_sync::RemoteAction::ThawCgroup { cgroup } => {
                                run_bounded_remote_op(
                                    std::time::Duration::from_secs(5),
                                    "warden-rc-thaw",
                                    move || match remote_control::set_cgroup_freeze(
                                        &cgroup, false, None,
                                    ) {
                                        Ok(msg) => (true, msg),
                                        Err(e) => (false, format!("thaw_cgroup failed: {e}")),
                                    },
                                )
                            }
                            cloud_sync::RemoteAction::QuarantineFile { path } => {
                                let qdir = cloud_state_dir.join("quarantine");
                                run_bounded_remote_op(
                                    std::time::Duration::from_secs(5),
                                    "warden-rc-qfile",
                                    move || match remote_control::execute_quarantine_file(&path, &qdir) {
                                        Ok(msg) => (true, msg),
                                        Err(e) => (false, format!("quarantine_file failed: {e}")),
                                    },
                                )
                            }
                            cloud_sync::RemoteAction::FetchForensics {
                                pid,
                                include_sockets,
                            } => {
                                let contain_summary = containment_ctrl.status_summary();
                                let mode_str = format!("{:?}", detector.config().mode);
                                run_bounded_remote_op(
                                    std::time::Duration::from_secs(5),
                                    "warden-rc-forensics",
                                    move || {
                                        (
                                            true,
                                            remote_control::collect_forensics_snapshot(
                                                pid,
                                                include_sockets,
                                                &contain_summary,
                                                &mode_str,
                                            ),
                                        )
                                    },
                                )
                            }
                            cloud_sync::RemoteAction::SetPosture { profile } => {
                                apply_posture_profile(
                                    &mut loaded,
                                    &mut detector,
                                    &mut responder,
                                    &mut cloud_emergency_disarmed,
                                    &containment_ctrl,
                                    &profile,
                                )
                            }
                            cloud_sync::RemoteAction::ScanPosture { full_inventory } => {
                                if let Some(ref pw) = posture_worker {
                                    pw.trigger_now(full_inventory);
                                    (
                                        true,
                                        format!("triggered posture & inventory scan (full={full_inventory})"),
                                    )
                                } else {
                                    (false, "posture collector disabled".to_string())
                                }
                            }
                        };
                        log::warn!(
                            "cloud_control: executed remote command {} ({}): {}",
                            cmd.id,
                            cmd.node_id,
                            summary
                        );
                        let _ = cc.ack_tx.send(cloud_sync::CommandAck {
                            command_id: cmd.id,
                            succeeded,
                            summary,
                        });
                    }
                }
            }
        }
        // R43-T2-02: Evaluate highest-priority proposals (IoC / C2 / exfil) first
        // so lower-priority recon bursts never consume admission slots ahead of them.
        pending_quarantine.sort_by(|a, b| {
            quarantine::proposal_priority_from_detail(&b.0)
                .cmp(&quarantine::proposal_priority_from_detail(&a.0))
        });
        for (q_detail, q_ts_ns) in pending_quarantine {
            if let Some(q_dec) = quarantine_ctrl.evaluate_finding_detail(
                &q_detail,
                q_ts_ns,
                loaded.armed_egress_policy_map(),
            ) {
                if matches!(
                    q_dec.status,
                    "armed_enforced" | "already_quarantined_ttl_refreshed"
                ) && q_dec.mode == quarantine::QuarantineMode::Armed
                {
                    let eff_now = if q_ts_ns > 0 {
                        q_ts_ns
                    } else {
                        monotonic_now_ns()
                    };
                    let exp_ns =
                        eff_now.saturating_add(q_dec.ttl_secs.saturating_mul(1_000_000_000));
                    quarantine_ctrl.insert_quarantine_lpm(
                        &q_dec.dest_ip,
                        q_dec.dest_port,
                        exp_ns,
                        loaded.armed_lpm_maps(),
                    );
                    // R23-T1-05: Match SIGHUP and RemoteAction::QuarantineIp gating.
                    if !cloud_emergency_disarmed
                        && detector.config().xdp.enabled
                        && loaded.xdp_effective()
                    {
                        if let Ok(parsed_ip) = q_dec.dest_ip.parse::<std::net::IpAddr>() {
                            if let Err(e) = loaded.xdp_upsert_shun_ip(
                                parsed_ip,
                                exp_ns,
                                xdp::SHUN_REASON_QUARANTINE,
                            ) {
                                log::warn!("xdp: auto-quarantine shun failed for {parsed_ip}: {e}");
                            }
                        }
                    }
                }
                log::warn!(
                    "quarantine [{:?}]: {} -> {}:{} (ttl={}s, active={})",
                    q_dec.mode,
                    q_dec.status,
                    q_dec.dest_ip,
                    q_dec.dest_port.unwrap_or(0),
                    q_dec.ttl_secs,
                    q_dec.active_count
                );
            }
        }
    }

    // W-05: stop the sender and flush what is still in memory BEFORE reporting.
    // `shutdown` joins the thread, and the thread writes its in-memory tail to
    // the spool on the way out, so the numbers below describe the state on disk
    // with nothing still in flight. Reporting first would be the same kind of
    // lie the ring-drop counter exists to prevent: a "0 waiting" that really
    // meant "0 written yet".
    let flushed_q = quarantine_ctrl.emergency_disarm_all(Some(loaded.egress_policy_map_ungated()));
    let flushed_lpm = quarantine_ctrl.emergency_disarm_lpm(Some(loaded.lpm_maps_ungated()));
    if flushed_q > 0 || flushed_lpm > 0 {
        log::info!(
            "quarantine: disarmed and flushed {} exact + {} LPM active TTL rule(s) on shutdown",
            flushed_q,
            flushed_lpm
        );
    }
    if let Some(d) = deliverer.as_mut() {
        d.shutdown();
    }
    let delivery = deliverer.as_ref().map(|d| d.stats());

    // W-02: the lifetime drop total belongs in the shutdown line — it is the one
    // number that says whether this process's view of the host was complete.
    // Read while `loaded` is still alive. Reported as unknown rather than as zero
    // when the counter cannot be read, the same distinction the periodic report
    // makes: a shutdown summary that says "0 dropped" when it means "not
    // measured" would launder the invisible loss the counter exists to expose.
    let dropped_total = match loaded.dropped() {
        Ok(n) => n.to_string(),
        Err(e) => format!("unknown ({e})"),
    };
    log::info!(
        "shutting down: {} events, {} findings ({} repeated journal line(s) suppressed), \
         {} undecodable, {} dropped in-kernel",
        stats.received,
        stats.findings,
        stats.suppressed_logs,
        stats.undecodable,
        dropped_total,
    );
    match &delivery {
        Some(s) => log::info!("bridge: {}", s.summary()),
        None => log::info!("bridge: not configured — findings went to the journal only"),
    }
    if let Some(s) = &delivery {
        if s.dropped > 0 {
            log::error!(
                "bridge: {} finding(s) were LOST during this run — WardenCloud never accepted them \
                 and they are not on disk. The platform's record of this host has permanent gaps; \
                 raise bridge.spool_max_bytes or fix the spool's writability.",
                s.dropped
            );
        }
        if s.pending_on_disk > 0 {
            log::warn!(
                "bridge: {} finding(s) ({} bytes) are in {} and will be delivered on the next \
                 start — WardenCloud has not seen them yet. They are not lost.",
                s.pending_on_disk,
                s.spool_bytes,
                cfg.bridge
                    .as_ref()
                    .map(|b| b.spool_path.display().to_string())
                    .unwrap_or_default(),
            );
        }
    }
    #[cfg(feature = "enterprise")]
    if let Some(ref mut pw) = posture_worker {
        pw.shutdown();
    }
    #[cfg(feature = "enterprise")]
    if let Some(ref mut cc) = cloud_control_handle {
        cc.shutdown();
    }
    if let Some(h) = hb.as_mut() {
        h.stop();
    }
    let _ = loaded.set_xdp_synproxy_arm(false);
    let _ = loaded.set_xdp_mode(xdp::XdpMode::Disabled);
    // Dropping `loaded` detaches the programs; the kernel restores normal
    // behaviour. Nothing we attached persists past our exit.
    Ok(())
}

/// `[bridge]` settings a SIGHUP could not apply, as field names — empty when the
/// fresh section matches the running one.
///
/// W-R7: `[bridge]` is read once at startup, by the `Deliverer`'s sender thread.
/// It cannot be handed a new configuration mid-flight: changing the destination
/// or the credentials means tearing down a thread that is holding findings in
/// its queue and on its spool, and there is no safe point in the drain loop to
/// do that from. So the reload path applies what it can — mode, protect, enforce,
/// and the rest of the detector's policy — and must say plainly what it did not:
/// otherwise "reloaded config" reads as "everything is now in effect", and an
/// operator who repointed `url` at a new collector believes findings land there
/// while they keep arriving at the old one, which looks exactly like a healthy
/// bridge.
///
/// Only field NAMES are reported, never values: `api_key` is in here, and a diff
/// that printed it would put a credential in the journal.
fn unapplied_bridge_changes(
    running: Option<&config::Bridge>,
    fresh: Option<&config::Bridge>,
) -> Vec<String> {
    match (running, fresh) {
        // Enabling or disabling the uplink is itself restart-required: there is
        // no way to start a sender thread on a loop that is already draining, or
        // to stop one without discarding what it is holding.
        (None, Some(_)) => vec!["[bridge] was added (not started)".to_string()],
        (Some(_), None) => vec!["[bridge] was removed (still sending)".to_string()],
        (Some(a), Some(b)) => {
            // W8-M83: Exhaustive destructuring (no `..`) ensures every field of
            // `config::Bridge` is compared on SIGHUP reload, including
            // `quarantine_path` and `signing_secret`. Only field NAMES are
            // emitted, never secret values.
            let config::Bridge {
                url: a_url,
                api_key: a_api_key,
                host: a_host,
                timeout_ms: a_timeout_ms,
                queue_max: a_queue_max,
                spool_path: a_spool_path,
                spool_max_bytes: a_spool_max_bytes,
                backoff_ms: a_backoff_ms,
                max_backoff_ms: a_max_backoff_ms,
                allow_public_plaintext: a_allow_public_plaintext,
                quarantine_path: a_quarantine_path,
                tls_ca_file: a_tls_ca_file,
                tls_cert_file: a_tls_cert_file,
                tls_key_file: a_tls_key_file,
                tls_sni: a_tls_sni,
                signing_secret: a_signing_secret,
            } = a;
            let config::Bridge {
                url: b_url,
                api_key: b_api_key,
                host: b_host,
                timeout_ms: b_timeout_ms,
                queue_max: b_queue_max,
                spool_path: b_spool_path,
                spool_max_bytes: b_spool_max_bytes,
                backoff_ms: b_backoff_ms,
                max_backoff_ms: b_max_backoff_ms,
                allow_public_plaintext: b_allow_public_plaintext,
                quarantine_path: b_quarantine_path,
                tls_ca_file: b_tls_ca_file,
                tls_cert_file: b_tls_cert_file,
                tls_key_file: b_tls_key_file,
                tls_sni: b_tls_sni,
                signing_secret: b_signing_secret,
            } = b;
            let mut fields = Vec::new();
            if a_url != b_url {
                fields.push("url");
            }
            if a_api_key != b_api_key {
                fields.push("api_key");
            }
            if a_host != b_host {
                fields.push("host");
            }
            if a_timeout_ms != b_timeout_ms {
                fields.push("timeout_ms");
            }
            if a_queue_max != b_queue_max {
                fields.push("queue_max");
            }
            if a_spool_path != b_spool_path {
                fields.push("spool_path");
            }
            if a_spool_max_bytes != b_spool_max_bytes {
                fields.push("spool_max_bytes");
            }
            if a_backoff_ms != b_backoff_ms {
                fields.push("backoff_ms");
            }
            if a_max_backoff_ms != b_max_backoff_ms {
                fields.push("max_backoff_ms");
            }
            if a_allow_public_plaintext != b_allow_public_plaintext {
                fields.push("allow_public_plaintext");
            }
            if a_quarantine_path != b_quarantine_path {
                fields.push("quarantine_path");
            }
            if a_tls_ca_file != b_tls_ca_file {
                fields.push("tls_ca_file");
            }
            if a_tls_cert_file != b_tls_cert_file {
                fields.push("tls_cert_file");
            }
            if a_tls_key_file != b_tls_key_file {
                fields.push("tls_key_file");
            }
            if a_tls_sni != b_tls_sni {
                fields.push("tls_sni");
            }
            if a_signing_secret != b_signing_secret {
                fields.push("signing_secret");
            }
            if fields.is_empty() {
                Vec::new()
            } else {
                vec![format!("[bridge] {}", fields.join(", "))]
            }
        }
        (None, None) => Vec::new(),
    }
}

/// `[heartbeat]` settings a SIGHUP could not apply. Same contract as
/// [`unapplied_bridge_changes`], and the same reason: the beat runs on a thread
/// spawned once with its configuration, so all `[heartbeat]` fields are fixed
/// for the life of the process. Sensitive fields (`secret`, `api_key`, TLS paths)
/// are reported by name only — never their values.
fn unapplied_heartbeat_changes(
    running: Option<&config::Heartbeat>,
    fresh: Option<&config::Heartbeat>,
) -> Vec<String> {
    match (running, fresh) {
        (None, Some(_)) => vec!["[heartbeat] was added (not beating)".to_string()],
        (Some(_), None) => vec!["[heartbeat] was removed (still beating)".to_string()],
        (Some(a), Some(b)) => {
            // W8-M83: Exhaustive destructuring (no `..`) ensures every field of
            // `config::Heartbeat` is compared on SIGHUP reload.
            let config::Heartbeat {
                url: a_url,
                interval_secs: a_interval_secs,
                secret: a_secret,
                seq_file: a_seq_file,
                allow_public_plaintext: a_allow_public_plaintext,
                api_key: a_api_key,
                tls_ca_file: a_tls_ca_file,
                tls_cert_file: a_tls_cert_file,
                tls_key_file: a_tls_key_file,
                tls_sni: a_tls_sni,
            } = a;
            let config::Heartbeat {
                url: b_url,
                interval_secs: b_interval_secs,
                secret: b_secret,
                seq_file: b_seq_file,
                allow_public_plaintext: b_allow_public_plaintext,
                api_key: b_api_key,
                tls_ca_file: b_tls_ca_file,
                tls_cert_file: b_tls_cert_file,
                tls_key_file: b_tls_key_file,
                tls_sni: b_tls_sni,
            } = b;
            let mut fields = Vec::new();
            if a_url != b_url {
                fields.push("url");
            }
            if a_interval_secs != b_interval_secs {
                fields.push("interval_secs");
            }
            if a_secret != b_secret {
                fields.push("secret");
            }
            if a_seq_file != b_seq_file {
                fields.push("seq_file");
            }
            if a_allow_public_plaintext != b_allow_public_plaintext {
                fields.push("allow_public_plaintext");
            }
            if a_api_key != b_api_key {
                fields.push("api_key");
            }
            if a_tls_ca_file != b_tls_ca_file {
                fields.push("tls_ca_file");
            }
            if a_tls_cert_file != b_tls_cert_file {
                fields.push("tls_cert_file");
            }
            if a_tls_key_file != b_tls_key_file {
                fields.push("tls_key_file");
            }
            if a_tls_sni != b_tls_sni {
                fields.push("tls_sni");
            }
            if fields.is_empty() {
                Vec::new()
            } else {
                vec![format!("[heartbeat] {}", fields.join(", "))]
            }
        }
        (None, None) => Vec::new(),
    }
}

/// Everything a SIGHUP re-read but could not put into effect. See
/// [`unapplied_bridge_changes`] for why any of this is reported at all.
/// W2K-23: name every key in the loaded file that no field of its section reads.
///
/// Deliberately a warning and never a refusal. A sensor that will not start because
/// of a typo is a coverage gap — the host goes blind and the dead-man's switch is the
/// only thing that notices — whereas an ignored key is already silent today. This
/// makes the silence audible at the three places an operator actually looks: `--check`
/// before start, the journal at start, and every SIGHUP reload after that.
/// Which stage of [`Config::load`] refused the file, stated without repeating
/// any of the file's content.
///
/// A parse error could otherwise quote a credential-bearing line, and a
/// rejected document is exactly the document whose values cannot be trusted.
fn config_load_failure_class(err: &anyhow::Error) -> &'static str {
    for cause in err.chain() {
        let message = cause.to_string();
        if message.starts_with("parsing config ") {
            return "parse";
        }
        if message.starts_with("invalid config ") {
            return "validation";
        }
        if message.starts_with("opening config directory for ")
            || message.starts_with("reading config ")
        {
            return "integrity_or_io";
        }
    }
    "unknown"
}

/// One safe pre-runtime diagnostic for a policy file that would not load.
///
/// It carries the refusal category plus the descriptor-derived integrity
/// metadata — mode, owner verdict and the named refusal — and never the
/// rejected document or a parser message that quotes it. The process still
/// fails with the original error; this only makes the reason visible before
/// the runtime that owns telemetry exists.
fn report_config_load_failure(path: &Path, err: &anyhow::Error) {
    let observed = Config::inspect_integrity(path);
    log::error!(
        "warden config load REFUSED ({}): {}; integrity evidence {} (mode {}, refusal {}); \
         rejected configuration content was not read into the journal — run `warden --check \
         --config {}` for the actionable diagnostic",
        config_load_failure_class(err),
        path.display(),
        observed.evidence,
        observed.mode_octal.as_deref().unwrap_or("UNKNOWN"),
        observed.refusal.unwrap_or("none"),
        path.display()
    );
}

/// Startup path for a named config file. On failure, emit the safe diagnostic
/// and then return the original error with the same context the caller has
/// always reported, so the non-zero exit and the actionable message are
/// preserved.
fn load_startup_config(path: &Path) -> anyhow::Result<Config> {
    Config::load(path)
        .inspect_err(|err| report_config_load_failure(path, err))
        .with_context(|| format!("loading config {}", path.display()))
}

/// Report a measured policy-file integrity problem once, as a report-only
/// self-tamper finding. Called at startup and after a failed SIGHUP reload.
/// It never repairs, reloads, or blocks anything: an operator decides what a
/// symlink or a loose mode means, and the previous policy stays in force.
fn report_config_integrity(
    path: &Path,
    detector: &Detector,
    #[cfg(feature = "enterprise")] siem_exporter: &siem_export::SiemFileExporter,
    #[cfg(feature = "enterprise")] hostname: &str,
    deliverer: &mut Option<Deliverer>,
) {
    let observed = Config::inspect_integrity(path);
    if !observed.degraded() {
        return;
    }
    // W8-M38: Seal SelfTamper finding and export to SIEM independently of deliverer.
    let mut finding = Detector::config_integrity_finding(&observed);
    detector.seal_and_attach_audit(&mut finding);
    log::warn!("{}", observed.journal_summary());
    #[cfg(feature = "enterprise")]
    siem_exporter.emit_finding(&finding, hostname);
    if let Some(d) = deliverer.as_mut() {
        // This is an observation, not a responder decision: nothing was asked
        // to kill, so the envelope must not claim enforcement was unverifiable.
        d.enqueue(&finding, Action::Observed);
    }
}

/// Poll the read-only OS hardening posture monitor and emit only newly active
/// issue keys through the auxiliary finding path. When `[os_hardening] enabled`
/// is false the monitor state is reset and no findings are emitted; `--doctor`,
/// CIS and posture uploads still probe independently.
#[allow(clippy::too_many_arguments)]
fn poll_os_hardening_posture(
    monitor: &mut os_hardening::OsHardeningMonitor,
    policy: &config::OsHardeningConfig,
    ts_ns: u64,
    detector: &Detector,
    deliverer: &Option<Deliverer>,
    #[cfg(feature = "enterprise")] siem_exporter: &siem_export::SiemFileExporter,
    #[cfg(feature = "enterprise")] hostname: &str,
    log_throttle: &mut FindingLogThrottle,
    stats: &mut Stats,
) -> Option<os_hardening::OsHardeningPosture> {
    if !policy.enabled {
        monitor.reset();
        return None;
    }
    let (posture, findings) = monitor.poll(&os_hardening::ProbePaths::default(), policy, ts_ns);
    if !findings.is_empty() {
        log::info!(
            "os_hardening: posture changed {} (report-only attestation)",
            os_hardening::posture_summary(&posture)
        );
    }
    for raw in findings {
        if let Some(finding) = detector.finalize_auxiliary_finding(raw) {
            let issue = finding
                .detail
                .get("issue")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown");
            log::warn!(
                "os_hardening: posture finding issue={} severity={} tier={} \
                 (report-only; no boot, kernel, key, or policy change applied)",
                issue,
                finding.severity_str(),
                posture.tier.as_str()
            );
            emit_auxiliary_finding(
                &finding,
                deliverer,
                #[cfg(feature = "enterprise")]
                siem_exporter,
                #[cfg(feature = "enterprise")]
                hostname,
                log_throttle,
                stats,
            );
        }
    }
    Some(posture)
}

/// W8-M40: Centralized finding emission helper for auxiliary sensors so every
/// finding is exported to SIEM, enqueued to the bridge first, and logged through
/// `FindingLogThrottle` + `safe_log::FindingLog` (never raw `finding.summary`).
#[allow(clippy::too_many_arguments)]
fn emit_auxiliary_finding(
    finding: &detect::Finding,
    deliverer: &Option<Deliverer>,
    #[cfg(feature = "enterprise")] siem_exporter: &siem_export::SiemFileExporter,
    #[cfg(feature = "enterprise")] hostname: &str,
    log_throttle: &mut FindingLogThrottle,
    stats: &mut Stats,
) {
    stats.findings += 1;
    #[cfg(feature = "enterprise")]
    siem_exporter.emit_finding(finding, hostname);
    let event_id = deliverer
        .as_ref()
        .map(|d| d.enqueue(finding, respond::Action::Observed));
    if log_throttle.admit_with_severity(
        finding.process.pid,
        finding.event_type_str(),
        Instant::now(),
        finding.severity == detect::Severity::Critical,
    ) {
        log::warn!(
            "{}",
            safe_log::FindingLog::new(
                event_id.as_deref(),
                finding.severity_str(),
                finding.event_type_str(),
                respond::Action::Observed.as_str(),
                finding.process.pid,
            )
        );
    } else {
        stats.suppressed_logs += 1;
    }
}

fn log_unread_keys(cfg: &Config) {
    for key in &cfg.unread_keys {
        log::warn!(
            "config key {key} is not read by Warden: no field of that section declares it, so \
             the value in effect is Warden's default. Check which section the key is really under."
        );
    }
}

/// `--check --strict` turns the unread-key warning into a hard failure.
///
/// Normal startup stays deliberately loud-but-non-fatal (see `log_unread_keys`):
/// a sensor that refuses to start over a typo is a blind host. But CI and the
/// deploy gate are exactly the places where "the file says X, Warden runs Y"
/// must be a red build, so the same audit is offered in a strict form. Only key
/// NAMES are reported — never values, so an api_key landing in an orphaned
/// section cannot leak through this error path.
fn enforce_strict_config(cfg: &Config) -> anyhow::Result<()> {
    if cfg.unread_keys.is_empty() {
        return Ok(());
    }
    anyhow::bail!(
        "--check --strict: {} config key(s) are not read by Warden: {}. No field of those \
         sections declares them, so the values in effect are Warden's defaults — the file does \
         not mean what it appears to. Check the section each key is really under (a deploy \
         marker block can leave keys orphaned in the section before it).",
        cfg.unread_keys.len(),
        cfg.unread_keys.join(", ")
    )
}

/// `true`/`false` as the operator reads them, for log lines that compare two
/// settings. Rust's `{:?}` on a bool would do this, but the sentence is about the
/// policy name, not the type.
fn yes_no(v: bool) -> &'static str {
    if v {
        "true"
    } else {
        "false"
    }
}

/// Whether the running responder has to be rebuilt after a reload.
///
/// Its own function because the answer is two comparisons and the bug this exists
/// to prevent is "one of them was left out": W-04 rebuilt only on a mode change,
/// and W2K-25 put a second policy on the same struct — a reload that changed only
/// that policy would keep enforcing the old one while the SIGHUP log announced the
/// config as applied. That shape cannot be pinned by reading this file's source
/// text from a test: the assertion's own string is in the same file, so the
/// anchor matches the test rather than the code (measured — it stayed green with
/// the term deleted). A table can be mutated, so the decision lives here.
/// P1 #12: Pure ring-loss ratio computation across all four window states:
/// - unreadable counter -> `None`
/// - `dropped > 0` -> `Some(dropped / (received + dropped))`
/// - `received > 0 && dropped == 0` -> `Some(0.0)`
/// - `received == 0 && dropped == 0` (quiet) -> `None`
fn compute_ring_loss_ratio(read_ok: bool, received: u64, dropped: u64) -> Option<f64> {
    if !read_ok {
        return None;
    }
    let attempted = received.saturating_add(dropped);
    if dropped > 0 && attempted > 0 {
        Some(dropped as f64 / attempted as f64)
    } else if received > 0 {
        Some(0.0)
    } else {
        None
    }
}

fn responder_needs_rebuild(current: (Mode, bool), wanted: (Mode, bool)) -> bool {
    current.0 != wanted.0 || current.1 != wanted.1
}

fn unapplied_reload_changes(running: &Config, fresh: &Config) -> Vec<String> {
    let mut changes = unapplied_bridge_changes(running.bridge.as_ref(), fresh.bridge.as_ref());
    changes.extend(unapplied_heartbeat_changes(
        running.heartbeat.as_ref(),
        fresh.heartbeat.as_ref(),
    ));
    // W2K-13: the new ring size is real policy, but the ring itself is allocated
    // when its map is created, so a SIGHUP can only record the intention. Say so
    // the way [bridge] is said, rather than let the reload log imply the running
    // host has the larger ring. (`[runtime] enrich_cache_ms` is the opposite case
    // — the fresh detector picks it up immediately — so it is not listed here.)
    if running.runtime.ring_size_kib != fresh.runtime.ring_size_kib {
        changes.push(format!(
            "[runtime] ring_size_kib {} → {} (still {} KiB: the ring is sized at map creation)",
            running.runtime.ring_size_kib,
            fresh.runtime.ring_size_kib,
            running.runtime.ring_size_kib
        ));
    }
    if running.cloud_control != fresh.cloud_control {
        changes.push("[cloud_control] changed (restart warden to update cloud poller)".to_string());
    }
    if running.xdp.interfaces != fresh.xdp.interfaces
        || running.xdp.attach_mode != fresh.xdp.attach_mode
        || running.xdp.allow_generic_fallback != fresh.xdp.allow_generic_fallback
        || (!running.xdp.enabled && fresh.xdp.enabled)
    {
        changes.push(
            "[xdp] interface attach config changed (restart warden to attach XDP NIC hooks)"
                .to_string(),
        );
    }
    // Phase 7: hook attachment is a load-time fact. A reload can flip the arm
    // slot and replace the rules, but it cannot attach to a different cgroup —
    // saying so prevents a new cgroup_path from reading as applied protection.
    if running.egress.enabled != fresh.egress.enabled
        || running.egress.cgroup_path != fresh.egress.cgroup_path
        || running.egress.extra_cgroups != fresh.egress.extra_cgroups
    {
        changes.push(format!(
            "[egress] enabled/cgroup_path/extra_cgroups changed (running enabled={}, path={:?}); hook \
             attachment happens at load, so restart Warden to move the cgroup hooks",
            running.egress.enabled, running.egress.cgroup_path
        ));
    }
    if running.dpi.in_kernel_tap != fresh.dpi.in_kernel_tap
        || running.dpi.tap_cgroups != fresh.dpi.tap_cgroups
    {
        changes.push(
            "[dpi] in_kernel_tap/tap_cgroups changed (restart warden to attach/detach cgroup wire-tap hooks)"
                .to_string(),
        );
    }
    changes
}

/// Extracts literal IP hosts from `[bridge].url` and `[heartbeat].url` so
/// telemetry/control-plane uplinks are automatically included in XDP's anti-lockout allowlist.
/// W8-M13: Parse system DNS resolver IPs from `/etc/resolv.conf` plus
/// `[dpi].dns_trusted_resolvers` so armed quarantine and XDP can never
/// self-blackout host DNS resolution.
fn extract_dns_resolver_ips(cfg: &config::Config) -> Vec<std::net::IpAddr> {
    let mut out = Vec::new();
    if let Ok(content) = std::fs::read_to_string("/etc/resolv.conf") {
        for line in content.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("nameserver") {
                if let Some(tok) = rest.split_whitespace().next() {
                    if let Ok(ip) = tok.parse::<std::net::IpAddr>() {
                        if !out.contains(&ip) {
                            out.push(ip);
                        }
                    }
                }
            }
        }
    }
    for r in &cfg.dpi.dns_trusted_resolvers {
        if let Ok(ip) = r.trim().parse::<std::net::IpAddr>() {
            if !out.contains(&ip) {
                out.push(ip);
            }
        }
    }
    out
}

/// Configured paths whose inode identity feeds W8-HI-04 overmount detection.
fn configured_guard_paths(cfg: &config::Config) -> Vec<String> {
    cfg.enforce
        .guarded_files
        .iter()
        .map(|g| g.path.clone())
        .chain(cfg.sensitive_files.files.iter().map(|s| s.path.clone()))
        .chain(
            cfg.file_rules
                .watch_names
                .iter()
                .filter(|p| p.starts_with('/'))
                .cloned(),
        )
        .collect()
}

fn extract_infra_ips(cfg: &config::Config) -> Vec<std::net::IpAddr> {
    let mut out = extract_dns_resolver_ips(cfg);
    let mut push_url = |raw: &str| {
        let no_scheme = raw.split_once("://").map(|(_, rest)| rest).unwrap_or(raw);
        let authority = no_scheme.split(['/', '?', '#']).next().unwrap_or("");
        // W8-M16: Strip optional userinfo (`user:pass@`) before extracting host,
        // and resolve DNS hostname uplinks via `config::lookup_uplink_host` so
        // hostname-based bridge/heartbeat collectors are protected against
        // self-lockout in XDP, quarantine, and DNS-pin maps.
        let hostport = authority
            .rsplit_once('@')
            .map(|(_, h)| h)
            .unwrap_or(authority);
        let host_part = if let Some(stripped) = hostport.strip_prefix('[') {
            stripped.split(']').next().unwrap_or("")
        } else {
            hostport.split(':').next().unwrap_or("")
        };
        if let Ok(ip) = host_part.parse::<std::net::IpAddr>() {
            if !out.contains(&ip) {
                out.push(ip);
            }
        } else if !host_part.is_empty() {
            if let Ok(resolved) = config::lookup_uplink_host(host_part) {
                for ip in resolved {
                    if !out.contains(&ip) {
                        out.push(ip);
                    }
                }
            }
        }
    };
    if let Some(b) = &cfg.bridge {
        push_url(&b.url);
    }
    if let Some(h) = &cfg.heartbeat {
        push_url(&h.url);
    }
    out
}

/// M-05: hard cap on concurrently running detached remote-operation workers.
/// A timed-out worker is left to finish (it cannot be cancelled) so a stuck
/// NFS/mount path cannot create an unbounded number of leaked threads; once
/// the cap is reached new remote operations fail closed until a slot returns.
const MAX_REMOTE_OPS_IN_FLIGHT: usize = 8;
static REMOTE_OPS_IN_FLIGHT: AtomicUsize = AtomicUsize::new(0);

struct RemoteOpSlot;
impl Drop for RemoteOpSlot {
    fn drop(&mut self) {
        REMOTE_OPS_IN_FLIGHT.fetch_sub(1, Ordering::AcqRel);
    }
}

fn try_acquire_remote_op_slot() -> Option<RemoteOpSlot> {
    let mut current = REMOTE_OPS_IN_FLIGHT.load(Ordering::Acquire);
    loop {
        if current >= MAX_REMOTE_OPS_IN_FLIGHT {
            return None;
        }
        match REMOTE_OPS_IN_FLIGHT.compare_exchange_weak(
            current,
            current + 1,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => return Some(RemoteOpSlot),
            Err(actual) => current = actual,
        }
    }
}

fn run_bounded_remote_op<F>(
    timeout: std::time::Duration,
    thread_name: &str,
    op: F,
) -> (bool, String)
where
    F: FnOnce() -> (bool, String) + Send + 'static,
{
    let op_name = thread_name.to_string();
    let Some(slot) = try_acquire_remote_op_slot() else {
        return (
            false,
            format!(
                "{op_name} rejected: {MAX_REMOTE_OPS_IN_FLIGHT} remote operations already in flight"
            ),
        );
    };
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    match std::thread::Builder::new()
        .name(op_name.clone())
        .spawn(move || {
            // M-05: the slot is held for the real lifetime of the worker, even
            // if the caller already timed out and dropped its receiver.
            let _slot = slot;
            let _ = tx.send(op());
        }) {
        Ok(_handle) => match rx.recv_timeout(timeout) {
            Ok(res) => res,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => (
                false,
                format!(
                    "{op_name} timed out after {}s (aborted to keep main eBPF event loop non-blocking)",
                    timeout.as_secs()
                ),
            ),
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => (
                false,
                format!("{op_name} worker terminated before reporting a result"),
            ),
        },
        Err(e) => (false, format!("failed to spawn {op_name} worker: {e}")),
    }
}

#[cfg(feature = "enterprise")]
fn parse_url_host_port(raw: &str) -> (String, u16) {
    let trimmed = raw.trim();
    let (default_port, after) = if trimmed
        .get(..8)
        .is_some_and(|s| s.eq_ignore_ascii_case("https://"))
    {
        (443u16, &trimmed[8..])
    } else if trimmed
        .get(..7)
        .is_some_and(|s| s.eq_ignore_ascii_case("http://"))
    {
        (80u16, &trimmed[7..])
    } else {
        (443u16, trimmed)
    };
    let authority = after.split(['/', '?', '#']).next().unwrap_or("");
    let hostport = authority
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or(authority);
    if let Some(rest) = hostport.strip_prefix('[') {
        if let Some((host, tail)) = rest.split_once(']') {
            let port = tail
                .strip_prefix(':')
                .and_then(|p| p.parse::<u16>().ok())
                .unwrap_or(default_port);
            return (host.to_string(), port);
        }
    }
    if let Some((h, p)) = hostport.rsplit_once(':') {
        if let Ok(port) = p.parse::<u16>() {
            return (h.to_string(), port);
        }
    }
    (hostport.to_string(), default_port)
}

#[cfg(feature = "enterprise")]
fn build_containment_lifeline(
    cfg: &config::Config,
    extra_cidrs: &[String],
) -> containment::ContainmentLifeline {
    let mut cloud_endpoints = Vec::new();
    let mut push_endpoint = |raw: &str| {
        let (host, port) = parse_url_host_port(raw);
        if host.is_empty() {
            return;
        }
        if let Ok(ip) = host.parse::<std::net::IpAddr>() {
            cloud_endpoints.push((ip, port));
        } else if let Ok(resolved) = config::lookup_uplink_host(&host) {
            for ip in resolved {
                cloud_endpoints.push((ip, port));
            }
        }
    };
    if let Some(b) = &cfg.bridge {
        push_endpoint(&b.url);
    }
    if let Some(h) = &cfg.heartbeat {
        push_endpoint(&h.url);
    }
    let dns_servers = extract_dns_resolver_ips(cfg);
    containment::ContainmentLifeline {
        cloud_endpoints,
        dns_servers,
        extra_cidrs: extra_cidrs.to_vec(),
    }
}

/// RC7-270: Reconcile `CFG_XDP_SYNPROXY_ARM` consistently across startup,
/// containment lift, SIGHUP, and `SetPosture` transitions.
fn sync_xdp_synproxy_arm(
    loaded: &mut loader::Loaded,
    cfg: &config::Config,
    is_contained: bool,
    emergency_disarmed: bool,
    target_xdp_mode: xdp::XdpMode,
) -> anyhow::Result<bool> {
    let want_synproxy = !emergency_disarmed
        && !is_contained
        && cfg.xdp.enabled
        && cfg.xdp.synproxy
        && target_xdp_mode == xdp::XdpMode::Armed;
    let synproxy_arm = if want_synproxy {
        match xdp::synproxy_kernel_ready() {
            Ok(v) => {
                if v != 2 {
                    log::warn!(
                        "xdp: /proc/sys/net/ipv4/tcp_syncookies={v}; sysctl net.ipv4.tcp_syncookies=2 \
                         is recommended for stateless XDP SYNPROXY handshake completion"
                    );
                }
                true
            }
            Err(e) => {
                log::error!("xdp: disabling SYNPROXY arm ({e})");
                false
            }
        }
    } else {
        false
    };
    loaded.set_xdp_synproxy_arm(synproxy_arm)?;
    Ok(synproxy_arm)
}

/// R13-H-01 / R14-M-01: Single source of truth for effective kernel arm gates
/// shared by both `SIGHUP` reload and the 10-second `runtime_cfg` verifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct EffectiveArms {
    enforce_arm: bool,
    egress_arm: bool,
    egress_pkt_arm: bool,
}

fn compute_effective_arms(
    cfg_enforce_arm: bool,
    cfg_egress_arm: bool,
    cfg_egress_pkt_arm: bool,
    contained: bool,
    cloud_emergency_disarmed: bool,
) -> EffectiveArms {
    // R19-T2-01: Sticky emergency disarm MUST unconditionally take precedence
    // over both config arms and `contained`, so a failed containment lift during
    // EmergencyDisarm can never cause SIGHUP or the 10s verifier to re-arm.
    if cloud_emergency_disarmed {
        return EffectiveArms {
            enforce_arm: false,
            egress_arm: false,
            egress_pkt_arm: false,
        };
    }
    EffectiveArms {
        enforce_arm: cfg_enforce_arm || contained,
        egress_arm: cfg_egress_arm || contained,
        egress_pkt_arm: cfg_egress_pkt_arm || contained,
    }
}

#[cfg(feature = "enterprise")]
fn apply_posture_profile(
    loaded: &mut loader::Loaded,
    detector: &mut detect::Detector,
    responder: &mut respond::Responder,
    cloud_emergency_disarmed: &mut bool,
    containment_ctrl: &containment::ContainmentController,
    profile: &str,
) -> (bool, String) {
    if containment_ctrl.is_contained() && matches!(profile, "observe" | "balanced") {
        return (
            false,
            format!(
                "refusing {profile} posture while host containment is active (lift_containment first)"
            ),
        );
    }
    // RASA-026: Validate profile BEFORE clearing `cloud_emergency_disarmed` so an
    // unknown profile cannot silently disarm the sticky safety latch, and report
    // `ok = false` whenever any required kernel gate update fails.
    let (wanted_mode, arm_lsm, arm_egress, arm_pkt, xdp_mode) = match profile {
        "observe" => (Mode::Observe, false, false, false, xdp::XdpMode::Shadow),
        "balanced" => (Mode::Enforce, true, true, false, xdp::XdpMode::Armed),
        "lockdown" => (Mode::Enforce, true, true, true, xdp::XdpMode::Armed),
        other => return (false, format!("unknown posture profile {other:?}")),
    };
    // R19-T2-04: Apply and verify all kernel gates BEFORE clearing
    // `cloud_emergency_disarmed` or mutating `detector`/`responder` so a failed
    // posture transition never clears the emergency disarm latch or desyncs
    // userspace enforcement mode from kernel state.
    // R22-T1-04: Snapshot prior enforcement gates so a partial failure rolls
    // back any gates already mutated in this call instead of leaving split-brain.
    let prev_lsm = !*cloud_emergency_disarmed
        && detector.config().mode == Mode::Enforce
        && detector.config().enforce.arm;
    let prev_egress = loaded.egress_runtime().armed;
    let prev_pkt = loaded.egress_runtime().pkt_armed;
    let prev_xdp_mode = loaded.xdp_mode_applied();
    let prev_xdp_synproxy = loaded.xdp_synproxy_arm_applied();
    let mut mutated_lsm = false;
    let mut mutated_egress = false;
    let mut mutated_pkt = false;
    let mut mutated_xdp_mode = false;
    let mut mutated_xdp_synproxy = false;

    let mut notes = Vec::new();
    if let Err(e) = loaded.set_enforce_arm(arm_lsm) {
        notes.push(format!("enforce_arm: {e}"));
    } else {
        mutated_lsm = true;
    }
    if loaded.egress_containment_usable()
        && (loaded.egress_runtime().enabled || (!arm_egress && !arm_pkt))
    {
        if let Err(e) = loaded.set_egress_arm(arm_egress) {
            notes.push(format!("egress_arm: {e}"));
        } else {
            mutated_egress = true;
        }
        if let Err(e) = loaded.set_egress_pkt_arm(arm_pkt) {
            notes.push(format!("egress_pkt_arm: {e}"));
        } else {
            mutated_pkt = true;
        }
    } else if arm_egress || arm_pkt {
        notes.push("egress runtime disabled or cgroup hooks not usable".to_string());
    }
    let egress_proof = loaded.egress_runtime().preflight();
    detector.set_egress_preflight(loaded.egress_runtime().enabled.then_some(egress_proof));

    if loaded.xdp_effective() {
        // R8-M-18 / R10-M-08 / R26-T1-02 / R32-T2-01: Never arm XDP/SYNPROXY or
        // silently downgrade an already-Armed XDP shield when earlier posture
        // gates failed; only mutate XDP when all prior gates succeeded.
        if xdp_mode == xdp::XdpMode::Armed && !detector.config().xdp.enabled {
            notes.push("xdp_mode: skipped Armed because xdp.enabled=false".to_string());
        } else if !notes.is_empty() {
            if xdp_mode == xdp::XdpMode::Armed {
                notes.push("xdp_mode: skipped Armed due to earlier gate failure".to_string());
            }
        } else {
            if let Err(e) = loaded.set_xdp_mode(xdp_mode) {
                notes.push(format!("xdp_mode: {e}"));
            } else {
                mutated_xdp_mode = true;
            }
            if notes.is_empty() {
                let cfg_clone = detector.config().clone();
                if let Err(e) = sync_xdp_synproxy_arm(
                    loaded,
                    &cfg_clone,
                    containment_ctrl.is_contained(),
                    false,
                    xdp_mode,
                ) {
                    notes.push(format!("xdp_synproxy_arm: {e}"));
                } else {
                    mutated_xdp_synproxy = true;
                }
            }
        }
    }
    if notes.is_empty() {
        *cloud_emergency_disarmed = false;
        detector.set_mode(wanted_mode);
        let priv_client = responder.priv_broker().cloned();
        let mut rebuilt = respond::Responder::with_action(
            wanted_mode,
            responder.requires_anchored_identity(),
            responder.action(),
        );
        if let Some(client) = priv_client {
            rebuilt = rebuilt.with_priv_broker(client);
        }
        *responder = rebuilt;
    } else {
        // R22-T1-04: Roll back any kernel gates modified before the failure.
        if mutated_lsm {
            if let Err(e) = loaded.set_enforce_arm(prev_lsm) {
                log::error!("apply_posture_profile rollback enforce_arm({prev_lsm}) failed: {e}");
            }
        }
        if mutated_egress {
            if let Err(e) = loaded.set_egress_arm(prev_egress) {
                log::error!("apply_posture_profile rollback egress_arm({prev_egress}) failed: {e}");
            }
        }
        if mutated_pkt {
            if let Err(e) = loaded.set_egress_pkt_arm(prev_pkt) {
                log::error!(
                    "apply_posture_profile rollback egress_pkt_arm({prev_pkt}) failed: {e}"
                );
            }
        }
        if mutated_xdp_synproxy {
            if let Err(e) = loaded.set_xdp_synproxy_arm(prev_xdp_synproxy) {
                log::error!(
                    "apply_posture_profile rollback xdp_synproxy_arm({prev_xdp_synproxy}) failed: {e}"
                );
            }
        }
        if mutated_xdp_mode {
            if let Err(e) = loaded.set_xdp_mode(prev_xdp_mode) {
                log::error!("apply_posture_profile rollback xdp_mode({prev_xdp_mode}) failed: {e}");
            }
        }
    }
    let summary = format!(
        "posture={profile} mode={wanted_mode:?} lsm_arm={arm_lsm} egress_arm={arm_egress} pkt_arm={arm_pkt} xdp={xdp_mode}{}",
        if notes.is_empty() {
            String::new()
        } else {
            format!(" notes=[{}]", notes.join("; "))
        }
    );
    (notes.is_empty(), summary)
}

/// Say once per policy load which `[protect]` selectors are weak and which
/// targets matched nothing.
///
/// F09: `comms` and comm-only targets are tripwire-only and are reported as
/// such. They cannot produce `Action::Refused`; kill immunity requires either
/// `protect_self`, a `cgroup_contains` match (pre-existing behavior), or an
/// anchored `[[protect.targets]]`. W-R4: a target that matches no live process
/// — an `exe` under `hidepid=`, a 15-byte-truncated comm, a uid nobody runs as —
/// protects nothing, and silence there reads as protection that does not exist.
fn log_protect_policy(protect: &config::Protect, resolved: &procscan::Resolution) {
    for (class, notice) in protect.selector_notices() {
        match class {
            config::ProtectSelectorClass::TripwireOnly => {
                log::warn!("[protect] {notice} — tripwire only; it cannot grant SIGKILL immunity")
            }
            config::ProtectSelectorClass::Ignored => log::warn!("[protect] {notice}"),
            config::ProtectSelectorClass::LooseImmunity => {
                // F09 deliberately leaves cgroup_contains immunizing. Calling
                // it tripwire-only would tell operators the wrong thing about
                // a real enforcement exemption.
                log::warn!(
                    "[protect] {notice} — loose but still immunizing; prefer an anchored target"
                )
            }
        }
    }
    if resolved.protected.is_empty() {
        log::warn!(
            "[protect] the immunity set is empty — nothing on this host may refuse a kill, \
             including Warden itself (protect_self=false, no cgroup_contains match and no \
             anchored selector matched). {} pid(s) remain in the tripwire-only alert set",
            resolved.tripwire_only_pids().len()
        );
    }
    if !resolved.unmatched_targets.is_empty() {
        log::warn!(
            "[protect] {} target(s) matched no live process, so they protect nobody: {}. \
             Every field a target names must match, and `uid` is the real uid.",
            resolved.unmatched_targets.len(),
            resolved.unmatched_targets.join("; ")
        );
    }
}

#[derive(Default)]
struct Stats {
    received: u64,
    undecodable: u64,
    findings: u64,
    /// Findings whose journal line was coalesced by `FindingLogThrottle`. The
    /// finding itself was still judged, responded to and delivered; only the
    /// duplicate log line was dropped.
    suppressed_logs: u64,
    // `shipped`/`ship_errors` used to live here, incremented synchronously around
    // the send. Delivery is asynchronous now, so a per-event result no longer
    // exists to count — the authoritative numbers come from `Deliverer::stats()`,
    // which can also say what is on disk, which these two never could.
}

/// Log the first finding of each `(actor, type)` per window, count the rest.
///
/// This is a journal-side throttle only: every finding is still judged,
/// answered by the responder and delivered to the bridge/spool. The reason to
/// have it is that journald rate-limits by service, so a storm of identical
/// lines can make systemd drop the *whole unit's* output — including findings
/// the operator has not seen yet and lines from other services. Coalescing at
/// the source keeps one representative line per burst and reports the count at
/// the next tick, so the journal never implies the repeats did not happen.
struct FindingLogThrottle {
    window: Duration,
    /// RC7-073 / RC7-089: Key by `(actor, kind, is_critical)` so low-severity
    /// noise from an actor can never silence a Critical finding in the same window.
    seen: HashMap<(u32, &'static str, bool), Instant>,
}

/// Prune the throttle map once it holds more than this many actors. Above it,
/// stale entries are dropped on the periodic tick; below it, admission is one
/// hash lookup per finding.
const LOG_THROTTLE_PRUNE_AT: usize = 4096;
/// W8-L24: Hard upper cap on `FindingLogThrottle::seen` entries; overflow actors
/// coalesce onto `(0, kind)` so PID churn cannot cause unbounded heap growth.
const LOG_THROTTLE_MAX_ENTRIES: usize = 8192;

impl FindingLogThrottle {
    fn new(window: Duration) -> Self {
        Self {
            window,
            seen: HashMap::new(),
        }
    }

    #[cfg(test)]
    fn admit(&mut self, actor: u32, kind: &'static str, now: Instant) -> bool {
        self.admit_with_severity(actor, kind, now, false)
    }

    fn admit_with_severity(
        &mut self,
        actor: u32,
        kind: &'static str,
        now: Instant,
        is_critical: bool,
    ) -> bool {
        if let Some(&last) = self.seen.get(&(actor, kind, is_critical)) {
            if now.duration_since(last) < self.window {
                return false;
            }
            self.seen.insert((actor, kind, is_critical), now);
            return true;
        }
        if self.seen.len() >= LOG_THROTTLE_MAX_ENTRIES {
            let window = self.window;
            self.seen
                .retain(|_, last| now.duration_since(*last) < window);
        }
        // RASA-059: Never coalesce Critical findings onto the shared overflow
        // bucket; admit them directly so flood-induced map saturation cannot silence alerts.
        if self.seen.len() >= LOG_THROTTLE_MAX_ENTRIES && is_critical {
            return true;
        }
        let key = if self.seen.len() >= LOG_THROTTLE_MAX_ENTRIES {
            (0, kind, is_critical)
        } else {
            (actor, kind, is_critical)
        };
        match self.seen.get(&key) {
            Some(&last) if now.duration_since(last) < self.window => false,
            _ => {
                self.seen.insert(key, now);
                true
            }
        }
    }

    fn prune(&mut self, now: Instant) {
        if self.seen.len() > LOG_THROTTLE_PRUNE_AT {
            let window = self.window;
            self.seen
                .retain(|_, last| now.duration_since(*last) < window);
            if self.seen.capacity() > LOG_THROTTLE_PRUNE_AT * 2 {
                self.seen.shrink_to(LOG_THROTTLE_PRUNE_AT);
            }
        }
    }
}

/// Best-effort RLIMIT_MEMLOCK bump. Harmless if it fails (modern kernels with
/// memcg-accounted BPF don't need it); logged at debug.
fn bump_memlock() {
    let lim = libc::rlimit {
        rlim_cur: libc::RLIM_INFINITY,
        rlim_max: libc::RLIM_INFINITY,
    };
    // SAFETY: setrlimit with a valid resource id and initialized struct.
    let rc = unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &lim) };
    if rc != 0 {
        log::debug!(
            "RLIMIT_MEMLOCK bump failed (usually fine): {}",
            std::io::Error::last_os_error()
        );
    }
}

/// A tiny epoll wrapper — just enough to block on the ring-buffer fd with a
/// timeout. We depend on libc already (for kill/signals), so no extra crate.
struct Epoll {
    fd: i32,
}

impl Epoll {
    fn new() -> anyhow::Result<Self> {
        // SAFETY: epoll_create1 with a valid flag; return value checked.
        let fd = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(Self { fd })
    }

    fn add(&self, target: i32) -> anyhow::Result<()> {
        let mut ev = libc::epoll_event {
            events: libc::EPOLLIN as u32,
            u64: target as u64,
        };
        // SAFETY: valid epoll fd, valid target fd, initialized event struct.
        let rc = unsafe { libc::epoll_ctl(self.fd, libc::EPOLL_CTL_ADD, target, &mut ev) };
        if rc < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(())
    }

    /// Wait up to `timeout_ms`. EINTR (a delivered signal) returns Ok — the
    /// caller re-checks its flags on the next loop turn.
    fn wait(&self, timeout_ms: i32) -> anyhow::Result<()> {
        let mut evs = [libc::epoll_event { events: 0, u64: 0 }; 8];
        // SAFETY: valid epoll fd, buffer sized by evs.len().
        let rc =
            unsafe { libc::epoll_wait(self.fd, evs.as_mut_ptr(), evs.len() as i32, timeout_ms) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                return Ok(());
            }
            return Err(err.into());
        }
        Ok(())
    }
}

impl Drop for Epoll {
    fn drop(&mut self) {
        // SAFETY: fd owned by us, closed exactly once at drop.
        unsafe { libc::close(self.fd) };
    }
}

/// Minimal argument parser — no clap, keeping the dependency tree tiny for a
/// privileged daemon.
/// `warden [--config PATH] [--check] [--doctor] [--health] [--explain KIND] [--event K=V] [--version] [--debug] [--socket-snapshot]`.
struct Args {
    config: Option<PathBuf>,
    check: bool,
    doctor: bool,
    /// The running agent's own state, read from `/proc` — see [`health`].
    health: bool,
    explain: Option<String>,
    /// The `--event key=value` fields, kept in order for the error messages and
    /// validated by [`explain::Request::parse`] — not here — because which keys
    /// exist is the detector's business, not the CLI's.
    event: Vec<String>,
    version: bool,
    debug: bool,
    socket_snapshot: bool,
    /// Turn `--check`'s unread-key WARNING into a hard failure. Off by default
    /// so a sensor never refuses to start over a typo; on for CI and the deploy
    /// gate, where an unread key means the file says one thing and Warden runs
    /// another. Never read without `--check`/`--doctor` (the parser refuses it).
    strict: bool,
    /// Machine-readable form of `--health`. Modifier only; a scraper can parse
    /// the same evidence-word claims the human view prints.
    json: bool,
    /// Replay 0600-dead-lettered findings into the spool after the WardenCloud
    /// contract is fixed. Warden must be stopped first; see `deliver::replay_quarantine`.
    replay_quarantine: bool,

    // ── M16 configuration engine operations ───────────────────────────────
    /// Generate one of the five validated, capability-aware profiles.
    profile: Option<String>,
    /// Print the five profile contracts without generating a file.
    profile_list: bool,
    /// Dedicated configuration validator (human or `--config-json` output).
    config_validate: bool,
    /// Simulation of the policy that would be applied; never touches the kernel.
    config_plan: bool,
    /// Versioned migration of the TOML document, with backup and revalidation.
    config_migrate: bool,
    /// Write a secret-free state baseline for later drift comparison.
    config_baseline: Option<PathBuf>,
    /// Compare the current config/host state against a stored baseline.
    config_drift: Option<PathBuf>,
    /// Restore a verified configuration backup (paired with `--from`).
    config_rollback: bool,
    /// Source backup for `--config-rollback`.
    from: Option<PathBuf>,
    /// Target schema version for `--config-migrate`.
    target_version: Option<u32>,
    /// Read-only installation self-test with explicit statuses.
    self_test: bool,
    /// Machine-readable output for the read-only config-engine operations.
    config_json: bool,

    // ── rc.9 privileged broker separation ─────────────────────────────────
    /// Run as the privileged eBPF broker (`--broker`). Reads no config file.
    broker: bool,
    /// Unix socket path: broker listener (`--broker`) or core attach endpoint.
    broker_socket: Option<PathBuf>,
    /// Broker mode: uid the core must present in `SO_PEERCRED`.
    broker_core_uid: Option<u32>,
    /// Broker mode: gid the core must present in `SO_PEERCRED`.
    broker_core_gid: Option<u32>,
    /// Broker mode: socket mode, 0600 (default) or 0660.
    broker_socket_mode: Option<u32>,
    /// Broker mode: optional socket group owner (for a dedicated shared group).
    broker_socket_gid: Option<u32>,
    /// Core mode: uid the broker must present in `SO_PEERCRED` (default 0).
    broker_uid: Option<u32>,
    /// Core mode: gid the broker must present in `SO_PEERCRED` (default 0).
    broker_gid: Option<u32>,

    // ── rc.9 Phase 1c responder broker (opt-in) ──────────────────────────
    /// Run as the privileged `warden-priv` responder broker. Reads no config.
    priv_broker: bool,
    /// Unix socket path: priv broker listener or core responder endpoint.
    priv_socket: Option<PathBuf>,
    /// Priv broker mode: uid the core must present in `SO_PEERCRED`.
    priv_core_uid: Option<u32>,
    /// Priv broker mode: gid the core must present in `SO_PEERCRED`.
    priv_core_gid: Option<u32>,
    /// Priv broker mode: socket mode, 0600 (default) or 0660.
    priv_socket_mode: Option<u32>,
    /// Priv broker mode: optional socket group owner.
    priv_socket_gid: Option<u32>,
    /// Core mode: uid the priv broker must present in `SO_PEERCRED` (default 0).
    priv_uid: Option<u32>,
    /// Core mode: gid the priv broker must present in `SO_PEERCRED` (default 0).
    priv_gid: Option<u32>,
    /// Priv broker mode: extra pids that `SignalTarget` must never signal.
    priv_protect_pid: Vec<u32>,
}

/// The usage text, kept as a constant instead of inline in the match arm so a test
/// can assert that every mode the parser accepts is also documented here. A flag
/// that parses but is missing from `--help` is a flag no operator on a live host
/// will find — and `--health` is the one whose whole point is being reachable when
/// the daemon's own logs are not.
const HELP: &str = "\
warden [--config PATH] [--check] [--doctor] [--health] [--explain KIND] [--event KEY=VALUE] [--version] [--debug] [--socket-snapshot] [--replay-quarantine] [--strict] [--json] [--profile NAME] [--profile-list] [--config-validate] [--config-plan] [--config-migrate] [--config-baseline PATH] [--config-drift PATH] [--config-rollback --from BACKUP] [--target-version N] [--self-test] [--config-json] [--broker --broker-socket PATH --broker-core-uid UID --broker-core-gid GID [--broker-socket-mode 0600|0660] [--broker-socket-gid GID]] [--broker-socket PATH [--broker-uid UID] [--broker-gid GID]] [--priv-broker --priv-socket PATH --priv-core-uid UID --priv-core-gid GID [--priv-socket-mode 0600|0660] [--priv-socket-gid GID]] [--priv-socket PATH [--priv-uid UID] [--priv-gid GID]]
\x20 --check: validate the config and print what policy would cover; writes nothing, never touches the kernel, and asks the resolver once only if an uplink is a NAME.
\x20 --strict: only with --check/--doctor/--config-validate — fail instead of warning when the file names a key this binary never reads (a silent policy mismatch). Off by default so a typo never blinds a live sensor; use it in CI.
\x20 --json: only with --health — print the same claims as JSON (schema warden.health.v1), including the UNVERIFIED `cannot see/` lines. Secret-free: a config parse error quoting an api_key line is redacted.
\x20 --doctor: the same lines, plus this host — kernel release, BTF, cgroup v2, and whether each volume fexit target exists here. Reads /proc and /sys, loads nothing.
\x20 --health: what a RUNNING agent can be seen to be from /proc — its pid, its comm and argv, its threads, whether its config file still parses, its signal handlers, its exe link. Cap-less: no bpf() syscall, no map read, nothing attached, no privilege taken. Every line carries one evidence word, and the things a /proc-only view CANNOT see (attach state, ring-buffer counters, the agent's in-memory policy) are printed as `cannot see/…` lines instead of estimated.
\x20 --explain KIND: ask what THIS config would say about an event that is not happening (exec, connect, listen, module, bpfload, mount, creds, signal, ptrace, file, service, access). Calls the same detector the agent calls, loads nothing, and names the knob that decided the answer. Feed the record with repeated --event key=value; --event without --explain is refused rather than dropped.
\x20 --version: the version and the digest of the embedded eBPF object, which is what identifies the object rather than its size.
\x20 --socket-snapshot: take one /proc/net snapshot, attribute it per policy, print the report and exit. Reads a world-readable file, loads no kernel object, needs no privilege.
\x20 --replay-quarantine: STOP warden first, then append findings WardenCloud refused with a named HTTP 400 back to the spool for delivery on the next start. The dead-letter file is archived, never truncated. Do not run while warden is active — the sender holds the spool open.
\x20 --profile NAME: generate one canonical, validated configuration from essential|balanced|advanced|hardened (custom validates an existing file). Capability-aware: unsupported optional sensors stay off with a reason. No kill/denial is armed.
\x20 --profile-list: print the five profile contracts (features, prerequisites, risks, enforcement and degradation behavior) as JSON.
\x20 --config-validate: dedicated validator for the file named by --config. Reports exact fields, consequences and corrections; checks permissions, schema version, unread keys, capability mismatches and unsafe combinations. Use --config-json for machine-readable output.
\x20 --config-plan: SIMULATION of the config named by --config: enabled/disabled sensors, privileges, capabilities, risks and service actions. Makes no bpf() call and claims no attach.
\x20 --config-migrate --target-version 1: back up, validate, version and revalidate a config document. Idempotent; ambiguous versions are refused.
\x20 --config-baseline PATH: write a secret-free state baseline (content fingerprint, mode, schema, host capabilities, service state). Use --config-json for JSON.
\x20 --config-drift PATH: compare the current config and measured host facts against that baseline, naming unmeasured runtime state instead of guessing.
\x20 --config-rollback --from BACKUP: restore a validated configuration backup atomically. Refuses backups that arm kill/denial behavior; keeps a safety backup of the current file.
\x20 --self-test: read-only installation self-test with explicit PASS/FAIL/UNKNOWN/NOT_RUN/NOT_APPLICABLE statuses. Never loads BPF, starts services or contacts WardenCloud.
\x20 --config-json: machine-readable output for --profile, --profile-list, --config-validate, --config-plan, --config-drift and --self-test. It does not change --health's --json schema.
\x20 --broker: run the privileged eBPF broker: bind --broker-socket, accept one authenticated core (SO_PEERCRED uid/gid from --broker-core-uid/--broker-core-gid), attach the pinned embedded object for the fixed request, drop setup-only capabilities, hand off map descriptors, and hold the loaded object until the core disconnects. Reads no config file.
\x20 --broker-socket PATH: with --broker, the listener path; without --broker, attach the daemon through that broker instead of loading eBPF locally (expects peer --broker-uid/--broker-gid, default 0:0).
\x20 --broker-socket-mode 0600|0660: broker listener permission mode (default 0600); world-accessible modes are refused.
\x20 --broker-socket-gid GID: optionally chown the broker listener to a dedicated shared group (use with 0660 when core and broker run as different accounts).
\x20 --priv-broker: run the optional Phase 1c responder broker: bind --priv-socket, accept one authenticated core (SO_PEERCRED uid/gid from --priv-core-uid/--priv-core-gid), and serve only fixed SignalTarget (pidfd + identity token) and bounded ReadProcIdentity verbs. Reads no config file and has no network.
\x20 --priv-socket PATH: with --priv-broker, the listener path; without --priv-broker, route responder and remote-control signals through that priv broker (expects peer --priv-uid/--priv-gid, default 0:0). No local fallback.
\x20 --priv-socket-mode 0600|0660: priv broker listener permission mode (default 0600); world-accessible modes are refused.
\x20 --priv-socket-gid GID: optionally chown the priv broker listener to a dedicated shared group.
\x20 --priv-protect-pid PID: with --priv-broker, add a pid that SignalTarget must never signal (repeatable). Warden's own core/attach-broker/responder-broker processes, PID 1 and kernel threads are always refused.";

fn parse_u32_flag(flag: &str, raw: Option<String>) -> anyhow::Result<u32> {
    let raw = raw.ok_or_else(|| anyhow::anyhow!("{flag} needs an unsigned integer"))?;
    raw.parse::<u32>()
        .map_err(|_| anyhow::anyhow!("{flag} must be an unsigned integer, got {raw:?}"))
}

fn parse_socket_mode(raw: Option<String>) -> anyhow::Result<u32> {
    parse_socket_mode_named("--broker-socket-mode", raw)
}

fn parse_priv_socket_mode(raw: Option<String>) -> anyhow::Result<u32> {
    parse_socket_mode_named("--priv-socket-mode", raw)
}

fn parse_socket_mode_named(flag: &str, raw: Option<String>) -> anyhow::Result<u32> {
    let raw = raw.ok_or_else(|| anyhow::anyhow!("{flag} needs 0600 or 0660"))?;
    let digits = raw.strip_prefix("0o").unwrap_or(&raw);
    let mode = u32::from_str_radix(digits, 8)
        .map_err(|_| anyhow::anyhow!("{flag} must be octal 0600 or 0660, got {raw:?}"))?;
    if mode != 0o600 && mode != 0o660 {
        anyhow::bail!("{flag} must be 0600 or 0660 (no world access), got {raw}");
    }
    Ok(mode)
}

impl Args {
    fn parse(mut it: impl Iterator<Item = String>) -> anyhow::Result<Self> {
        let mut config = None;
        let mut check = false;
        let mut doctor = false;
        let mut health = false;
        let mut explain = None;
        let mut event: Vec<String> = Vec::new();
        let mut version = false;
        let mut debug = false;
        let mut socket_snapshot = false;
        let mut strict = false;
        let mut json = false;
        let mut replay_quarantine = false;
        let mut profile = None;
        let mut profile_list = false;
        let mut config_validate = false;
        let mut config_plan = false;
        let mut config_migrate = false;
        let mut config_baseline = None;
        let mut config_drift = None;
        let mut config_rollback = false;
        let mut from = None;
        let mut target_version = None;
        let mut self_test = false;
        let mut config_json = false;
        let mut broker = false;
        let mut broker_socket = None;
        let mut broker_core_uid = None;
        let mut broker_core_gid = None;
        let mut broker_socket_mode = None;
        let mut broker_socket_gid = None;
        let mut broker_uid = None;
        let mut broker_gid = None;
        let mut priv_broker = false;
        let mut priv_socket = None;
        let mut priv_core_uid = None;
        let mut priv_core_gid = None;
        let mut priv_socket_mode = None;
        let mut priv_socket_gid = None;
        let mut priv_uid = None;
        let mut priv_gid = None;
        let mut priv_protect_pid: Vec<u32> = Vec::new();
        while let Some(a) = it.next() {
            match a.as_str() {
                "--config" | "-c" => {
                    config = Some(PathBuf::from(
                        it.next()
                            .ok_or_else(|| anyhow::anyhow!("--config needs a path"))?,
                    ));
                }
                "--check" => check = true,
                "--doctor" => doctor = true,
                "--health" => health = true,
                "--explain" => {
                    explain = Some(
                        it.next()
                            .ok_or_else(|| anyhow::anyhow!("--explain needs an event kind"))?,
                    );
                }
                "--event" => {
                    event.push(
                        it.next()
                            .ok_or_else(|| anyhow::anyhow!("--event needs key=value"))?,
                    );
                }
                "--version" => version = true,
                "--debug" => debug = true,
                "--socket-snapshot" => socket_snapshot = true,
                "--strict" => strict = true,
                "--json" => json = true,
                "--replay-quarantine" => replay_quarantine = true,
                "--profile" => {
                    profile = Some(
                        it.next()
                            .ok_or_else(|| anyhow::anyhow!("--profile needs a profile name"))?,
                    );
                }
                "--profile-list" => profile_list = true,
                "--config-validate" => config_validate = true,
                "--config-plan" => config_plan = true,
                "--config-migrate" => config_migrate = true,
                "--config-baseline" => {
                    config_baseline =
                        Some(PathBuf::from(it.next().ok_or_else(|| {
                            anyhow::anyhow!("--config-baseline needs a path")
                        })?));
                }
                "--config-drift" => {
                    config_drift =
                        Some(PathBuf::from(it.next().ok_or_else(|| {
                            anyhow::anyhow!("--config-drift needs a baseline path")
                        })?));
                }
                "--config-rollback" => config_rollback = true,
                "--from" => {
                    from =
                        Some(PathBuf::from(it.next().ok_or_else(|| {
                            anyhow::anyhow!("--from needs a backup path")
                        })?));
                }
                "--target-version" => {
                    let raw = it
                        .next()
                        .ok_or_else(|| anyhow::anyhow!("--target-version needs a number"))?;
                    target_version = Some(raw.parse::<u32>().map_err(|_| {
                        anyhow::anyhow!("--target-version must be an integer, got {raw:?}")
                    })?);
                }
                "--self-test" => self_test = true,
                "--config-json" => config_json = true,
                "--broker" => broker = true,
                "--broker-socket" => {
                    broker_socket =
                        Some(PathBuf::from(it.next().ok_or_else(|| {
                            anyhow::anyhow!("--broker-socket needs a path")
                        })?));
                }
                "--broker-core-uid" => {
                    broker_core_uid = Some(parse_u32_flag("--broker-core-uid", it.next())?);
                }
                "--broker-core-gid" => {
                    broker_core_gid = Some(parse_u32_flag("--broker-core-gid", it.next())?);
                }
                "--broker-socket-mode" => {
                    broker_socket_mode = Some(parse_socket_mode(it.next())?);
                }
                "--broker-socket-gid" => {
                    broker_socket_gid = Some(parse_u32_flag("--broker-socket-gid", it.next())?);
                }
                "--broker-uid" => {
                    broker_uid = Some(parse_u32_flag("--broker-uid", it.next())?);
                }
                "--broker-gid" => {
                    broker_gid = Some(parse_u32_flag("--broker-gid", it.next())?);
                }
                "--priv-broker" => priv_broker = true,
                "--priv-socket" => {
                    priv_socket =
                        Some(PathBuf::from(it.next().ok_or_else(|| {
                            anyhow::anyhow!("--priv-socket needs a path")
                        })?));
                }
                "--priv-core-uid" => {
                    priv_core_uid = Some(parse_u32_flag("--priv-core-uid", it.next())?);
                }
                "--priv-core-gid" => {
                    priv_core_gid = Some(parse_u32_flag("--priv-core-gid", it.next())?);
                }
                "--priv-socket-mode" => {
                    priv_socket_mode = Some(parse_priv_socket_mode(it.next())?);
                }
                "--priv-socket-gid" => {
                    priv_socket_gid = Some(parse_u32_flag("--priv-socket-gid", it.next())?);
                }
                "--priv-uid" => {
                    priv_uid = Some(parse_u32_flag("--priv-uid", it.next())?);
                }
                "--priv-gid" => {
                    priv_gid = Some(parse_u32_flag("--priv-gid", it.next())?);
                }
                "--priv-protect-pid" => {
                    priv_protect_pid.push(parse_u32_flag("--priv-protect-pid", it.next())?);
                }
                "--help" | "-h" => {
                    println!("{HELP}");
                    std::process::exit(0);
                }
                other => anyhow::bail!("unknown argument: {other}"),
            }
        }
        // One question per run. `--check`, `--doctor` and `--socket-snapshot` all
        // print and return, so an `--explain` beside them would be dropped in
        // silence — the exact failure W2K-23 is about, in the argument parser
        // instead of the config file.
        if explain.is_some() && (check || doctor || health || socket_snapshot) {
            anyhow::bail!(
                "--explain cannot be combined with --check, --doctor, --health or \
                 --socket-snapshot: the others print and exit before it runs, so the answer you \
                 asked for would be the one you did not. Run them as separate commands."
            );
        }
        // The same rule on the other axis, and for the same reason: the four
        // print-and-return commands answer four DIFFERENT questions — the file
        // (`--check`), this kernel (`--doctor`), a process that is up right now
        // (`--health`), this netns's sockets (`--socket-snapshot`) — and `main` runs
        // them in a fixed order, so a combination silently reports only the first.
        if health && (check || doctor || socket_snapshot) {
            anyhow::bail!(
                "--health cannot be combined with --check, --doctor or --socket-snapshot: each \
                 answers a different question — the config file, this kernel, a running process, \
                 this namespace's sockets — and the first of them exits before the others run. \
                 Run them as separate commands."
            );
        }
        // `--strict` is a modifier on `--check`/`--doctor`, never a question of
        // its own. Typed alone or beside a mode that does not print the unread-key
        // audit, it would be silently ignored — the W2K-23 failure shape again.
        if strict && !(check || doctor || config_validate) {
            anyhow::bail!(
                "--strict only modifies --check, --doctor and --config-validate: without them there is no \
                 unread-key audit to make strict. Write `warden --check --strict`."
            );
        }
        if strict
            && (health || socket_snapshot || version || explain.is_some() || replay_quarantine)
        {
            anyhow::bail!(
                "--strict cannot be combined with --health, --socket-snapshot, --version, \
                 --explain or --replay-quarantine: only --check/--doctor/--config-validate run \
                 the unread-key audit it tightens."
            );
        }
        // `--json` only formats `--health`. Typed alone or beside another mode
        // it would be ignored, and a monitoring consumer would receive prose
        // where it expected JSON.
        if json && !health {
            anyhow::bail!(
                "--json only modifies --health: write `warden --health --json`. No other command \
                 has a JSON view, and silently ignoring the flag would feed a scraper prose."
            );
        }
        // Replay writes to the spool, so it must be the only question asked: a
        // combination with any print-and-exit mode would silently do one and skip
        // the other, the same class of bug W2K-23 names in the config parser.
        if replay_quarantine
            && (check
                || doctor
                || health
                || socket_snapshot
                || version
                || explain.is_some()
                || json)
        {
            anyhow::bail!(
                "--replay-quarantine cannot be combined with --check, --doctor, --health, \
                 --explain, --socket-snapshot, --version or --json: it mutates the spool and the \
                 others print and exit. Run them as separate commands."
            );
        }
        // W2K-23's shape again, one level down: `--event` is the record `--explain`
        // judges. Given beside anything else it would be read, kept in `Args`, and
        // never looked at — the silence this repo treats as a bug.
        if !event.is_empty() && explain.is_none() {
            anyhow::bail!(
                "--event feeds --explain, and no --explain was given: the fields would be read \
                 and then dropped in silence. Ask `--explain KIND --event key=value …`."
            );
        }
        // M16 config-engine operations answer one question per run. Without
        // this, a mistyped combination would print the first answer and drop
        // the rest — the same silent-loss rule the earlier flags enforce.
        let engine_ops = u8::from(profile.is_some())
            + u8::from(profile_list)
            + u8::from(config_validate)
            + u8::from(config_plan)
            + u8::from(config_migrate)
            + u8::from(config_baseline.is_some())
            + u8::from(config_drift.is_some())
            + u8::from(config_rollback)
            + u8::from(self_test);
        if engine_ops > 1 {
            anyhow::bail!(
                "only one configuration-engine operation may be given per run: use separate \
                 commands for --profile, --profile-list, --config-validate, --config-plan, \
                 --config-migrate, --config-baseline, --config-drift, --config-rollback and --self-test"
            );
        }
        if engine_ops > 0
            && (check
                || doctor
                || health
                || socket_snapshot
                || version
                || explain.is_some()
                || replay_quarantine)
        {
            anyhow::bail!(
                "configuration-engine operations cannot be combined with --check, --doctor, \
                 --health, --explain, --socket-snapshot, --version or --replay-quarantine: each \
                 answers a different question and the first would exit before the other ran"
            );
        }
        if config_json
            && !(profile.is_some()
                || profile_list
                || config_validate
                || config_plan
                || config_drift.is_some()
                || self_test)
        {
            anyhow::bail!(
                "--config-json formats --profile, --profile-list, --config-validate, --config-plan, \
                 --config-drift and --self-test only; --health uses --json, and mutating \
                 migration/rollback/baseline operations print an audit trail as text"
            );
        }
        if config_migrate && target_version.is_none() {
            anyhow::bail!("--config-migrate needs --target-version (this build supports 1)");
        }
        if config_rollback && from.is_none() {
            anyhow::bail!("--config-rollback needs --from BACKUP");
        }
        if from.is_some() && !config_rollback {
            anyhow::bail!("--from only modifies --config-rollback");
        }
        if target_version.is_some() && !config_migrate {
            anyhow::bail!("--target-version only modifies --config-migrate");
        }
        // rc.9 broker separation. Broker mode is a distinct privileged daemon:
        // it reads no config and must not be combined with print-and-return or
        // config-engine modes whose answer would be silently skipped.
        if broker && priv_broker {
            anyhow::bail!("--priv-broker cannot be combined with --broker");
        }
        if broker {
            if priv_socket.is_some() || priv_uid.is_some() || priv_gid.is_some() {
                anyhow::bail!(
                    "--broker is a standalone attach-broker daemon and cannot be combined with \
                     --priv-socket/--priv-uid/--priv-gid (the core starts both brokers itself)"
                );
            }
            if config.is_some() {
                anyhow::bail!("--broker reads no config file: remove --config");
            }
            if broker_socket.is_none() {
                anyhow::bail!("--broker needs --broker-socket PATH");
            }
            if broker_core_uid.is_none() || broker_core_gid.is_none() {
                anyhow::bail!(
                    "--broker needs --broker-core-uid UID and --broker-core-gid GID: the core \
                     peer is authenticated by SO_PEERCRED against those exact ids"
                );
            }
            if broker_uid.is_some() || broker_gid.is_some() {
                anyhow::bail!(
                    "--broker-uid/--broker-gid are core-side peer checks; broker mode uses \
                     --broker-core-uid/--broker-core-gid for the core it accepts"
                );
            }
            if check
                || doctor
                || health
                || socket_snapshot
                || version
                || explain.is_some()
                || replay_quarantine
                || engine_ops > 0
                || config_json
                || strict
                || json
            {
                anyhow::bail!(
                    "--broker is a standalone daemon mode and cannot be combined with \
                     --check, --doctor, --health, --socket-snapshot, --version, --explain, \
                     --replay-quarantine, --strict, --json, --config-json or config-engine modes"
                );
            }
        } else {
            if broker_core_uid.is_some()
                || broker_core_gid.is_some()
                || broker_socket_mode.is_some()
                || broker_socket_gid.is_some()
            {
                anyhow::bail!(
                    "--broker-core-uid, --broker-core-gid, --broker-socket-mode and \
                     --broker-socket-gid only apply with --broker"
                );
            }
            if broker_socket.is_none() && (broker_uid.is_some() || broker_gid.is_some()) {
                anyhow::bail!("--broker-uid/--broker-gid require --broker-socket PATH");
            }
            if broker_socket.is_some()
                && (check
                    || doctor
                    || health
                    || socket_snapshot
                    || version
                    || explain.is_some()
                    || replay_quarantine
                    || engine_ops > 0
                    || config_json
                    || strict
                    || json)
            {
                anyhow::bail!(
                    "--broker-socket attaches the daemon through the broker and cannot be \
                     combined with print-and-return, config-engine, --strict or --json modes"
                );
            }
        }

        // rc.9 Phase 1c responder broker (opt-in). Same standalone-daemon
        // rules as the attach broker: no config, no print-and-return modes,
        // explicit peer credentials, and core-side flags only on the core side.
        if priv_broker {
            if broker {
                anyhow::bail!("--priv-broker cannot be combined with --broker");
            }
            if broker_socket.is_some() {
                anyhow::bail!("--priv-broker is a standalone daemon mode: remove --broker-socket");
            }
            if config.is_some() {
                anyhow::bail!("--priv-broker reads no config file: remove --config");
            }
            if priv_socket.is_none() {
                anyhow::bail!("--priv-broker needs --priv-socket PATH");
            }
            if priv_core_uid.is_none() || priv_core_gid.is_none() {
                anyhow::bail!(
                    "--priv-broker needs --priv-core-uid UID and --priv-core-gid GID: the core \
                     peer is authenticated by SO_PEERCRED against those exact ids"
                );
            }
            if priv_uid.is_some() || priv_gid.is_some() {
                anyhow::bail!(
                    "--priv-uid/--priv-gid are core-side peer checks; broker mode uses \
                     --priv-core-uid/--priv-core-gid for the core it accepts"
                );
            }
            if check
                || doctor
                || health
                || socket_snapshot
                || version
                || explain.is_some()
                || replay_quarantine
                || engine_ops > 0
                || config_json
                || strict
                || json
            {
                anyhow::bail!(
                    "--priv-broker is a standalone daemon mode and cannot be combined with \
                     --check, --doctor, --health, --socket-snapshot, --version, --explain, \
                     --replay-quarantine, --strict, --json, --config-json or config-engine modes"
                );
            }
        } else {
            if priv_core_uid.is_some()
                || priv_core_gid.is_some()
                || priv_socket_mode.is_some()
                || priv_socket_gid.is_some()
                || !priv_protect_pid.is_empty()
            {
                anyhow::bail!(
                    "--priv-core-uid, --priv-core-gid, --priv-socket-mode, \
                     --priv-socket-gid and --priv-protect-pid only apply with --priv-broker"
                );
            }
            if priv_socket.is_none() && (priv_uid.is_some() || priv_gid.is_some()) {
                anyhow::bail!("--priv-uid/--priv-gid require --priv-socket PATH");
            }
            if priv_socket.is_some()
                && (check
                    || doctor
                    || health
                    || socket_snapshot
                    || version
                    || explain.is_some()
                    || replay_quarantine
                    || engine_ops > 0
                    || config_json
                    || strict
                    || json)
            {
                anyhow::bail!(
                    "--priv-socket routes the daemon's responder through the priv broker and \
                     cannot be combined with print-and-return, config-engine, --strict or --json modes"
                );
            }
        }

        Ok(Args {
            config,
            check,
            doctor,
            health,
            explain,
            event,
            version,
            debug,
            socket_snapshot,
            strict,
            json,
            replay_quarantine,
            profile,
            profile_list,
            config_validate,
            config_plan,
            config_migrate,
            config_baseline,
            config_drift,
            config_rollback,
            from,
            target_version,
            self_test,
            config_json,
            broker,
            broker_socket,
            broker_core_uid,
            broker_core_gid,
            broker_socket_mode,
            broker_socket_gid,
            broker_uid,
            broker_gid,
            priv_broker,
            priv_socket,
            priv_core_uid,
            priv_core_gid,
            priv_socket_mode,
            priv_socket_gid,
            priv_uid,
            priv_gid,
            priv_protect_pid,
        })
    }
}

#[cfg(feature = "enterprise")]
fn cloud_control_state_dir(cfg: &config::Config) -> PathBuf {
    cfg.cloud_control
        .replay_state_path
        .as_deref()
        .and_then(|p| p.parent())
        .filter(|d| !d.as_os_str().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/var/lib/warden"))
}

#[cfg(feature = "enterprise")]
struct PostureTriggerState {
    wake: bool,
    force_full: bool,
    ctx: cis_audit::AgentRuntimeContext,
}

#[cfg(feature = "enterprise")]
struct PostureWorkerHandle {
    state: std::sync::Arc<(std::sync::Mutex<PostureTriggerState>, std::sync::Condvar)>,
    running: std::sync::Arc<std::sync::atomic::AtomicBool>,
    join: Option<std::thread::JoinHandle<()>>,
}

#[cfg(feature = "enterprise")]
impl PostureWorkerHandle {
    fn update_ctx(&self, ctx: cis_audit::AgentRuntimeContext) {
        if let Ok(mut guard) = self.state.0.lock() {
            guard.ctx = ctx;
        }
    }

    fn trigger_now(&self, full: bool) {
        if let Ok(mut guard) = self.state.0.lock() {
            guard.wake = true;
            guard.force_full |= full;
            self.state.1.notify_one();
        }
    }

    fn shutdown(&mut self) {
        self.running
            .store(false, std::sync::atomic::Ordering::Relaxed);
        self.state.1.notify_one();
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

#[cfg(feature = "enterprise")]
#[allow(clippy::too_many_arguments)]
fn spawn_posture_worker(
    node_id: String,
    hostname: String,
    interval_secs: u64,
    full_resync_secs: u64,
    posture_tx: std::sync::mpsc::SyncSender<cloud_sync::PostureUploadPayload>,
    resync_requested: std::sync::Arc<std::sync::atomic::AtomicBool>,
    initial_ctx: cis_audit::AgentRuntimeContext,
) -> PostureWorkerHandle {
    let running = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let state = std::sync::Arc::new((
        std::sync::Mutex::new(PostureTriggerState {
            wake: true, // Run first baseline collection immediately after startup
            force_full: true,
            ctx: initial_ctx,
        }),
        std::sync::Condvar::new(),
    ));
    let running_c = std::sync::Arc::clone(&running);
    let state_c = std::sync::Arc::clone(&state);
    let interval = std::time::Duration::from_secs(interval_secs.max(30));

    let join = std::thread::Builder::new()
        .name("warden-posture".into())
        .spawn(move || {
            let pkg_index = binary_provenance::PackageIndex::load_host_defaults();
            let mut inv_engine = inventory::DeltaInventoryEngine::new();
            let mut cis_engine = cis_audit::CisAuditEngine::new();
            let mut last_cis_score: Option<u32> = None;

            while running_c.load(std::sync::atomic::Ordering::Relaxed) {
                let (force_full, ctx) = {
                    let mut guard = match state_c.0.lock() {
                        Ok(g) => g,
                        Err(_) => break,
                    };
                    if !guard.wake {
                        let res = state_c.1.wait_timeout(guard, interval);
                        guard = match res {
                            Ok((g, _)) => g,
                            Err(_) => break,
                        };
                    }
                    if !running_c.load(std::sync::atomic::Ordering::Relaxed) {
                        break;
                    }
                    guard.wake = false;
                    let ff = std::mem::take(&mut guard.force_full);
                    (ff, guard.ctx.clone())
                };

                if resync_requested.swap(false, std::sync::atomic::Ordering::AcqRel) {
                    inv_engine.invalidate();
                }

                let now_unix = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0);
                let snap = inventory::collect_live_snapshot(Some(&pkg_index));
                let tx = inv_engine.diff(&snap, now_unix, full_resync_secs, force_full);
                let cis_eval = cis_engine.evaluate_live(&ctx);

                for d in &cis_eval.drifts {
                    log::warn!(
                        "cis_audit: CONFIG DRIFT {} ({:?} -> {:?}): {} -> {}",
                        d.control_id,
                        d.prev_status,
                        d.new_status,
                        d.prev_actual,
                        d.new_actual
                    );
                }

                let inv_changed = !matches!(tx, inventory::InventoryTransmission::Unchanged { .. });
                let cis_changed =
                    last_cis_score != Some(cis_eval.score) || !cis_eval.drifts.is_empty();
                if inv_changed || cis_changed || force_full {
                    let (mode_str, prev_hash, pkgs, removed, was_full) = match tx {
                        inventory::InventoryTransmission::Full { packages, .. } => {
                            ("full".to_string(), None, packages, Vec::new(), true)
                        }
                        inventory::InventoryTransmission::Delta {
                            prev_hash,
                            packages,
                            removed_packages,
                            ..
                        } => (
                            "delta".to_string(),
                            Some(prev_hash),
                            packages,
                            removed_packages,
                            false,
                        ),
                        inventory::InventoryTransmission::Unchanged { .. } => {
                            ("unchanged".to_string(), None, Vec::new(), Vec::new(), false)
                        }
                    };

                    let os_hardening_posture = os_hardening::assess(
                        &os_hardening::ProbePaths::default(),
                        &ctx.os_hardening,
                    );
                    let report = cloud_sync::PostureUploadPayload {
                        node_id: node_id.clone(),
                        hostname: hostname.clone(),
                        collected_at_unix: now_unix,
                        os: snap.os.clone(),
                        inventory_mode: mode_str,
                        inventory_hash: snap.hash.clone(),
                        prev_hash,
                        packages: pkgs,
                        removed_packages: removed,
                        cis_score: cis_eval.score,
                        cis_checks: cis_eval.checks,
                        cis_drifts: cis_eval.drifts,
                        os_hardening: Some(os_hardening_posture),
                    };

                    if posture_tx.try_send(report).is_ok() {
                        if inv_changed {
                            inv_engine.commit(&snap, now_unix, was_full);
                        }
                        last_cis_score = Some(cis_eval.score);
                    }
                }
            }
        })
        .ok();

    PostureWorkerHandle {
        state,
        running,
        join,
    }
}

#[cfg(test)]
#[path = "main_tests.rs"]
mod tests;

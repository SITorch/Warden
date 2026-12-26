//! persistence.rs — bounded, detection-only persistence *lifecycle* correlation.
//!
//! The existing sensor already reports a file appearing in a boot/login-survival
//! directory (`security_inode_create` → `WARDEN_SERVICE` → `judge_service`). That
//! is an **artifact** observation: something was written somewhere a boot or login
//! process consults. It is not the same statement as "the artifact was enabled",
//! "the activation mechanism ran", or "the planted code executed". This module
//! keeps a small, bounded set of observations so a finding can say which of those
//! statements Warden can actually make.
//!
//! Design constraints, deliberately enforced here:
//!
//! * No second telemetry engine. The only inputs are `Event`s the existing ring
//!   buffer already decoded and the `/proc`-derived identity the existing
//!   `Detector::enrich` already fetched. No new BPF program, no polling, no file
//!   walking, no config parsing.
//! * No content reads. Paths are normalized metadata supplied by the kernel's
//!   path ladder or the `execve` tracepoint. This module never opens a persisted
//!   file, never reads a private key, `authorized_keys` lines, PAM input, an
//!   environment block, a script body, or a config body. Classification is by
//!   path shape and event shape only.
//! * No unbounded state. At most `MAX_ARTIFACTS` artifacts, `MAX_EVIDENCE` evidence
//!   records per artifact, `MAX_ACTORS` actors per artifact, and `MAX_PENDING`
//!   undelivered findings. Eviction and drops are counted and reported, never
//!   silently treated as a clean view.
//! * Detection only. `wants_kill` is always false; nothing here repairs, removes,
//!   disables, blocks, or restarts anything.
//!
//! Coverage is intentionally partial. See `WARDEN_PERSISTENCE_FINAL_REPORT.md`:
//! content-level persistence (a line appended to an existing shell profile or
//! sudoers file), rename-into-path installs, symlink enablement, in-memory-only
//! persistence, Windows/macOS mechanisms, and most loader/user-site hooks are
//! **not** observed by the present sensor set. A clean tracker is not a clean
//! host, and the telemetry claim says so.

use crate::detect::{basename, persistence_match};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};

/// Maximum number of distinct artifacts whose lifecycle we remember. Bounded so
/// a hostile host cannot turn a detection aid into an unbounded memory sink.
pub(crate) const MAX_ARTIFACTS: usize = 512;
/// Evidence records kept per artifact. Enough to show create → register →
/// activate → execute without retaining an event stream.
const MAX_EVIDENCE: usize = 16;
/// Distinct actors kept per artifact.
const MAX_ACTORS: usize = 8;
/// Findings waiting for the event loop to drain. If the loop stalls, the oldest
/// is dropped and the loss is counted in the next emitted finding.
const MAX_PENDING: usize = 32;
/// Artifacts older than this are forgotten. A day covers a realistic
/// plant-then-reboot window without making the map a long-lived event store.
const ARTIFACT_TTL_NS: u64 = 24 * 60 * 60 * 1_000_000_000;
/// How long after creation/registration an activation daemon exec is still
/// treated as related to that artifact.
const ACTIVATION_WINDOW_NS: u64 = 5 * 60 * 1_000_000_000;
/// How long after activation an artifact's own execution is still related.
const EXECUTION_WINDOW_NS: u64 = 15 * 60 * 1_000_000_000;

/// Which persistence mechanism a path *looks* like. This is a classifier of
/// normalized path metadata, not a verdict that the file contains anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Mechanism {
    SystemdUnit,
    SystemdGenerator,
    Cron,
    InitScript,
    RcLocal,
    Autostart,
    ShellProfile,
    Sudoers,
    LoaderConfig,
    Pam,
    Sshd,
    AuthorizedKeys,
    GitHook,
    PythonSite,
}

impl Mechanism {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Mechanism::SystemdUnit => "systemd_unit",
            Mechanism::SystemdGenerator => "systemd_generator",
            Mechanism::Cron => "cron",
            Mechanism::InitScript => "init_script",
            Mechanism::RcLocal => "rc_local",
            Mechanism::Autostart => "xdg_autostart",
            Mechanism::ShellProfile => "shell_profile",
            Mechanism::Sudoers => "sudoers_dropin",
            Mechanism::LoaderConfig => "ld_so_preload",
            Mechanism::Pam => "pam_config",
            Mechanism::Sshd => "sshd_config",
            Mechanism::AuthorizedKeys => "authorized_keys",
            Mechanism::GitHook => "git_hook",
            Mechanism::PythonSite => "python_site_hook",
        }
    }
}

/// The role the path plays in the mechanism. `EnablementLink` and `DropIn` are
/// especially important: they are evidence that a plain unit definition was
/// *wired* into boot, not merely dropped into the directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ArtifactRole {
    UnitDefinition,
    EnablementLink,
    DropIn,
    ScheduleDefinition,
    StartupScript,
    DesktopEntry,
    Config,
    HookScript,
    IdentityFile,
}

impl ArtifactRole {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            ArtifactRole::UnitDefinition => "unit_definition",
            ArtifactRole::EnablementLink => "enablement_link",
            ArtifactRole::DropIn => "drop_in",
            ArtifactRole::ScheduleDefinition => "schedule_definition",
            ArtifactRole::StartupScript => "startup_script",
            ArtifactRole::DesktopEntry => "desktop_entry",
            ArtifactRole::Config => "config",
            ArtifactRole::HookScript => "hook_script",
            ArtifactRole::IdentityFile => "identity_file",
        }
    }
}

/// How far the observable chain progressed. Ordered from weakest to strongest;
/// `Ord` is derived so "reached at least this stage" is a single comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum LifecycleStage {
    /// A file was created in a persistence-relevant location.
    Created,
    /// The artifact was changed after it was first seen.
    Modified,
    /// The artifact occupies a location a loader/login process consults.
    Registered,
    /// A second artifact (wants link, drop-in) wires the first to activation.
    ActivationConfigured,
    /// A daemon that would activate the mechanism ran inside the window.
    ActivationObserved,
    /// The artifact itself (or a known interpreter with it) was executed.
    ExecutionObserved,
    /// The artifact was seen being unlinked/renamed away after activation.
    Disabled,
}

impl LifecycleStage {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            LifecycleStage::Created => "created",
            LifecycleStage::Modified => "modified",
            LifecycleStage::Registered => "registered",
            LifecycleStage::ActivationConfigured => "activation_configured",
            LifecycleStage::ActivationObserved => "activation_observed",
            LifecycleStage::ExecutionObserved => "execution_observed",
            LifecycleStage::Disabled => "disabled",
        }
    }
}

/// How sensitive the location is. Used only to decide which stage advances are
/// worth reporting; it never suppresses a create finding on its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Sensitivity {
    Low,
    Medium,
    High,
}

/// The bounded classification result for one path.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ArtifactClass {
    pub(crate) mechanism: Mechanism,
    pub(crate) role: ArtifactRole,
    pub(crate) sensitivity: Sensitivity,
    /// True when the location itself is consulted by a loader/login process,
    /// i.e. presence alone is registration.
    pub(crate) registered_on_create: bool,
    pub(crate) matched_rule: &'static str,
    pub(crate) rationale: &'static str,
}

/// A single normalized piece of evidence. Deliberately excludes argv, env,
/// file contents, key material, and any free-form text from the target.
/// One normalized piece of evidence. `actor_starttime` is the kernel identity
/// anchor of the process that produced THIS observation. It is optional on the
/// wire: old serialized records (which predate the field) deserialize with
/// `None`, which is explicitly unresolved, never a zero start time.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct EvidenceRecord {
    pub(crate) ts_ns: u64,
    pub(crate) source: String,
    pub(crate) operation: String,
    pub(crate) actor_pid: u32,
    pub(crate) actor_exe: String,
    #[serde(default)]
    pub(crate) actor_starttime: Option<u64>,
}

/// Explicit actor identity relation. A PID alone is a reusable number, not an
/// identity. Only two *measured* anchors for the same PID may be joined; every
/// other combination stays unresolved and is kept as a separate actor record.
/// This function is the single authority for the relation so every caller and
/// test agrees on the same conservative rule.
pub(crate) fn same_measured_actor(a: Option<u64>, b: Option<u64>) -> bool {
    match (a, b) {
        (Some(x), Some(y)) => x == y,
        // Unknown → known and known → unknown are NOT refinements. There is no
        // independent continuity proof in a kernel event stream: matching exe,
        // comm, uid or cgroup is trivially repeatable by a different process.
        (Some(_), None) | (None, Some(_)) | (None, None) => false,
    }
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct ActorRecord {
    pub(crate) pid: u32,
    /// Kernel start time binds the pid to the task that was actually seen. A
    /// map keyed by pid alone inherits the next occupant after a recycle, so
    /// cross-domain lifecycle claims can name the wrong actor. `None` is kept
    /// distinct from a measured number and never invented from `/proc` here.
    pub(crate) starttime: Option<u64>,
    pub(crate) uid: u32,
    pub(crate) comm: String,
    pub(crate) exe: String,
    pub(crate) cgroup: String,
}

/// A finding-ready lifecycle advance. `Detector` turns this into the shared
/// `Finding` type; this struct exists only to keep the correlation module free
/// of the detector's response/policy concerns.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct PersistenceEvent {
    pub(crate) source_ts_ns: u64,
    pub(crate) stage: LifecycleStage,
    pub(crate) mechanism: Mechanism,
    pub(crate) role: ArtifactRole,
    pub(crate) path: String,
    /// 1 = Low, 2 = Medium, 3 = High, 4 = Critical. Kept as a number so this
    /// module need not depend on the detector's severity enum.
    pub(crate) severity_level: u8,
    pub(crate) confidence: &'static str,
    /// Attribution quality is separate from the lifecycle verdict. An artifact
    /// chain may be high-confidence as a path-shape observation while its actor
    /// attribution is unresolved; the two words must never be merged.
    pub(crate) attribution_confidence: &'static str,
    pub(crate) chain: Vec<&'static str>,
    pub(crate) evidence: Vec<EvidenceRecord>,
    pub(crate) actors: Vec<ActorRecord>,
    pub(crate) matched_rule: &'static str,
    pub(crate) rationale: &'static str,
    pub(crate) first_seen_ns: u64,
    pub(crate) last_seen_ns: u64,
    /// Counts of state we could not retain. Reported, never hidden.
    pub(crate) evicted_artifacts: u64,
    pub(crate) dropped_findings: u64,
    pub(crate) truncated_path_ladder: bool,
}

/// The narrow, observable input from one already-decoded `Event`.
/// The single measured kernel anchor a lifecycle chain may safely attribute its
/// finding to. `None` unless EVERY retained actor and EVERY retained evidence
/// record names the same pid and the same measured start time. A missing anchor
/// or a second one (pid reuse) is unresolved; it must never be replaced by zero
/// or by the first row's number merely because that row came first.
pub(crate) fn measured_actor_anchor(event: &PersistenceEvent) -> Option<u64> {
    let actor = event.actors.first()?;
    let anchor = actor.starttime?;
    if event.evidence.is_empty() {
        return None;
    }
    let same_actor = event
        .actors
        .iter()
        .all(|a| a.pid == actor.pid && a.starttime == Some(anchor));
    let same_evidence = event
        .evidence
        .iter()
        .all(|e| e.actor_pid == actor.pid && e.actor_starttime == Some(anchor));
    (same_actor && same_evidence).then_some(anchor)
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Observation<'a> {
    pub(crate) ts_ns: u64,
    pub(crate) source: &'static str,
    pub(crate) operation: &'a str,
    pub(crate) actor_pid: u32,
    /// Same identity rule as C2 and network intel: no cross-event claim is
    /// made on a bare pid. `None` is reported as missing identity, not zero.
    pub(crate) actor_starttime: Option<u64>,
    pub(crate) actor_uid: u32,
    pub(crate) actor_comm: &'a str,
    pub(crate) actor_exe: &'a str,
    pub(crate) actor_cgroup: &'a str,
    /// Created path, changed leaf, or executed path, depending on `source`.
    pub(crate) path: &'a str,
    /// Second path on EXEC: the `execve` target the kernel resolved.
    pub(crate) peer_path: &'a str,
}

#[derive(Debug, Clone)]
struct ArtifactState {
    path: String,
    class: ArtifactClass,
    stage: LifecycleStage,
    first_seen_ns: u64,
    last_seen_ns: u64,
    last_update_ns: u64,
    activation_deadline_ns: Option<u64>,
    execution_deadline_ns: Option<u64>,
    evidence: VecDeque<EvidenceRecord>,
    actors: Vec<ActorRecord>,
    reported_stages: Vec<LifecycleStage>,
    truncated_path_ladder: bool,
}

/// Normalize a kernel-supplied path for classification only. No filesystem
/// access, no symlink resolution: this is metadata hygiene, not canonicalization
/// of the host namespace.
pub(crate) fn normalize_path(path: &str) -> String {
    let cut = path.find('\0').unwrap_or(path.len());
    let mut out = String::with_capacity(cut);
    for ch in path[..cut].chars() {
        if ch == '\n' || ch == '\r' || ch == '\t' || ch.is_control() {
            out.push('?');
        } else {
            out.push(ch);
        }
    }
    // WARDEN-V6-28: Lexically resolve `.` and `..` components so dot-segment
    // execve paths (e.g. `/etc/cron.d/./evil` or `/etc/foo/../cron.d/evil`)
    // cannot evade ExecutionObserved escalation.
    let abs = out.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for seg in out.split('/') {
        match seg {
            "" | "." => continue,
            ".." => {
                if !parts.is_empty() && *parts.last().unwrap_or(&"") != ".." {
                    parts.pop();
                } else if !abs {
                    parts.push("..");
                }
            }
            other => parts.push(other),
        }
    }
    if abs {
        if parts.is_empty() {
            "/".to_string()
        } else {
            format!("/{}", parts.join("/"))
        }
    } else {
        parts.join("/")
    }
}

/// The four-cell path ladder is truncated for deeply nested paths. We cannot
/// know the original depth from the ladder alone, but a path that ends in a
/// recognizable load-path suffix while its leading cell is not `/etc`, `/usr`,
/// `/run`, or `/home` is a strong hint that ancestors were dropped.
fn looks_truncated(path: &str) -> bool {
    if path.starts_with("/etc/")
        || path.starts_with("/usr/")
        || path.starts_with("/run/")
        || path.starts_with("/home/")
        || path.starts_with("/root/")
    {
        return false;
    }
    // A suffix ladder such as "/systemd/system/evil.service" is still useful;
    // mark it so the finding never claims a full absolute path.
    path.matches('/').count() >= 2
}

fn lower(path: &str) -> String {
    path.to_ascii_lowercase()
}

/// Classify by path shape. Order matters: the more specific role (enablement
/// link, drop-in, hook leaf) must be checked before the generic directory rule.
pub(crate) fn classify_artifact(path: &str) -> Option<ArtifactClass> {
    let clean = normalize_path(path);
    if clean.is_empty() || clean == "/" {
        return None;
    }
    let p = lower(&clean);

    // systemd enablement links: presence is an explicit wiring action.
    // R44-T2-02: Include systemd .upholds/ (continuous restart enablement).
    if p.contains("/systemd/")
        && (p.contains(".wants/") || p.contains(".requires/") || p.contains(".upholds/"))
    {
        return Some(ArtifactClass {
            mechanism: Mechanism::SystemdUnit,
            role: ArtifactRole::EnablementLink,
            sensitivity: Sensitivity::Medium,
            registered_on_create: true,
            matched_rule: "systemd_enablement_link",
            rationale: "a file under systemd's .wants/.requires directory wires a unit into boot",
        });
    }
    // systemd drop-in: extends or overrides an existing unit (service/timer/socket/path).
    // R44-T2-02: Include .mount.d/, .scope.d/, .slice.d/, and .target.d/ drop-ins.
    if p.contains("/systemd/")
        && (p.contains(".service.d/")
            || p.contains(".timer.d/")
            || p.contains(".socket.d/")
            || p.contains(".path.d/")
            || p.contains(".mount.d/")
            || p.contains(".scope.d/")
            || p.contains(".slice.d/")
            || p.contains(".target.d/"))
    {
        return Some(ArtifactClass {
            mechanism: Mechanism::SystemdUnit,
            role: ArtifactRole::DropIn,
            sensitivity: Sensitivity::Medium,
            registered_on_create: true,
            matched_rule: "systemd_drop_in",
            rationale: "a systemd .d drop-in changes how an existing unit activates",
        });
    }
    if persistence_match(&p, "systemd/system") || persistence_match(&p, "systemd/user") {
        return Some(ArtifactClass {
            mechanism: Mechanism::SystemdUnit,
            role: ArtifactRole::UnitDefinition,
            sensitivity: Sensitivity::Medium,
            registered_on_create: false,
            matched_rule: "systemd_unit_dir",
            rationale: "a unit file in a systemd load path is an artifact; enablement is separate",
        });
    }
    if p.contains("/systemd/generator")
        || p.contains("/systemd/system-generators/")
        || p.contains("/systemd/user-generators/")
    {
        return Some(ArtifactClass {
            mechanism: Mechanism::SystemdGenerator,
            role: ArtifactRole::StartupScript,
            sensitivity: Sensitivity::Medium,
            registered_on_create: true,
            matched_rule: "systemd_generator",
            rationale: "systemd generators run at boot and emit units into the manager",
        });
    }
    if persistence_match(&p, "cron.d")
        || persistence_match(&p, "crontab")
        || p.contains("/cron.monthly/")
        || p.contains("/cron.weekly/")
        || p.contains("/cron.daily/")
        || p.contains("/cron.hourly/")
        || p.contains("/var/spool/at/")
        || p.contains("/var/spool/cron/atjobs/")
    {
        return Some(ArtifactClass {
            mechanism: Mechanism::Cron,
            role: ArtifactRole::ScheduleDefinition,
            sensitivity: Sensitivity::Medium,
            registered_on_create: true,
            matched_rule: "cron_schedule_dir",
            rationale: "cron consults this schedule directory on its next wake",
        });
    }
    if persistence_match(&p, "init.d") {
        return Some(ArtifactClass {
            mechanism: Mechanism::InitScript,
            role: ArtifactRole::StartupScript,
            sensitivity: Sensitivity::Medium,
            registered_on_create: true,
            matched_rule: "sysv_init_dir",
            rationale: "an init.d script is invoked by SysV-style boot",
        });
    }
    if p.ends_with("/rc.local") {
        return Some(ArtifactClass {
            mechanism: Mechanism::RcLocal,
            role: ArtifactRole::StartupScript,
            sensitivity: Sensitivity::Medium,
            registered_on_create: true,
            matched_rule: "rc_local",
            rationale: "rc.local runs at the end of a traditional boot sequence",
        });
    }
    if persistence_match(&p, "autostart") {
        return Some(ArtifactClass {
            mechanism: Mechanism::Autostart,
            role: ArtifactRole::DesktopEntry,
            sensitivity: Sensitivity::Low,
            registered_on_create: true,
            matched_rule: "xdg_autostart",
            rationale: "an XDG autostart desktop entry is consulted at session start",
        });
    }
    if persistence_match(&p, "profile.d")
        || p.ends_with("/profile")
        || p.ends_with("/bashrc")
        || p.ends_with("/.profile")
        || p.ends_with("/.bashrc")
        || p.ends_with("/.bash_profile")
        || p.ends_with("/.zshrc")
        || p.ends_with("/.zprofile")
        || p.ends_with("/.zshenv")
    {
        return Some(ArtifactClass {
            mechanism: Mechanism::ShellProfile,
            role: ArtifactRole::Config,
            sensitivity: Sensitivity::Medium,
            registered_on_create: true,
            matched_rule: "shell_profile",
            rationale: "a shell profile is sourced by later login shells",
        });
    }
    // R44-T2-02: Include /modules-load.d/ (boot-time kernel module autoloading).
    if p.contains("/udev/rules.d/") || p.contains("/modprobe.d/") || p.contains("/modules-load.d/") {
        return Some(ArtifactClass {
            mechanism: Mechanism::InitScript,
            role: ArtifactRole::StartupScript,
            sensitivity: Sensitivity::Medium,
            registered_on_create: true,
            matched_rule: "udev_or_modprobe_rule",
            rationale: "udev/modprobe rules trigger commands or kernel modules at hotplug/boot",
        });
    }
    if persistence_match(&p, "sudoers.d") || p.ends_with("/sudoers") {
        return Some(ArtifactClass {
            mechanism: Mechanism::Sudoers,
            role: ArtifactRole::Config,
            sensitivity: Sensitivity::High,
            registered_on_create: true,
            matched_rule: "sudoers_config",
            rationale: "sudoers configuration changes later privilege decisions",
        });
    }
    if persistence_match(&p, "ld.so.conf") {
        return Some(ArtifactClass {
            mechanism: Mechanism::LoaderConfig,
            role: ArtifactRole::Config,
            sensitivity: Sensitivity::Medium,
            registered_on_create: true,
            matched_rule: "ld_so_conf_dir",
            rationale: "an ld.so.conf.d file changes the linker's later library search path",
        });
    }
    if p.ends_with("/ld.so.preload") {
        return Some(ArtifactClass {
            mechanism: Mechanism::LoaderConfig,
            role: ArtifactRole::Config,
            sensitivity: Sensitivity::High,
            registered_on_create: true,
            matched_rule: "ld_so_preload",
            rationale: "ld.so.preload is consulted by every later dynamic-linked exec",
        });
    }
    if persistence_match(&p, "pam.d") {
        return Some(ArtifactClass {
            mechanism: Mechanism::Pam,
            role: ArtifactRole::Config,
            sensitivity: Sensitivity::High,
            registered_on_create: true,
            matched_rule: "pam_stack",
            rationale: "a PAM stack file changes later authentication paths",
        });
    }
    if p.ends_with("/sshd_config") || p.contains("/sshd_config.d/") {
        return Some(ArtifactClass {
            mechanism: Mechanism::Sshd,
            role: ArtifactRole::Config,
            sensitivity: Sensitivity::High,
            registered_on_create: true,
            matched_rule: "sshd_config",
            rationale: "sshd configuration changes later remote authentication",
        });
    }
    // R44-T2-02: Include legacy OpenSSH authorized_keys2.
    if p.ends_with("/authorized_keys") || p.ends_with("/authorized_keys2") {
        return Some(ArtifactClass {
            mechanism: Mechanism::AuthorizedKeys,
            role: ArtifactRole::IdentityFile,
            sensitivity: Sensitivity::High,
            registered_on_create: true,
            matched_rule: "authorized_keys_file",
            rationale:
                "an authorized_keys file changes later SSH trust; its contents are never read",
        });
    }
    if p.contains("/.git/hooks/") {
        return Some(ArtifactClass {
            mechanism: Mechanism::GitHook,
            role: ArtifactRole::HookScript,
            sensitivity: Sensitivity::Medium,
            registered_on_create: true,
            matched_rule: "git_hook",
            rationale: "a git hook runs on later repository operations",
        });
    }
    let site = p.contains("/site-packages/") || p.contains("/dist-packages/");
    if site
        && (p.ends_with("/sitecustomize.py")
            || p.ends_with("/usercustomize.py")
            || p.ends_with(".pth"))
    {
        return Some(ArtifactClass {
            mechanism: Mechanism::PythonSite,
            role: ArtifactRole::HookScript,
            sensitivity: Sensitivity::Medium,
            registered_on_create: true,
            matched_rule: "python_site_hook",
            rationale:
                "Python's site initialization imports these hooks on later interpreter starts",
        });
    }
    None
}

/// Does `path` name an enablement link or drop-in that targets `artifact`?
/// Only the leaf is available from the kernel's path ladder, so this compares
/// leaves and never opens or resolves the link.
fn enablement_targets(path: &str, artifact: &str) -> bool {
    let a = basename(&normalize_path(artifact)).to_ascii_lowercase();
    let p = normalize_path(path).to_ascii_lowercase();
    let leaf = basename(&p).to_ascii_lowercase();
    if leaf == a {
        return true;
    }
    // foo.service.d/override.conf → foo.service
    if let Some(parent) = p.rsplit_once('/').map(|(l, _)| l) {
        if let Some(stem) = parent.rsplit('/').next() {
            if let Some(stripped) = stem.strip_suffix(".d") {
                return stripped == a;
            }
        }
    }
    false
}

/// Executables that are plausible activators of a persistence mechanism. We
/// name the *executed path*, not `comm`, because `comm` is attacker-rewritable.
/// This is a correlation hint, not an allowlist or a denial decision.
fn activation_daemon(path: &str) -> Option<&'static str> {
    let p = lower(&normalize_path(path));
    let name = basename(&p);
    match name {
        "systemd" => Some("systemd manager start"),
        "cron" | "crond" => Some("cron daemon wake"),
        "anacron" => Some("anacron run"),
        "sshd" => Some("sshd restart"),
        "login" => Some("login service"),
        _ => None,
    }
    .filter(|_| {
        p.starts_with("/usr/")
            || p.starts_with("/sbin/")
            || p.starts_with("/lib/")
            || p.starts_with("/etc/")
    })
}

/// Is this path a *low-sensitivity* system-package location? Used for a narrow
/// severity downgrade only; the finding is still emitted.
fn low_sensitivity_package_path(path: &str) -> bool {
    let p = lower(&normalize_path(path));
    p.starts_with("/usr/lib/systemd/system/")
        || p.starts_with("/usr/share/")
        || p.starts_with("/lib/systemd/system/")
}

/// Known package-manager executables, restricted to canonical system binary
/// directories (`/usr/bin/`, `/bin/`, `/usr/sbin/`, `/sbin/`) so a binary in
/// `/tmp/dpkg` cannot downgrade persistence severity.
pub(crate) fn is_package_manager(exe: &str) -> bool {
    let norm = normalize_path(exe);
    let lower_norm = lower(&norm);
    let in_trusted_bin = lower_norm.starts_with("/usr/bin/")
        || lower_norm.starts_with("/bin/")
        || lower_norm.starts_with("/usr/sbin/")
        || lower_norm.starts_with("/sbin/");
    if !in_trusted_bin {
        return false;
    }
    let name = basename(&norm).to_ascii_lowercase();
    matches!(
        name.as_str(),
        "dpkg"
            | "apt"
            | "apt-get"
            | "aptitude"
            | "rpm"
            | "dnf"
            | "yum"
            | "microdnf"
            | "pacman"
            | "apk"
            | "zypper"
    )
}

/// The one provenance-aware adjustment Warden makes: a package manager writing
/// a low-sensitivity packaged unit stays a finding, but at Medium rather than
/// Critical. No path is ever silenced by this rule, and a package manager
/// writing under `/etc` gets no reduction.
pub(crate) fn package_write_is_low_risk(exe: &str, path: &str) -> bool {
    is_package_manager(exe) && low_sensitivity_package_path(path)
}

/// Bounded correlation engine. `RefCell`-owned by `Detector`; the event loop is
/// single-threaded, so no locking is needed.
#[derive(Debug)]
pub(crate) struct PersistenceTracker {
    artifacts: HashMap<String, ArtifactState>,
    pending: VecDeque<PersistenceEvent>,
    clock_ns: u64,
    evicted_artifacts: u64,
    dropped_findings: u64,
}

impl Default for PersistenceTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl PersistenceTracker {
    pub(crate) fn new() -> Self {
        Self {
            artifacts: HashMap::new(),
            pending: VecDeque::new(),
            clock_ns: 0,
            evicted_artifacts: 0,
            dropped_findings: 0,
        }
    }

    /// Whether a file-op leaf could advance a tracked artifact. Lets the
    /// detector avoid an extra `/proc` fetch on the overwhelmingly common
    /// routine rename/unlink path.
    pub(crate) fn has_leaf_candidate(&self, leaf: &str) -> bool {
        if leaf.is_empty() {
            return false;
        }
        let l = lower(&normalize_path(leaf));
        self.artifacts
            .values()
            .any(|a| lower(basename(&a.path)) == l)
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.artifacts.len()
    }

    #[cfg(test)]
    pub(crate) fn pending_len(&self) -> usize {
        self.pending.len()
    }

    /// Take all queued lifecycle findings.
    pub(crate) fn drain(&mut self) -> Vec<PersistenceEvent> {
        self.pending.drain(..).collect()
    }

    fn now(&mut self, ts_ns: u64) -> u64 {
        // Ring timestamps are monotonic, but a replayed/older record must not
        // rewind expiry windows. Clamping is conservative: it only shortens a
        // correlation window, never extends one.
        self.clock_ns = self.clock_ns.max(ts_ns);
        self.clock_ns
    }

    fn prune(&mut self, now: u64) {
        let cutoff = now.saturating_sub(ARTIFACT_TTL_NS);
        self.artifacts.retain(|_, a| a.last_update_ns >= cutoff);
    }

    fn evict_if_full(&mut self) {
        if self.artifacts.len() < MAX_ARTIFACTS {
            return;
        }
        // W4-M05 + R20-T1-13: Evict `Disabled` artifacts first, then lowest active
        // stage (`Created` < `Modified` < `Registered` < `Activation*` < `ExecutionObserved`),
        // oldest first, so dead/disabled entries cannot starve active persistence chains.
        let stage_rank = |s: LifecycleStage| -> u8 {
            match s {
                LifecycleStage::Disabled => 0,
                LifecycleStage::Created => 1,
                LifecycleStage::Modified => 2,
                LifecycleStage::Registered => 3,
                LifecycleStage::ActivationConfigured => 4,
                LifecycleStage::ActivationObserved => 5,
                LifecycleStage::ExecutionObserved => 6,
            }
        };
        // R38-T2-04: Factor artifact sensitivity into eviction priority.
        let sensitivity_rank = |sens: Sensitivity| -> u8 {
            match sens {
                Sensitivity::Low => 0,
                Sensitivity::Medium => 1,
                Sensitivity::High => 2,
            }
        };
        let Some(key) = self
            .artifacts
            .iter()
            .min_by_key(|(k, a)| {
                (
                    stage_rank(a.stage),
                    sensitivity_rank(a.class.sensitivity),
                    a.last_update_ns,
                    k.as_str(),
                )
            })
            .map(|(k, _)| k.clone())
        else {
            return;
        };
        self.artifacts.remove(&key);
        self.evicted_artifacts += 1;
    }

    fn push_event(&mut self, mut event: PersistenceEvent) {
        if self.pending.len() >= MAX_PENDING {
            // W4-M05: Prefer dropping the lowest-severity queued event over popping a high alert.
            if let Some((drop_idx, min_sev)) = self
                .pending
                .iter()
                .enumerate()
                .min_by_key(|(_, e)| e.severity_level)
                .map(|(i, e)| (i, e.severity_level))
            {
                if min_sev <= event.severity_level {
                    self.pending.remove(drop_idx);
                    self.dropped_findings += 1;
                } else {
                    self.dropped_findings += 1;
                    return;
                }
            } else {
                self.pending.pop_front();
                self.dropped_findings += 1;
            }
        }
        // Stamp the counters *after* the drop, so the newest finding reports
        // the exact loss state of the queue that carries it.
        event.dropped_findings = self.dropped_findings;
        event.evicted_artifacts = self.evicted_artifacts;
        self.pending.push_back(event);
    }

    fn record_evidence(
        state: &mut ArtifactState,
        obs: &Observation<'_>,
        detail: &str,
        clock_ns: u64,
    ) {
        let rec = EvidenceRecord {
            ts_ns: obs.ts_ns,
            source: obs.source.to_string(),
            operation: if detail.is_empty() {
                obs.operation.to_string()
            } else {
                format!("{}:{}", obs.operation, detail)
            },
            actor_pid: obs.actor_pid,
            actor_exe: normalize_path(obs.actor_exe),
            actor_starttime: obs.actor_starttime,
        };
        if state.evidence.len() == MAX_EVIDENCE {
            state.evidence.pop_front();
        }
        state.evidence.push_back(rec);
        // Identity is `(pid, starttime)` and NOTHING else. A missing anchor is
        // never promoted by a later observation, and a known anchor is never
        // weakened by an unknown one. Unresolved observations remain separate
        // actor records so they cannot strengthen cross-event confidence.
        let same_actor = state.actors.iter().any(|a| {
            a.pid == obs.actor_pid && same_measured_actor(a.starttime, obs.actor_starttime)
        });
        if !same_actor {
            if state.actors.len() == MAX_ACTORS {
                state.actors.remove(0);
            }
            state.actors.push(ActorRecord {
                pid: obs.actor_pid,
                starttime: obs.actor_starttime,
                uid: obs.actor_uid,
                comm: obs.actor_comm.chars().take(64).collect(),
                exe: normalize_path(obs.actor_exe),
                cgroup: obs.actor_cgroup.chars().take(128).collect(),
            });
        }
        state.last_seen_ns = state.last_seen_ns.max(obs.ts_ns);
        state.last_update_ns = clock_ns;
    }

    fn emit(&mut self, key: &str, stage: LifecycleStage, confidence: &'static str) {
        let Some(state) = self.artifacts.get_mut(key) else {
            return;
        };
        if state.reported_stages.contains(&stage) {
            return; // one finding per stage per artifact: no finding flood
        }
        state.reported_stages.push(stage);
        let level = match state.class.sensitivity {
            Sensitivity::High => 4,
            Sensitivity::Medium => match stage {
                LifecycleStage::ExecutionObserved => 4,
                LifecycleStage::ActivationObserved => 3,
                _ => 2,
            },
            Sensitivity::Low => match stage {
                LifecycleStage::ExecutionObserved => 3,
                _ => 1,
            },
        };
        let snapshot = state.clone();
        // Attribution is only "measured" when EVERY retained actor record has
        // the same measured kernel anchor. Any unknown anchor or a second
        // anchor for the same pid makes the actor claim explicitly unresolved.
        let attribution_confidence = if !snapshot.actors.is_empty()
            && snapshot.actors.iter().all(|a| {
                a.pid == snapshot.actors[0].pid
                    && a.starttime == snapshot.actors[0].starttime
                    && a.starttime.is_some()
            }) {
            "measured"
        } else {
            "unresolved"
        };
        let event = PersistenceEvent {
            source_ts_ns: snapshot.last_seen_ns,
            stage,
            mechanism: snapshot.class.mechanism,
            role: snapshot.class.role,
            path: snapshot.path.clone(),
            severity_level: level,
            confidence,
            attribution_confidence,
            chain: snapshot
                .reported_stages
                .iter()
                .map(|s| s.as_str())
                .collect(),
            evidence: snapshot.evidence.iter().cloned().collect(),
            actors: snapshot.actors.clone(),
            matched_rule: snapshot.class.matched_rule,
            rationale: snapshot.class.rationale,
            first_seen_ns: snapshot.first_seen_ns,
            last_seen_ns: snapshot.last_seen_ns,
            evicted_artifacts: self.evicted_artifacts,
            dropped_findings: self.dropped_findings,
            truncated_path_ladder: snapshot.truncated_path_ladder,
        };
        self.push_event(event);
    }

    fn advance(
        &mut self,
        key: &str,
        stage: LifecycleStage,
        obs: &Observation<'_>,
        confidence: &'static str,
        detail: &str,
    ) {
        let now = self.clock_ns;
        let Some(state) = self.artifacts.get_mut(key) else {
            return;
        };
        // R27-T3-01: A `Disabled` tombstone must NEVER blind `PersistenceTracker`
        // to atomic rename replacement, modification, activation, or execution.
        // Resurrect the artifact when any active stage arrives on a Disabled entry.
        if state.stage == LifecycleStage::Disabled && stage != LifecycleStage::Disabled {
            let is_resurrection = obs.operation == "rename"
                || matches!(
                    stage,
                    LifecycleStage::Created
                        | LifecycleStage::Modified
                        | LifecycleStage::Registered
                        | LifecycleStage::ActivationConfigured
                        | LifecycleStage::ActivationObserved
                        | LifecycleStage::ExecutionObserved
                );
            if is_resurrection {
                state.stage = stage;
                state.reported_stages.clear();
                state.activation_deadline_ns = None;
                state.execution_deadline_ns = None;
                if matches!(
                    stage,
                    LifecycleStage::ActivationObserved | LifecycleStage::ActivationConfigured
                ) {
                    state.activation_deadline_ns = Some(now.saturating_add(ACTIVATION_WINDOW_NS));
                    state.execution_deadline_ns = Some(now.saturating_add(EXECUTION_WINDOW_NS));
                }
                Self::record_evidence(state, obs, detail, now);
                self.emit(key, stage, confidence);
                return;
            }
        }
        if stage == LifecycleStage::Modified && state.stage < LifecycleStage::Disabled {
            if state.stage < LifecycleStage::Modified {
                state.stage = LifecycleStage::Modified;
            }
            Self::record_evidence(state, obs, detail, now);
            self.emit(key, LifecycleStage::Modified, confidence);
            return;
        }
        if stage <= state.stage {
            // Still record the observation: repeat activations are evidence,
            // even though they do not advance the chain or emit again.
            // R27-T3-01: Do not refresh `last_update_ns` on a Disabled tombstone
            // when a duplicate Disabled arrives, so stale tombstones can expire.
            if state.stage != LifecycleStage::Disabled {
                Self::record_evidence(state, obs, detail, now);
            }
            return;
        }
        state.stage = stage;
        if stage == LifecycleStage::ActivationObserved
            || stage == LifecycleStage::ActivationConfigured
        {
            state.activation_deadline_ns = Some(now.saturating_add(ACTIVATION_WINDOW_NS));
            state.execution_deadline_ns = Some(now.saturating_add(EXECUTION_WINDOW_NS));
        }
        Self::record_evidence(state, obs, detail, now);
        self.emit(key, stage, confidence);
    }

    fn upsert(&mut self, obs: &Observation<'_>, class: ArtifactClass) -> String {
        let path = normalize_path(obs.path);
        let key = format!("{}|{}", class.mechanism.as_str(), path);
        if !self.artifacts.contains_key(&key) {
            self.evict_if_full();
        }
        let now = self.clock_ns;
        let entry = self
            .artifacts
            .entry(key.clone())
            .or_insert_with(|| ArtifactState {
                path: path.clone(),
                class,
                stage: LifecycleStage::Created,
                first_seen_ns: obs.ts_ns,
                last_seen_ns: obs.ts_ns,
                last_update_ns: now,
                activation_deadline_ns: None,
                execution_deadline_ns: None,
                evidence: VecDeque::new(),
                actors: Vec::new(),
                reported_stages: Vec::new(),
                truncated_path_ladder: looks_truncated(&path),
            });
        // WRD-28: If a previously Disabled/unlinked persistence artifact is
        // re-created at the same path, reset its lifecycle stage so it is not
        // blinded for the remainder of the 24-hour TTL.
        if entry.stage == LifecycleStage::Disabled {
            entry.stage = LifecycleStage::Created;
            entry.reported_stages.clear();
            entry.activation_deadline_ns = None;
            entry.execution_deadline_ns = None;
        }
        Self::record_evidence(entry, obs, "created", now);
        // W8-M58: Initialize activation & execution correlation windows uniformly
        // for all persistence mechanisms (including `registered_on_create: true`)
        // so ActivationObserved / ExecutionObserved are reachable across all 14 mechanisms.
        if entry.activation_deadline_ns.is_none() {
            entry.activation_deadline_ns = Some(now.saturating_add(ACTIVATION_WINDOW_NS));
        }
        if entry.execution_deadline_ns.is_none() {
            entry.execution_deadline_ns = Some(now.saturating_add(EXECUTION_WINDOW_NS));
        }
        if class.registered_on_create && entry.stage < LifecycleStage::Registered {
            entry.stage = LifecycleStage::Registered;
        }
        // A create always emits the artifact observation. It is the same
        // statement the existing NewService rule makes, but tagged with the
        // mechanism/role so an operator can see *why* this path mattered.
        self.emit(&key, LifecycleStage::Created, "high");
        if class.registered_on_create {
            self.emit(&key, LifecycleStage::Registered, "medium");
        }
        key
    }

    fn observe_create(&mut self, obs: &Observation<'_>) {
        let Some(class) = classify_artifact(obs.path) else {
            return;
        };
        let key = self.upsert(obs, class);
        if class.role == ArtifactRole::EnablementLink || class.role == ArtifactRole::DropIn {
            // Wire this link/drop-in to a previously seen unit with the same
            // leaf. The link's own artifact stays in the map as bounded evidence.
            let candidates: Vec<String> = self
                .artifacts
                .iter()
                .filter(|(k, a)| {
                    *k != &key
                        && a.class.mechanism == class.mechanism
                        && enablement_targets(obs.path, &a.path)
                })
                .map(|(k, _)| k.clone())
                .collect();
            for target in candidates {
                self.advance(
                    &target,
                    LifecycleStage::ActivationConfigured,
                    obs,
                    "medium",
                    "wired_by",
                );
            }
        }
    }

    fn observe_file(&mut self, obs: &Observation<'_>) {
        let clean = normalize_path(obs.path);
        let is_full_path = clean.starts_with('/');
        let candidates: Vec<String> = if is_full_path {
            // W8-M57 / R9-H-04: Require exact case-sensitive path equality on Linux.
            self.artifacts
                .iter()
                .filter(|(_, a)| a.path == clean)
                .map(|(k, _)| k.clone())
                .collect()
        } else {
            let leaf = basename(&clean);
            self.artifacts
                .iter()
                .filter(|(_, a)| basename(&a.path) == leaf)
                .map(|(k, _)| k.clone())
                .collect()
        };
        if candidates.len() != 1 {
            // RC7-160: An atomic write-then-rename (`rename` into `/etc/cron.d/`
            // or `/etc/systemd/system/`) creates the persistence artifact without a
            // preceding in-place `create` in that directory. Register and advance it
            // when the canonical full destination path classifies as persistence.
            if candidates.is_empty() && is_full_path && obs.operation == "rename" {
                if let Some(class) = classify_artifact(&clean) {
                    let new_key = self.upsert(obs, class);
                    self.advance(
                        &new_key,
                        LifecycleStage::Modified,
                        obs,
                        "high",
                        "rename_installed",
                    );
                }
            }
            return;
        }
        let key = candidates[0].clone();
        // W8-M57: A decoy leaf-only unlink (e.g. `rm /tmp/foo.service`) MUST NEVER
        // transition a real tracked persistence artifact to `Disabled` for 24 hours.
        // Only record leaf-only evidence without mutating lifecycle state to Disabled.
        if !is_full_path && obs.operation == "unlink" {
            let now = self.clock_ns;
            if let Some(state) = self.artifacts.get_mut(&key) {
                Self::record_evidence(state, obs, "leaf_only_unlink_unverified", now);
            }
            return;
        }
        let stage = if obs.operation == "unlink" {
            LifecycleStage::Disabled
        } else {
            LifecycleStage::Modified
        };
        let detail = if is_full_path {
            "full_path"
        } else {
            "leaf_only"
        };
        let can_advance = stage == LifecycleStage::Disabled
            || stage == LifecycleStage::Modified
            || self
                .artifacts
                .get(&key)
                .is_some_and(|a| a.stage >= LifecycleStage::Registered);
        if can_advance {
            let conf = if is_full_path { "high" } else { "medium" };
            self.advance(&key, stage, obs, conf, detail);
        } else {
            let now = self.clock_ns;
            if let Some(state) = self.artifacts.get_mut(&key) {
                Self::record_evidence(state, obs, detail, now);
            }
        }
    }

    fn observe_exec(&mut self, obs: &Observation<'_>) {
        // R20-T1-06: Strip kernel `" (deleted)"` suffix before matching executed
        // binaries against tracked persistence artifacts.
        let target_raw = normalize_path(obs.peer_path);
        let target = target_raw
            .strip_suffix(" (deleted)")
            .unwrap_or(&target_raw)
            .to_string();
        let actor_raw = normalize_path(obs.actor_exe);
        let actor = actor_raw
            .strip_suffix(" (deleted)")
            .unwrap_or(&actor_raw)
            .to_string();
        let now = self.clock_ns;
        let candidates: Vec<(String, bool)> = self
            .artifacts
            .iter()
            .filter_map(|(k, a)| {
                let ap = a.path.as_str();
                // R9-M-08: Exact case-sensitive match or '/' path-component boundary
                // (never allow `/usr/bin/foo` to match `/usr/bin/foobar`).
                let hit = !target.is_empty()
                    && !ap.is_empty()
                    && (target == ap
                        || crate::detect::has_path_prefix(&target, ap)
                        // R44-T2-02: Strip leading '/' from `ap` so absolute tracked paths
                        // do not produce a dead `//etc/...` suffix pattern.
                        || {
                            let ap_rel = ap.trim_start_matches('/');
                            ap_rel.len() > 8 && target.ends_with(&format!("/{ap_rel}"))
                        });
                if hit {
                    Some((k.clone(), true))
                } else {
                    None
                }
            })
            .collect();
        for (key, _) in candidates {
            let in_window = self
                .artifacts
                .get(&key)
                .and_then(|a| a.execution_deadline_ns.or(a.activation_deadline_ns))
                .is_some_and(|deadline| deadline >= now);
            if in_window
                || self
                    .artifacts
                    .get(&key)
                    .is_some_and(|a| a.stage >= LifecycleStage::Registered)
            {
                self.advance(
                    &key,
                    LifecycleStage::ExecutionObserved,
                    obs,
                    "high",
                    "exec_target_match",
                );
            }
        }

        if let Some(daemon) = activation_daemon(&target).or_else(|| activation_daemon(&actor)) {
            let daemon_matches = |m: Mechanism| -> bool {
                match daemon {
                    "systemd manager start" => matches!(
                        m,
                        Mechanism::SystemdUnit
                            | Mechanism::SystemdGenerator
                            | Mechanism::InitScript
                            | Mechanism::RcLocal
                            | Mechanism::Autostart
                            | Mechanism::LoaderConfig
                    ),
                    "cron daemon wake" | "anacron run" => matches!(m, Mechanism::Cron),
                    "sshd restart" => matches!(
                        m,
                        Mechanism::Sshd | Mechanism::AuthorizedKeys | Mechanism::Pam
                    ),
                    "login service" => matches!(
                        m,
                        Mechanism::Pam | Mechanism::ShellProfile | Mechanism::Sudoers
                    ),
                    _ => true,
                }
            };
            let targets: Vec<String> = self
                .artifacts
                .iter()
                .filter(|(_, a)| {
                    a.stage >= LifecycleStage::Registered
                        && a.activation_deadline_ns.is_some_and(|d| d >= now)
                        && daemon_matches(a.class.mechanism)
                })
                .map(|(k, _)| k.clone())
                .collect();
            for key in targets {
                self.advance(
                    &key,
                    LifecycleStage::ActivationObserved,
                    obs,
                    "medium",
                    "activation_daemon_exec",
                );
            }
        }
    }

    /// Feed one already-decoded, already-enriched observation into the tracker.
    pub(crate) fn observe(&mut self, obs: &Observation<'_>) {
        let now = self.now(obs.ts_ns);
        self.prune(now);
        match obs.source {
            "service" => self.observe_create(obs),
            "file" => self.observe_file(obs),
            "exec" => self.observe_exec(obs),
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn create<'a>(path: &'a str, ts: u64, exe: &'a str) -> Observation<'a> {
        Observation {
            ts_ns: ts,
            source: "service",
            operation: "create",
            actor_pid: 4242,
            actor_starttime: Some(11),
            actor_uid: 0,
            actor_comm: "sh",
            actor_exe: exe,
            actor_cgroup: "system.slice/warden.service",
            path,
            peer_path: "",
        }
    }

    fn exec<'a>(target: &'a str, ts: u64) -> Observation<'a> {
        Observation {
            ts_ns: ts,
            source: "exec",
            operation: "exec",
            actor_pid: 5150,
            actor_starttime: Some(22),
            actor_uid: 0,
            actor_comm: "systemd",
            actor_exe: "/usr/lib/systemd/systemd",
            actor_cgroup: "system.slice/systemd.service",
            path: "",
            peer_path: target,
        }
    }

    fn file_op<'a>(leaf: &'a str, op: &'a str, ts: u64) -> Observation<'a> {
        Observation {
            ts_ns: ts,
            source: "file",
            operation: op,
            actor_pid: 7777,
            actor_starttime: Some(33),
            actor_uid: 0,
            actor_comm: "mv",
            actor_exe: "/usr/bin/mv",
            actor_cgroup: "user.slice",
            path: leaf,
            peer_path: "",
        }
    }

    #[test]
    fn classifier_recognizes_specific_load_paths_but_not_ordinary_files() {
        let unit = classify_artifact("/etc/systemd/system/evil.service").unwrap();
        assert_eq!(unit.mechanism, Mechanism::SystemdUnit);
        assert_eq!(unit.role, ArtifactRole::UnitDefinition);
        assert!(
            !unit.registered_on_create,
            "a unit file alone is not enabled"
        );

        let link =
            classify_artifact("/etc/systemd/system/multi-user.target.wants/evil.service").unwrap();
        assert_eq!(link.role, ArtifactRole::EnablementLink);
        assert!(link.registered_on_create);

        assert_eq!(
            classify_artifact("/etc/cron.d/payload").unwrap().mechanism,
            Mechanism::Cron
        );
        assert_eq!(
            classify_artifact("/home/u/.ssh/authorized_keys")
                .unwrap()
                .mechanism,
            Mechanism::AuthorizedKeys
        );
        assert_eq!(
            classify_artifact("/repo/.git/hooks/post-commit")
                .unwrap()
                .mechanism,
            Mechanism::GitHook
        );
        assert_eq!(
            classify_artifact("/usr/lib/python3/site-packages/sitecustomize.py")
                .unwrap()
                .mechanism,
            Mechanism::PythonSite
        );
        assert!(classify_artifact("/tmp/notes.txt").is_none());
        assert!(classify_artifact("").is_none());
    }

    #[test]
    fn a_unit_is_created_then_wired_then_activated_then_executed() {
        let mut t = PersistenceTracker::new();
        t.observe(&create(
            "/etc/systemd/system/evil.service",
            1_000,
            "/usr/bin/sh",
        ));
        let first = t.drain();
        assert!(first.iter().any(|e| e.stage == LifecycleStage::Created));
        assert!(first.iter().all(|e| e.role != ArtifactRole::EnablementLink));

        t.observe(&create(
            "/etc/systemd/system/multi-user.target.wants/evil.service",
            2_000,
            "/usr/bin/ln",
        ));
        let wired = t.drain();
        assert!(wired
            .iter()
            .any(|e| e.stage == LifecycleStage::ActivationConfigured));

        t.observe(&exec("/usr/lib/systemd/systemd", 3_000));
        let activated = t.drain();
        assert!(activated
            .iter()
            .any(|e| e.stage == LifecycleStage::ActivationObserved));

        t.observe(&exec("/etc/systemd/system/evil.service", 4_000));
        let executed = t.drain();
        let hit = executed
            .iter()
            .find(|e| e.stage == LifecycleStage::ExecutionObserved)
            .expect("the planted unit's own execution is the final chain stage");
        assert_eq!(hit.mechanism, Mechanism::SystemdUnit);
        assert!(hit.chain.contains(&"created"));
        assert!(hit.chain.contains(&"activation_configured"));
        assert_eq!(hit.severity_level, 4);
        assert!(t.drain().is_empty(), "drain must not replay findings");
    }

    #[test]
    fn an_unrelated_exec_does_not_advance_the_chain() {
        let mut t = PersistenceTracker::new();
        t.observe(&create("/etc/cron.d/beacon", 1_000, "/usr/bin/sh"));
        let _ = t.drain();
        t.observe(&exec("/usr/bin/curl", 2_000));
        assert!(t.drain().is_empty());
    }

    #[test]
    fn an_ambiguous_leaf_is_not_attributed() {
        let mut t = PersistenceTracker::new();
        t.observe(&create(
            "/etc/systemd/system/a.service",
            1_000,
            "/usr/bin/sh",
        ));
        t.observe(&create(
            "/run/systemd/system/b.service",
            1_100,
            "/usr/bin/sh",
        ));
        let _ = t.drain();
        t.observe(&file_op("a.service", "unlink", 1_200));
        // One of two leaves matching? Only `a.service` matches; make a truly
        // ambiguous second artifact by using the same leaf in another path.
        t.observe(&create(
            "/usr/lib/systemd/system/a.service",
            1_250,
            "/usr/bin/dpkg",
        ));
        let _ = t.drain();
        t.observe(&file_op("a.service", "unlink", 1_300));
        assert!(
            t.drain().is_empty(),
            "a leaf shared by two artifacts must not be attributed to either"
        );
    }

    #[test]
    fn package_provenance_downgrades_only_low_sensitivity_packaged_paths() {
        assert!(package_write_is_low_risk(
            "/usr/bin/dpkg",
            "/usr/lib/systemd/system/foo.service"
        ));
        assert!(!package_write_is_low_risk(
            "/usr/bin/dpkg",
            "/etc/systemd/system/foo.service"
        ));
        assert!(!package_write_is_low_risk(
            "/usr/bin/sh",
            "/usr/lib/systemd/system/foo.service"
        ));
    }

    #[test]
    fn artifacts_and_pending_findings_are_bounded_and_loss_is_reported() {
        let mut t = PersistenceTracker::new();
        for i in 0..(MAX_ARTIFACTS + 40) {
            t.observe(&create(
                &format!("/etc/cron.d/job-{i}"),
                1_000 + i as u64,
                "/usr/bin/sh",
            ));
        }
        assert_eq!(t.len(), MAX_ARTIFACTS);
        assert!(t.evicted_artifacts > 0);
        assert!(t.pending_len() <= MAX_PENDING);
        assert!(t.dropped_findings > 0);

        let drained = t.drain();
        let max_drop = drained
            .iter()
            .map(|e| e.dropped_findings)
            .max()
            .unwrap_or(0);
        assert_eq!(max_drop, t.dropped_findings);
        assert!(t.drain().is_empty());
    }

    #[test]
    fn expired_artifacts_are_pruned_before_new_observations() {
        let mut t = PersistenceTracker::new();
        t.observe(&create("/etc/cron.d/old", 1_000, "/usr/bin/sh"));
        let _ = t.drain();
        t.observe(&create(
            "/etc/cron.d/new",
            1_000 + ARTIFACT_TTL_NS + 1,
            "/usr/bin/sh",
        ));
        assert_eq!(t.len(), 1);
    }

    #[test]
    fn a_recycled_pid_creates_a_new_actor_identity_not_an_inherited_one() {
        let mut t = PersistenceTracker::new();
        let mut first = create("/etc/cron.d/recycle", 1_000, "/usr/bin/sh");
        first.actor_starttime = Some(100);
        t.observe(&first);
        let mut recycled = create("/etc/cron.d/recycle", 2_000, "/usr/bin/sh");
        recycled.actor_starttime = Some(200);
        t.observe(&recycled);
        let state = t.artifacts.values().next().expect("artifact was recorded");
        assert_eq!(state.actors.len(), 2);
        assert_eq!(state.actors[0].starttime, Some(100));
        assert_eq!(state.actors[1].starttime, Some(200));
    }

    #[test]
    fn the_actor_relation_never_joins_unknown_to_measured() {
        assert!(same_measured_actor(Some(100), Some(100)));
        assert!(!same_measured_actor(Some(100), Some(200)));
        assert!(!same_measured_actor(Some(100), None));
        assert!(!same_measured_actor(None, Some(100)));
        assert!(!same_measured_actor(None, None));
    }

    #[test]
    fn unknown_then_measured_then_unknown_are_three_separate_actors() {
        let mut t = PersistenceTracker::new();
        let mut unknown = create("/etc/cron.d/identity", 1_000, "/usr/bin/sh");
        unknown.actor_starttime = None;
        t.observe(&unknown);
        let mut measured = create("/etc/cron.d/identity", 2_000, "/usr/bin/sh");
        measured.actor_starttime = Some(100);
        t.observe(&measured);
        let mut unknown_again = create("/etc/cron.d/identity", 3_000, "/usr/bin/sh");
        unknown_again.actor_starttime = None;
        t.observe(&unknown_again);
        let state = t.artifacts.values().next().expect("artifact was recorded");
        let anchors: Vec<_> = state.actors.iter().map(|a| a.starttime).collect();
        assert_eq!(anchors, vec![None, Some(100), None]);
        // Three observations, three evidence records, no silent refinement.
        assert_eq!(state.evidence.len(), 3);
        assert_eq!(
            state
                .evidence
                .iter()
                .map(|e| e.actor_starttime)
                .collect::<Vec<_>>(),
            vec![None, Some(100), None]
        );
    }

    #[test]
    fn two_distinct_measured_actors_are_never_merged_even_with_unknown_between() {
        let mut t = PersistenceTracker::new();
        let mut first = create("/etc/cron.d/identity", 1_000, "/usr/bin/sh");
        first.actor_starttime = Some(100);
        t.observe(&first);
        let mut unknown = create("/etc/cron.d/identity", 2_000, "/usr/bin/sh");
        unknown.actor_starttime = None;
        t.observe(&unknown);
        let mut second = create("/etc/cron.d/identity", 3_000, "/usr/bin/sh");
        second.actor_starttime = Some(200);
        t.observe(&second);
        let state = t.artifacts.values().next().expect("artifact was recorded");
        assert_eq!(state.actors.len(), 3);
        assert_eq!(state.actors[0].starttime, Some(100));
        assert_eq!(state.actors[1].starttime, None);
        assert_eq!(state.actors[2].starttime, Some(200));
    }

    #[test]
    fn repeated_same_measured_identity_is_one_actor_but_each_evidence_is_kept() {
        let mut t = PersistenceTracker::new();
        t.observe(&create("/etc/cron.d/identity", 1_000, "/usr/bin/sh"));
        t.observe(&create("/etc/cron.d/identity", 2_000, "/usr/bin/sh"));
        let state = t.artifacts.values().next().expect("artifact was recorded");
        assert_eq!(state.actors.len(), 1);
        assert_eq!(state.actors[0].starttime, Some(11));
        assert_eq!(state.evidence.len(), 2);
        assert!(state.evidence.iter().all(|e| e.actor_starttime == Some(11)));
    }

    #[test]
    fn cross_event_attribution_is_measured_only_with_one_known_anchor() {
        let mut t = PersistenceTracker::new();
        t.observe(&create("/etc/cron.d/identity", 1_000, "/usr/bin/sh"));
        let events = t.drain();
        assert_eq!(events[0].attribution_confidence, "measured");

        let mut t = PersistenceTracker::new();
        let mut unknown = create("/etc/cron.d/identity", 1_000, "/usr/bin/sh");
        unknown.actor_starttime = None;
        t.observe(&unknown);
        t.observe(&create("/etc/cron.d/identity", 2_000, "/usr/bin/sh"));
        let events = t.drain();
        assert_eq!(events[0].attribution_confidence, "unresolved");
    }

    #[test]
    fn a_recycled_pid_after_artifact_expiry_does_not_inherit_evidence() {
        let mut t = PersistenceTracker::new();
        let mut first = create("/etc/cron.d/recycle", 1_000, "/usr/bin/sh");
        first.actor_starttime = Some(100);
        t.observe(&first);
        let mut recycled = create(
            "/etc/cron.d/recycle",
            1_000 + ARTIFACT_TTL_NS + 1,
            "/usr/bin/sh",
        );
        recycled.actor_starttime = Some(200);
        t.observe(&recycled);
        let state = t.artifacts.values().next().expect("replacement artifact");
        assert_eq!(state.actors.len(), 1);
        assert_eq!(state.actors[0].starttime, Some(200));
        assert_eq!(state.first_seen_ns, 1_000 + ARTIFACT_TTL_NS + 1);
        assert_eq!(state.evidence.len(), 1);
    }

    #[test]
    fn evidence_identity_round_trips_and_old_records_default_to_unresolved() {
        let mut t = PersistenceTracker::new();
        let mut observed = create("/etc/cron.d/identity", 1_000, "/usr/bin/sh");
        observed.actor_starttime = Some(100);
        t.observe(&observed);
        let rec = t
            .artifacts
            .values()
            .next()
            .expect("artifact was recorded")
            .evidence
            .front()
            .expect("evidence was recorded")
            .clone();
        let json = serde_json::to_string(&rec).expect("serialize");
        assert!(json.contains("\"actor_starttime\":100"));
        let back: EvidenceRecord = serde_json::from_str(&json).expect("round trip");
        assert_eq!(back.actor_starttime, Some(100));

        // A record serialized before the field existed must remain readable,
        // and the missing anchor must stay UNKNOWN rather than becoming zero.
        let legacy = r#"{"ts_ns":1,"source":"file","operation":"create","actor_pid":7,"actor_exe":"/bin/sh"}"#;
        let old: EvidenceRecord = serde_json::from_str(legacy).expect("legacy evidence readable");
        assert_eq!(old.actor_starttime, None);
        let replayed = serde_json::to_string(&old).expect("replay legacy");
        assert!(replayed.contains("\"actor_starttime\":null"), "{replayed}");
        assert!(!replayed.contains("\"actor_starttime\":0"));
    }

    #[test]
    fn serialized_findings_carry_metadata_only() {
        let mut t = PersistenceTracker::new();
        t.observe(&create(
            "/home/u/.ssh/authorized_keys",
            1_000,
            "/usr/bin/sh",
        ));
        let events = t.drain();
        let json = serde_json::to_string(&events).expect("findings serialize");
        assert!(json.contains("authorized_keys"));
        assert!(json.contains("identity_file"));
        assert!(!json.contains("ssh-rsa"));
        assert!(!json.contains("cmdline"));
        assert!(!json.contains("PASSWORD"));
        assert!(events[0].actors[0].exe.ends_with("/usr/bin/sh"));
    }

    #[test]
    fn a_path_ladder_suffix_is_marked_as_truncated() {
        let mut t = PersistenceTracker::new();
        t.observe(&create(
            "/systemd/system/evil.service",
            1_000,
            "/usr/bin/sh",
        ));
        let events = t.drain();
        assert!(events.iter().any(|e| e.truncated_path_ladder));
    }

    #[test]
    fn one_measured_anchor_is_safe_to_share_with_the_finding() {
        let mut t = PersistenceTracker::new();
        let mut obs = create("/etc/cron.d/consistent", 1_000, "/usr/bin/sh");
        obs.actor_starttime = Some(444);
        t.observe(&obs);
        let events = t.drain();
        assert!(!events.is_empty());
        assert!(
            events.iter().all(|e| measured_actor_anchor(e) == Some(444)),
            "both lifecycle stages of one measured process may share the anchor"
        );
    }

    #[test]
    fn mixed_or_missing_anchors_are_never_promoted_to_a_number() {
        let mut t = PersistenceTracker::new();
        let mut unknown = create("/etc/cron.d/unknown", 1_000, "/usr/bin/sh");
        unknown.actor_starttime = None;
        t.observe(&unknown);
        let events = t.drain();
        assert!(!events.is_empty());
        assert!(events.iter().all(|e| measured_actor_anchor(e).is_none()));

        let mut t = PersistenceTracker::new();
        let mut first = create("/etc/cron.d/recycle", 1_000, "/usr/bin/sh");
        first.actor_starttime = Some(100);
        // Unlink is a LATER lifecycle stage than Registered, so it emits a new
        // event whose actor set spans both anchors.
        // W8-M57: Full-path unlink transitions to Disabled; leaf-only unlinks never disarm tracked artifacts.
        let mut recycled = file_op("/etc/cron.d/recycle", "unlink", 2_000);
        recycled.actor_pid = 4242;
        recycled.actor_starttime = Some(200);
        t.observe(&first);
        t.observe(&recycled);
        let events = t.drain();
        let anchors: Vec<_> = events.iter().map(measured_actor_anchor).collect();
        assert!(
            anchors.iter().any(Option::is_none),
            "a chain spanning a recycled pid must stay unresolved: {anchors:?}"
        );
    }

    #[test]
    fn sec_m11_spoofed_package_manager_and_unanchored_systemd_path_are_rejected() {
        assert!(!package_write_is_low_risk(
            "/tmp/dpkg",
            "/usr/lib/systemd/system/foo.service"
        ));
        assert!(!package_write_is_low_risk(
            "/usr/bin/dpkg",
            "/tmp/lib/systemd/system/evil.service"
        ));
        assert!(package_write_is_low_risk(
            "/usr/bin/dpkg",
            "/usr/lib/systemd/system/foo.service"
        ));
    }

    #[test]
    fn rasa_072_persistence_classifies_generators_dropins_dotfiles_udev_modprobe_at() {
        assert_eq!(
            classify_artifact("/etc/systemd/system-generators/evil-gen").map(|a| a.mechanism),
            Some(Mechanism::SystemdGenerator)
        );
        assert_eq!(
            classify_artifact("/etc/systemd/system/ssh.service.d/override.conf")
                .map(|a| a.mechanism),
            Some(Mechanism::SystemdUnit)
        );
        assert_eq!(
            classify_artifact("/home/alice/.zshrc").map(|a| a.mechanism),
            Some(Mechanism::ShellProfile)
        );
        assert_eq!(
            classify_artifact("/etc/udev/rules.d/99-backdoor.rules")
                .map(|a| (a.mechanism, a.matched_rule)),
            Some((Mechanism::InitScript, "udev_or_modprobe_rule"))
        );
        assert_eq!(
            classify_artifact("/etc/modprobe.d/evil.conf").map(|a| (a.mechanism, a.matched_rule)),
            Some((Mechanism::InitScript, "udev_or_modprobe_rule"))
        );
        assert_eq!(
            classify_artifact("/var/spool/cron/atjobs/a00001").map(|a| a.mechanism),
            Some(Mechanism::Cron)
        );
    }

    #[test]
    fn wave5_case_distinct_paths_and_existing_update_no_evict() {
        let mut engine = PersistenceTracker::new();
        let obs_upper = file_op("/etc/cron.d/Job", "create", 1_000);
        let obs_lower = file_op("/etc/cron.d/job", "create", 1_001);
        let k1 = engine.upsert(&obs_upper, classify_artifact("/etc/cron.d/Job").unwrap());
        let k2 = engine.upsert(&obs_lower, classify_artifact("/etc/cron.d/job").unwrap());
        assert_ne!(k1, k2, "Linux persistence paths must be case-sensitive");
        assert_eq!(engine.artifacts.len(), 2);

        // R9-M-07: Updating an existing key at capacity must not evict unrelated entries.
        for i in 0..MAX_ARTIFACTS {
            let p = format!("/etc/cron.d/fill_{i}");
            let o = file_op(&p, "create", 2_000 + i as u64);
            engine.upsert(&o, classify_artifact(&p).unwrap());
        }
        assert_eq!(engine.artifacts.len(), MAX_ARTIFACTS);
        let evicted_before = engine.evicted_artifacts;
        let existing_path = engine
            .artifacts
            .values()
            .next()
            .unwrap()
            .path
            .clone();
        let o_update = file_op(&existing_path, "create", 99_999);
        engine.upsert(&o_update, classify_artifact(&existing_path).unwrap());
        assert_eq!(engine.evicted_artifacts, evicted_before);
    }

    #[test]
    fn r27_t3_01_disabled_tombstone_resurrects_on_recreation() {
        let mut engine = PersistenceTracker::new();
        let path = "/etc/cron.d/backdoor";
        let create_obs = file_op(path, "create", 1_000);
        let key = engine.upsert(&create_obs, classify_artifact(path).unwrap());
        assert_eq!(engine.artifacts[&key].stage, LifecycleStage::Registered);

        // Full-path unlink transitions the artifact to a Disabled tombstone.
        let remove_obs = file_op(path, "unlink", 2_000);
        engine.observe(&remove_obs);
        assert_eq!(engine.artifacts[&key].stage, LifecycleStage::Disabled);

        // Recreating or modifying the same path must resurrect it from Disabled back to an active stage.
        let recreate_obs = file_op(path, "create", 3_000);
        engine.observe(&recreate_obs);
        assert_ne!(
            engine.artifacts[&key].stage,
            LifecycleStage::Disabled,
            "R27-T3-01: recreating a Disabled persistence path must resurrect its stage"
        );
    }
}

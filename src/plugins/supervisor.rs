//! Non-root plugin process lifecycle supervisor (`start` / `stop` / bounded restart).
//!
//! Security hardening applied to every spawned child process:
//! - Verifies Ed25519 manifest signature against an out-of-band
//!   [`PluginTrustStore`] when `require_signed` is `true` (WRD-P-01).
//! - Opens the binary with `O_NOFOLLOW | O_CLOEXEC`, verifies ancestor dirs,
//!   owner, permissions, and constant-time SHA-256, and executes the **exact
//!   verified file descriptor** via `libc::fexecve` to eliminate TOCTOU races
//!   (WRD-P-02).
//! - Refuses running plugins as UID 0; if invoked as root, drops supplementary
//!   groups (`setgroups(0, NULL)`), `setgid(expected_gid)`, and
//!   `setuid(expected_uid)` before `PR_SET_NO_NEW_PRIVS`. If invoked unprivileged,
//!   requires `geteuid() == expected_uid && getegid() == expected_gid` (WRD-P-03).
//! - Calls `env_clear()`, detaches stdio (`Stdio::null()`), disables core dumps
//!   (`RLIMIT_CORE = 0`), and isolates the child in its own session (`setsid`).
//! - Bounds restarts with exponential backoff and a hard `max_restarts` ceiling.
//! - Stops cleanly with `SIGTERM`, waits up to `shutdown_grace`, escalates to
//!   `SIGKILL` if needed, and reaps the child in [`Drop`].

use std::ffi::CString;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::ptr;
use std::time::{Duration, Instant};

use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};

use super::manifest::{open_and_verify_binary_fd, PluginManifest, PluginTrustStore};

/// Lifecycle state of a supervised plugin child process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SupervisorState {
    Stopped,
    Running,
    Backoff,
    Failed,
}

/// Restart and shutdown bounds for a supervised plugin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SupervisorPolicy {
    /// Arguments passed to the plugin binary.
    pub args: Vec<String>,
    /// Explicit environment variables allowed through `env_clear()`.
    pub allow_env: Vec<(String, String)>,
    /// Maximum restart attempts after initial launch before entering `Failed`.
    pub max_restarts: u32,
    /// Initial restart backoff delay (doubles each attempt up to `max_backoff`).
    pub initial_backoff: Duration,
    /// Upper bound on restart backoff delay.
    pub max_backoff: Duration,
    /// Grace period between `SIGTERM` and `SIGKILL`.
    pub shutdown_grace: Duration,
    /// Out-of-band trusted Ed25519 public keys (WRD-P-01).
    pub trust_store: PluginTrustStore,
    /// When `true` (default), unsigned manifests fail closed.
    pub require_signed: bool,
}

impl Default for SupervisorPolicy {
    fn default() -> Self {
        Self {
            args: Vec::new(),
            allow_env: Vec::new(),
            max_restarts: 5,
            initial_backoff: Duration::from_secs(1),
            max_backoff: Duration::from_secs(30),
            shutdown_grace: Duration::from_secs(3),
            trust_store: PluginTrustStore::new(),
            require_signed: true,
        }
    }
}

/// Non-root supervisor for a single manifest-pinned plugin binary.
pub struct PluginSupervisor {
    manifest: PluginManifest,
    policy: SupervisorPolicy,
    child: Option<Child>,
    state: SupervisorState,
    restart_count: u32,
    next_restart_at: Option<Instant>,
    last_exit_code: Option<i32>,
}

impl PluginSupervisor {
    /// Create a supervisor for `manifest`. Requires `binary_path` and
    /// `binary_sha256` to be present and valid.
    pub fn new(manifest: PluginManifest, policy: SupervisorPolicy) -> Result<Self> {
        manifest.validate()?;
        ensure!(
            manifest.binary_path.is_some() && manifest.binary_sha256.is_some(),
            "plugin '{}': supervisor requires both binary_path and binary_sha256",
            manifest.id
        );
        Ok(Self {
            manifest,
            policy,
            child: None,
            state: SupervisorState::Stopped,
            restart_count: 0,
            next_restart_at: None,
            last_exit_code: None,
        })
    }

    pub fn state(&self) -> SupervisorState {
        self.state
    }

    pub fn pid(&self) -> Option<u32> {
        self.child.as_ref().map(Child::id)
    }

    pub fn restart_count(&self) -> u32 {
        self.restart_count
    }

    pub fn last_exit_code(&self) -> Option<i32> {
        self.last_exit_code
    }

    /// Verify trust-store Ed25519 signature, open & hash the binary FD, enforce
    /// non-root privilege invariants, and execute the exact verified inode via
    /// `fexecve`.
    pub fn start(&mut self) -> Result<u32> {
        if let Some(child) = self.child.as_ref() {
            return Ok(child.id());
        }
        ensure!(
            self.manifest.enabled,
            "plugin '{}' is disabled",
            self.manifest.id
        );

        self.manifest
            .verify_signature_with_trust(&self.policy.trust_store, self.policy.require_signed)?;

        let euid = unsafe { libc::geteuid() };
        let egid = unsafe { libc::getegid() };
        let target_uid = self.manifest.expected_uid;
        let target_gid = self.manifest.expected_gid;
        let drop_from_root = euid == 0;

        if drop_from_root {
            ensure!(
                target_uid != 0 && target_gid != 0,
                "plugin '{}': refusing to spawn plugin as root (expected_uid/expected_gid must be non-zero)",
                self.manifest.id
            );
        } else {
            ensure!(
                euid == target_uid && egid == target_gid,
                "plugin '{}': unprivileged supervisor uid/gid ({euid}/{egid}) does not match expected ({target_uid}/{target_gid})",
                self.manifest.id
            );
        }

        let bin = self
            .manifest
            .binary_path
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("plugin '{}': missing binary_path", self.manifest.id))?;
        let expected_sha = self
            .manifest
            .binary_sha256
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("plugin '{}': missing binary_sha256", self.manifest.id))?;
        let verified_file =
            open_and_verify_binary_fd(bin, expected_sha, Some(self.manifest.expected_uid))?;
        let verified_fd = verified_file.as_raw_fd();

        // Pre-allocate CString argv and envp BEFORE fork/pre_exec so `pre_exec`
        // performs zero heap allocations.
        let mut argv_c: Vec<CString> = Vec::with_capacity(1 + self.policy.args.len());
        argv_c.push(
            CString::new(bin.to_string_lossy().as_bytes())
                .context("binary_path contains NUL byte")?,
        );
        for arg in &self.policy.args {
            argv_c.push(CString::new(arg.as_bytes()).context("plugin arg contains NUL byte")?);
        }
        let mut argv_ptrs: Vec<*const libc::c_char> =
            argv_c.iter().map(|s| s.as_ptr()).collect();
        argv_ptrs.push(ptr::null());

        let mut envp_c: Vec<CString> = Vec::with_capacity(self.policy.allow_env.len());
        for (k, v) in &self.policy.allow_env {
            ensure!(
                !k.is_empty() && !k.contains('=') && !k.bytes().any(|b| b < 0x20 || b == 0x7f),
                "invalid allow_env key"
            );
            envp_c.push(
                CString::new(format!("{k}={v}")).context("allow_env entry contains NUL byte")?,
            );
        }
        let mut envp_ptrs: Vec<*const libc::c_char> =
            envp_c.iter().map(|s| s.as_ptr()).collect();
        envp_ptrs.push(ptr::null());

        let argv_addr = argv_ptrs.as_ptr() as usize;
        let envp_addr = envp_ptrs.as_ptr() as usize;

        let mut cmd = Command::new("/bin/false");
        cmd.env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());

        // SAFETY: only async-signal-safe libc calls and pre-allocated pointers
        // are used inside `pre_exec`. `verified_file`, `argv_*`, and `envp_*`
        // all remain alive in this stack frame until after `cmd.spawn()` returns
        // (after the child has executed `fexecve`).
        unsafe {
            cmd.pre_exec(move || {
                // Drop privileges first when invoked as root.
                if drop_from_root {
                    if libc::setgroups(0, ptr::null()) != 0 {
                        return Err(io::Error::last_os_error());
                    }
                    if libc::setgid(target_gid) != 0 {
                        return Err(io::Error::last_os_error());
                    }
                    if libc::setuid(target_uid) != 0 {
                        return Err(io::Error::last_os_error());
                    }
                }

                // WRD-D-01: Unconditionally clear all Linux capabilities inside
                // pre_exec (even when euid != 0, e.g. User=warden with ambient caps).
                let amb_rc = libc::prctl(
                    libc::PR_CAP_AMBIENT,
                    libc::PR_CAP_AMBIENT_CLEAR_ALL,
                    0,
                    0,
                    0,
                );
                if amb_rc != 0 {
                    let err = io::Error::last_os_error();
                    if err.raw_os_error() != Some(libc::EINVAL) {
                        return Err(err);
                    }
                }
                #[repr(C)]
                struct CapUserHeader {
                    version: u32,
                    pid: i32,
                }
                #[repr(C)]
                #[derive(Clone, Copy)]
                struct CapUserData {
                    effective: u32,
                    permitted: u32,
                    inheritable: u32,
                }
                const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
                let hdr = CapUserHeader {
                    version: LINUX_CAPABILITY_VERSION_3,
                    pid: 0,
                };
                let zero_caps = [CapUserData {
                    effective: 0,
                    permitted: 0,
                    inheritable: 0,
                }; 2];
                if libc::syscall(
                    libc::SYS_capset,
                    &hdr as *const CapUserHeader,
                    zero_caps.as_ptr(),
                ) != 0
                {
                    return Err(io::Error::last_os_error());
                }

                // Prevent gaining privileges via setuid/setgid executables.
                if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                    return Err(io::Error::last_os_error());
                }
                // Disable core dumps so plugin memory cannot leak onto disk.
                let zero = libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                };
                if libc::setrlimit(libc::RLIMIT_CORE, &zero) != 0 {
                    return Err(io::Error::last_os_error());
                }
                // Create a new session so group signaling reaps helper children cleanly.
                let _ = libc::setsid();

                // Execute the exact verified inode (zero TOCTOU).
                libc::fexecve(
                    verified_fd,
                    argv_addr as *const *const libc::c_char,
                    envp_addr as *const *const libc::c_char,
                );
                Err(io::Error::last_os_error())
            });
        }

        let child = cmd.spawn().with_context(|| {
            format!(
                "failed to fexecve verified plugin '{}' from '{}'",
                self.manifest.id,
                bin.display()
            )
        })?;
        drop(verified_file);
        drop(argv_ptrs);
        drop(argv_c);
        drop(envp_ptrs);
        drop(envp_c);

        let pid = child.id();
        self.child = Some(child);
        self.state = SupervisorState::Running;
        self.next_restart_at = None;
        Ok(pid)
    }

    /// Poll child status and trigger bounded restart with exponential backoff
    /// if the child exited unexpectedly.
    pub fn tick(&mut self, now: Instant) -> Result<SupervisorState> {
        if let Some(child) = self.child.as_mut() {
            match child.try_wait() {
                Ok(None) => {
                    self.state = SupervisorState::Running;
                    return Ok(self.state);
                }
                Ok(Some(status)) => {
                    self.last_exit_code = status.code();
                    self.child = None;
                    if self.restart_count >= self.policy.max_restarts {
                        self.state = SupervisorState::Failed;
                        self.next_restart_at = None;
                        return Ok(self.state);
                    }
                    let shift = self.restart_count.min(16);
                    let factor = 1u32 << shift;
                    let delay = self
                        .policy
                        .initial_backoff
                        .saturating_mul(factor)
                        .min(self.policy.max_backoff);
                    self.next_restart_at = Some(now + delay);
                    self.state = SupervisorState::Backoff;
                    return Ok(self.state);
                }
                Err(err) => {
                    return Err(err).context("failed to poll plugin child status");
                }
            }
        }

        if self.state == SupervisorState::Backoff {
            if let Some(due) = self.next_restart_at {
                if now >= due {
                    self.restart_count = self.restart_count.saturating_add(1);
                    if let Err(err) = self.start() {
                        if self.restart_count >= self.policy.max_restarts {
                            self.state = SupervisorState::Failed;
                            self.next_restart_at = None;
                        } else {
                            self.next_restart_at = Some(now + self.policy.max_backoff);
                        }
                        return Err(err);
                    }
                }
            }
        }

        Ok(self.state)
    }

    /// Gracefully stop the supervised plugin: `SIGTERM` -> wait `shutdown_grace`
    /// -> `SIGKILL` fallback -> `wait()` to prevent zombies.
    pub fn stop(&mut self) -> Result<()> {
        let Some(mut child) = self.child.take() else {
            if self.state != SupervisorState::Failed {
                self.state = SupervisorState::Stopped;
            }
            self.next_restart_at = None;
            return Ok(());
        };
        let pid = child.id() as libc::pid_t;
        if pid <= 1 {
            bail!("refusing to signal non-positive/init pid {pid}");
        }

        // Prefer signaling the child's process group created by setsid().
        unsafe {
            if libc::kill(-pid, libc::SIGTERM) != 0 {
                let _ = libc::kill(pid, libc::SIGTERM);
            }
        }

        let deadline = Instant::now() + self.policy.shutdown_grace;
        let poll_step = Duration::from_millis(25);
        loop {
            match child.try_wait()? {
                Some(status) => {
                    self.last_exit_code = status.code();
                    self.state = SupervisorState::Stopped;
                    self.next_restart_at = None;
                    return Ok(());
                }
                None => {
                    if Instant::now() >= deadline {
                        break;
                    }
                    std::thread::sleep(poll_step);
                }
            }
        }

        // Escalate to SIGKILL and reap.
        unsafe {
            if libc::kill(-pid, libc::SIGKILL) != 0 {
                let _ = libc::kill(pid, libc::SIGKILL);
            }
        }
        let status = child.wait().context("failed to reap killed plugin child")?;
        self.last_exit_code = status.code();
        self.state = SupervisorState::Stopped;
        self.next_restart_at = None;
        Ok(())
    }
}

impl Drop for PluginSupervisor {
    fn drop(&mut self) {
        self.policy.shutdown_grace = self.policy.shutdown_grace.min(Duration::from_millis(500));
        let _ = self.stop();
    }
}

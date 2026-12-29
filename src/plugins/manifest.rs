//! Plugin manifest (`plugin.toml`) parsing, out-of-band Ed25519 trust store,
//! and filesystem supply-chain verification.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};

use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};

use crate::crypto::verify_ed25519_hex;
use crate::hmac::{ct_eq, hex, sha256};

use super::protocol::{is_valid_plugin_id, PluginCapability, PluginEventKind};

/// Domain separator for unambiguous length-prefixed Ed25519 manifest signing.
pub const MANIFEST_SIGNING_DOMAIN: &str = "warden-plugin-manifest-v1\0";

/// Default per-request socket I/O timeout (milliseconds).
pub const DEFAULT_TIMEOUT_MS: u64 = 250;
pub const MIN_TIMEOUT_MS: u64 = 10;
pub const MAX_TIMEOUT_MS: u64 = 5_000;

/// Default bounded per-plugin event queue capacity.
pub const DEFAULT_MAX_QUEUE_LEN: usize = 256;
pub const MAX_QUEUE_LEN: usize = 4_096;

/// Default max accepted proposals per plugin per 60-second window.
pub const DEFAULT_MAX_PROPOSALS_PER_MIN: u32 = 60;
pub const MAX_PROPOSALS_PER_MIN: u32 = 600;

/// Default circuit breaker failure threshold before tripping `Open`.
pub const DEFAULT_CIRCUIT_THRESHOLD: u32 = 5;
pub const MAX_CIRCUIT_THRESHOLD: u32 = 50;

/// Default circuit breaker cooldown before probing `HalfOpen` (seconds).
pub const DEFAULT_CIRCUIT_COOLDOWN_SECS: u64 = 30;
pub const MAX_CIRCUIT_COOLDOWN_SECS: u64 = 3_600;

/// Maximum manifest file size (64 KiB) to prevent config DoS.
const MAX_MANIFEST_BYTES: u64 = 64 * 1024;

/// Maximum plugin binary size hashed on startup (128 MiB).
const MAX_BINARY_BYTES: u64 = 128 * 1024 * 1024;

fn default_true() -> bool {
    true
}
fn default_timeout_ms() -> u64 {
    DEFAULT_TIMEOUT_MS
}
fn default_max_queue_len() -> usize {
    DEFAULT_MAX_QUEUE_LEN
}
fn default_max_proposals_per_min() -> u32 {
    DEFAULT_MAX_PROPOSALS_PER_MIN
}
fn default_circuit_threshold() -> u32 {
    DEFAULT_CIRCUIT_THRESHOLD
}
fn default_circuit_cooldown_secs() -> u64 {
    DEFAULT_CIRCUIT_COOLDOWN_SECS
}

/// Out-of-band root-of-trust containing approved Ed25519 publisher public keys.
///
/// Manifest signatures are **never** trusted against a self-declared key unless
/// that key is explicitly present in this store (WRD-P-01).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PluginTrustStore {
    trusted_pubkeys_hex: BTreeSet<String>,
}

impl PluginTrustStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a 32-byte lowercase Ed25519 public key (64 hex chars) to the trust store.
    pub fn add_pubkey_hex(&mut self, pubkey_hex: &str) -> Result<()> {
        let normalized = pubkey_hex.trim().to_ascii_lowercase();
        ensure!(
            is_lower_hex_len(&normalized, 64),
            "trusted Ed25519 public key must be 64 hex characters"
        );
        self.trusted_pubkeys_hex.insert(normalized);
        Ok(())
    }

    /// Construct a trust store from an iterator of hex public keys.
    pub fn from_pubkeys<I, S>(keys: I) -> Result<Self>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut store = Self::new();
        for key in keys {
            store.add_pubkey_hex(key.as_ref())?;
        }
        Ok(store)
    }

    /// Constant-time membership check against all trusted publisher keys.
    pub fn is_trusted(&self, candidate_hex: &str) -> bool {
        let cand = candidate_hex.as_bytes();
        let mut matched = false;
        for trusted in &self.trusted_pubkeys_hex {
            if ct_eq(trusted.as_bytes(), cand) {
                matched = true;
            }
        }
        matched
    }

    pub fn is_empty(&self) -> bool {
        self.trusted_pubkeys_hex.is_empty()
    }

    pub fn len(&self) -> usize {
        self.trusted_pubkeys_hex.len()
    }
}

/// Declarative, deny-unknown-fields manifest describing one external plugin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginManifest {
    /// Stable identifier (`[a-z0-9_-]{1,64}`).
    pub id: String,
    /// Human-readable plugin version string.
    pub version: String,
    /// Whether this plugin is active.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Absolute path to the plugin's `AF_UNIX` stream socket.
    pub socket_path: PathBuf,
    /// Exact UID required from `SO_PEERCRED`.
    pub expected_uid: u32,
    /// Exact GID required from `SO_PEERCRED`.
    pub expected_gid: u32,
    /// Optional path to the plugin binary for SHA-256 integrity pinning.
    #[serde(default)]
    pub binary_path: Option<PathBuf>,
    /// Required lowercase 64-hex SHA-256 digest when `binary_path` is set.
    #[serde(default)]
    pub binary_sha256: Option<String>,
    /// Optional 32-byte Ed25519 public key (64 lowercase hex chars). Must also
    /// appear in the host's out-of-band [`PluginTrustStore`] to be accepted.
    #[serde(default)]
    pub ed25519_pubkey_hex: Option<String>,
    /// Required detached 64-byte Ed25519 signature (128 lowercase hex chars)
    /// over [`Self::canonical_signing_payload`] when `ed25519_pubkey_hex` is set.
    #[serde(default)]
    pub manifest_signature_ed25519: Option<String>,
    /// Events this plugin is permitted to receive.
    pub allowed_events: Vec<PluginEventKind>,
    /// Proposal capabilities this plugin is permitted to exercise.
    #[serde(default)]
    pub allowed_capabilities: Vec<PluginCapability>,
    /// Per-RPC send/receive timeout in milliseconds.
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    /// Bounded queue capacity before events are dropped non-blockingly.
    #[serde(default = "default_max_queue_len")]
    pub max_queue_len: usize,
    /// Maximum accepted proposals per 60-second window.
    #[serde(default = "default_max_proposals_per_min")]
    pub max_proposals_per_min: u32,
    /// Consecutive failures before the circuit breaker opens.
    #[serde(default = "default_circuit_threshold")]
    pub circuit_breaker_threshold: u32,
    /// Cooldown in seconds before attempting a `HalfOpen` probe.
    #[serde(default = "default_circuit_cooldown_secs")]
    pub circuit_breaker_cooldown_secs: u64,
}

impl PluginManifest {
    /// Parse and strictly validate a `plugin.toml` string.
    pub fn from_toml_str(input: &str) -> Result<Self> {
        ensure!(
            input.len() as u64 <= MAX_MANIFEST_BYTES,
            "plugin manifest exceeds {MAX_MANIFEST_BYTES} bytes"
        );
        let manifest: Self =
            toml::from_str(input).context("failed to parse plugin manifest TOML")?;
        manifest.validate()?;
        Ok(manifest)
    }

    /// Validate all structural, path, identity, and bound invariants.
    pub fn validate(&self) -> Result<()> {
        ensure!(
            is_valid_plugin_id(&self.id),
            "invalid plugin id '{}' (must match [a-z0-9_-]{{1,64}})",
            self.id
        );
        ensure!(
            !self.version.is_empty() && self.version.len() <= 64,
            "plugin '{}': version must be 1..=64 bytes",
            self.id
        );
        ensure!(
            !self.version.bytes().any(|b| b < 0x20 || b == 0x7f),
            "plugin '{}': version contains control characters",
            self.id
        );
        validate_abs_clean_path(&self.socket_path, "socket_path")?;

        ensure!(
            !self.allowed_events.is_empty(),
            "plugin '{}': allowed_events must not be empty",
            self.id
        );

        let event_set: BTreeSet<_> = self.allowed_events.iter().copied().collect();
        ensure!(
            event_set.len() == self.allowed_events.len(),
            "plugin '{}': duplicate entries in allowed_events",
            self.id
        );
        let cap_set: BTreeSet<_> = self.allowed_capabilities.iter().copied().collect();
        ensure!(
            cap_set.len() == self.allowed_capabilities.len(),
            "plugin '{}': duplicate entries in allowed_capabilities",
            self.id
        );

        ensure!(
            (MIN_TIMEOUT_MS..=MAX_TIMEOUT_MS).contains(&self.timeout_ms),
            "plugin '{}': timeout_ms {} out of range [{MIN_TIMEOUT_MS}, {MAX_TIMEOUT_MS}]",
            self.id,
            self.timeout_ms
        );
        ensure!(
            (1..=MAX_QUEUE_LEN).contains(&self.max_queue_len),
            "plugin '{}': max_queue_len {} out of range [1, {MAX_QUEUE_LEN}]",
            self.id,
            self.max_queue_len
        );
        ensure!(
            self.max_proposals_per_min <= MAX_PROPOSALS_PER_MIN,
            "plugin '{}': max_proposals_per_min {} exceeds {MAX_PROPOSALS_PER_MIN}",
            self.id,
            self.max_proposals_per_min
        );
        ensure!(
            (1..=MAX_CIRCUIT_THRESHOLD).contains(&self.circuit_breaker_threshold),
            "plugin '{}': circuit_breaker_threshold {} out of range [1, {MAX_CIRCUIT_THRESHOLD}]",
            self.id,
            self.circuit_breaker_threshold
        );
        ensure!(
            (1..=MAX_CIRCUIT_COOLDOWN_SECS).contains(&self.circuit_breaker_cooldown_secs),
            "plugin '{}': circuit_breaker_cooldown_secs {} out of range [1, {MAX_CIRCUIT_COOLDOWN_SECS}]",
            self.id,
            self.circuit_breaker_cooldown_secs
        );

        match (&self.binary_path, &self.binary_sha256) {
            (Some(bin), Some(digest)) => {
                validate_abs_clean_path(bin, "binary_path")?;
                ensure!(
                    is_lower_sha256_hex(digest),
                    "plugin '{}': binary_sha256 must be 64 lowercase hex characters",
                    self.id
                );
            }
            (Some(_), None) => {
                bail!(
                    "plugin '{}': binary_sha256 is required when binary_path is set",
                    self.id
                );
            }
            (None, Some(_)) => {
                bail!(
                    "plugin '{}': binary_path is required when binary_sha256 is set",
                    self.id
                );
            }
            (None, None) => {}
        }

        match (&self.ed25519_pubkey_hex, &self.manifest_signature_ed25519) {
            (Some(pk), Some(sig)) => {
                ensure!(
                    is_lower_hex_len(pk, 64),
                    "plugin '{}': ed25519_pubkey_hex must be 64 lowercase hex characters",
                    self.id
                );
                ensure!(
                    is_lower_hex_len(sig, 128),
                    "plugin '{}': manifest_signature_ed25519 must be 128 lowercase hex characters",
                    self.id
                );
            }
            (Some(_), None) => {
                bail!(
                    "plugin '{}': manifest_signature_ed25519 is required when ed25519_pubkey_hex is set",
                    self.id
                );
            }
            (None, Some(_)) => {
                bail!(
                    "plugin '{}': ed25519_pubkey_hex is required when manifest_signature_ed25519 is set",
                    self.id
                );
            }
            (None, None) => {}
        }

        Ok(())
    }

    /// Unambiguous, domain-separated, length-prefixed payload covered by
    /// `manifest_signature_ed25519` (WRD-P-05).
    ///
    /// Includes **all** security-relevant fields including bounds (`timeout_ms`,
    /// `max_queue_len`, `max_proposals_per_min`, `circuit_breaker_*`, `enabled`).
    pub fn canonical_signing_payload(&self) -> Vec<u8> {
        fn push_field(out: &mut Vec<u8>, value: &str) {
            out.extend_from_slice(&(value.len() as u32).to_be_bytes());
            out.extend_from_slice(value.as_bytes());
        }

        let mut events: Vec<&str> = self
            .allowed_events
            .iter()
            .map(|e| match e {
                PluginEventKind::OnFinding => "on_finding",
                PluginEventKind::OnInventory => "on_inventory",
                PluginEventKind::OnHealth => "on_health",
            })
            .collect();
        events.sort_unstable();

        let mut caps: Vec<&str> = self
            .allowed_capabilities
            .iter()
            .map(|c| match c {
                PluginCapability::EmitFinding => "emit_finding",
                PluginCapability::ProposeQuarantineIp => "propose_quarantine_ip",
                PluginCapability::EnrichMetadata => "enrich_metadata",
            })
            .collect();
        caps.sort_unstable();

        let bin_path = self
            .binary_path
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        let bin_hash = self.binary_sha256.as_deref().unwrap_or("");

        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(MANIFEST_SIGNING_DOMAIN.as_bytes());
        push_field(&mut out, &self.id);
        push_field(&mut out, &self.version);
        push_field(&mut out, if self.enabled { "true" } else { "false" });
        push_field(&mut out, &self.socket_path.to_string_lossy());
        push_field(&mut out, &self.expected_uid.to_string());
        push_field(&mut out, &self.expected_gid.to_string());
        push_field(&mut out, &bin_path);
        push_field(&mut out, bin_hash);
        push_field(&mut out, &events.join(","));
        push_field(&mut out, &caps.join(","));
        push_field(&mut out, &self.timeout_ms.to_string());
        push_field(&mut out, &self.max_queue_len.to_string());
        push_field(&mut out, &self.max_proposals_per_min.to_string());
        push_field(&mut out, &self.circuit_breaker_threshold.to_string());
        push_field(&mut out, &self.circuit_breaker_cooldown_secs.to_string());
        out
    }

    /// Verify `manifest_signature_ed25519` against an **out-of-band**
    /// [`PluginTrustStore`] (WRD-P-01).
    ///
    /// - When `require_signed` is `true`, unsigned manifests fail closed.
    /// - A self-signed manifest whose key is absent from `trust_store` is
    ///   always rejected.
    pub fn verify_signature_with_trust(
        &self,
        trust_store: &PluginTrustStore,
        require_signed: bool,
    ) -> Result<()> {
        let (Some(pk), Some(sig)) = (&self.ed25519_pubkey_hex, &self.manifest_signature_ed25519)
        else {
            if require_signed {
                bail!(
                    "plugin '{}': unsigned manifest rejected (require_signed_plugins=true)",
                    self.id
                );
            }
            return Ok(());
        };
        ensure!(
            trust_store.is_trusted(pk),
            "plugin '{}': Ed25519 public key is not in the trusted key store",
            self.id
        );
        let payload = self.canonical_signing_payload();
        ensure!(
            verify_ed25519_hex(pk, &payload, sig),
            "plugin '{}': Ed25519 manifest signature verification failed",
            self.id
        );
        Ok(())
    }

    pub fn allows_event(&self, kind: PluginEventKind) -> bool {
        self.allowed_events.contains(&kind)
    }

    pub fn allows_capability(&self, cap: PluginCapability) -> bool {
        self.allowed_capabilities.contains(&cap)
    }
}

fn is_lower_hex_len(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_lower_sha256_hex(s: &str) -> bool {
    is_lower_hex_len(s, 64)
}

fn validate_abs_clean_path(path: &Path, field: &str) -> Result<()> {
    ensure!(
        path.is_absolute(),
        "{field} '{}' must be an absolute path",
        path.display()
    );
    ensure!(
        !path.components().any(|c| matches!(c, Component::ParentDir)),
        "{field} '{}' must not contain '..'",
        path.display()
    );
    Ok(())
}

/// Walk every ancestor directory of `path` (from `/` down to `parent`) and
/// reject any symlink or group/world-writable non-sticky directory (WRD-P-02/P-04).
pub fn verify_no_symlink_ancestors(path: &Path, allowed_owner_uid: Option<u32>) -> Result<()> {
    validate_abs_clean_path(path, "path")?;
    let Some(parent) = path.parent() else {
        return Ok(());
    };
    let mut cur = PathBuf::new();
    for comp in parent.components() {
        cur.push(comp);
        if cur == Path::new("/") {
            continue;
        }
        let meta = fs::symlink_metadata(&cur)
            .with_context(|| format!("failed to stat ancestor directory '{}'", cur.display()))?;
        ensure!(
            meta.is_dir() && !meta.file_type().is_symlink(),
            "ancestor '{}' must be a real directory (not a symlink)",
            cur.display()
        );
        let mode = meta.mode();
        // Allow sticky bit only on root-owned system dirs like /tmp when
        // checking non-socket parents; immediate parent is checked strictly
        // by callers for 0o022.
        let is_sticky_root_dir = (mode & 0o1000 != 0) && meta.uid() == 0;
        if !is_sticky_root_dir {
            ensure!(
                mode & 0o022 == 0,
                "ancestor directory '{}' must not be group- or world-writable (mode {:04o})",
                cur.display(),
                mode & 0o7777
            );
            if let Some(uid) = allowed_owner_uid {
                ensure!(
                    meta.uid() == 0 || meta.uid() == uid,
                    "ancestor directory '{}' owned by unexpected uid {} (expected 0 or {uid})",
                    cur.display(),
                    meta.uid()
                );
            }
        }
    }
    Ok(())
}

/// Verify that `socket_path` is a real Unix domain socket (never a symlink)
/// with non-symlinked ancestors, safe `0o022`-free permissions, and owned by
/// `expected_uid` (WRD-P-04).
pub fn verify_socket_path(socket_path: &Path, expected_uid: u32) -> Result<()> {
    validate_abs_clean_path(socket_path, "socket_path")?;
    verify_no_symlink_ancestors(socket_path, Some(expected_uid))?;

    let parent = socket_path
        .parent()
        .context("socket_path has no parent directory")?;
    let parent_meta = fs::symlink_metadata(parent)
        .with_context(|| format!("failed to stat socket parent '{}'", parent.display()))?;
    ensure!(
        parent_meta.is_dir() && !parent_meta.file_type().is_symlink(),
        "socket parent '{}' must be a real directory (not a symlink)",
        parent.display()
    );
    let parent_mode = parent_meta.mode();
    ensure!(
        parent_mode & 0o022 == 0,
        "socket parent '{}' must not be group- or world-writable (mode {:04o})",
        parent.display(),
        parent_mode & 0o7777
    );
    ensure!(
        parent_meta.uid() == 0 || parent_meta.uid() == expected_uid,
        "socket parent '{}' owned by unexpected uid {} (expected 0 or {expected_uid})",
        parent.display(),
        parent_meta.uid()
    );

    let sock_meta = fs::symlink_metadata(socket_path)
        .with_context(|| format!("failed to stat plugin socket '{}'", socket_path.display()))?;
    ensure!(
        !sock_meta.file_type().is_symlink(),
        "plugin socket '{}' must not be a symlink",
        socket_path.display()
    );
    ensure!(
        sock_meta.file_type().is_socket(),
        "plugin socket '{}' is not a Unix domain socket",
        socket_path.display()
    );
    let sock_mode = sock_meta.mode();
    ensure!(
        sock_mode & 0o022 == 0,
        "plugin socket '{}' must not be group- or world-writable (mode {:04o})",
        socket_path.display(),
        sock_mode & 0o7777
    );
    ensure!(
        sock_meta.uid() == expected_uid,
        "plugin socket '{}' owned by uid {}, expected {expected_uid}",
        socket_path.display(),
        sock_meta.uid()
    );
    Ok(())
}

/// Open and verify a plugin binary with `O_NOFOLLOW`, ancestor checks, owner
/// check (`0` or `expected_owner_uid`), safe permissions, and constant-time
/// SHA-256 verification. Returns the open verified [`File`] so callers can
/// execute it via `fexecve` without TOCTOU (WRD-P-02).
pub fn open_and_verify_binary_fd(
    binary_path: &Path,
    expected_sha256_hex: &str,
    expected_owner_uid: Option<u32>,
) -> Result<File> {
    validate_abs_clean_path(binary_path, "binary_path")?;
    ensure!(
        is_lower_sha256_hex(expected_sha256_hex),
        "expected SHA-256 must be 64 lowercase hex characters"
    );
    verify_no_symlink_ancestors(binary_path, expected_owner_uid)?;

    let mut file = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(binary_path)
        .with_context(|| format!("failed to open plugin binary '{}'", binary_path.display()))?;
    let meta = file
        .metadata()
        .with_context(|| format!("failed to fstat plugin binary '{}'", binary_path.display()))?;
    ensure!(
        meta.is_file(),
        "plugin binary '{}' must be a regular file",
        binary_path.display()
    );
    let mode = meta.mode();
    ensure!(
        mode & 0o022 == 0,
        "plugin binary '{}' must not be group- or world-writable (mode {:04o})",
        binary_path.display(),
        mode & 0o7777
    );
    if let Some(uid) = expected_owner_uid {
        ensure!(
            meta.uid() == 0 || meta.uid() == uid,
            "plugin binary '{}' owned by unexpected uid {} (expected 0 or {uid})",
            binary_path.display(),
            meta.uid()
        );
    } else {
        ensure!(
            meta.uid() == 0,
            "plugin binary '{}' must be owned by root (got uid {})",
            binary_path.display(),
            meta.uid()
        );
    }
    ensure!(
        meta.len() <= MAX_BINARY_BYTES,
        "plugin binary '{}' exceeds {MAX_BINARY_BYTES} bytes",
        binary_path.display()
    );

    // WRD-D-08: Stream SHA-256 in 64 KiB chunks instead of buffering up to 128 MiB in RAM.
    // WRD-D-10: Require ELF magic so `fexecve` with `O_CLOEXEC` never fails ambiguously on `#!` scripts.
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    let mut magic = [0u8; 4];
    let mut magic_len: usize = 0;
    loop {
        let n = file
            .read(&mut buf)
            .with_context(|| format!("failed to read plugin binary '{}'", binary_path.display()))?;
        if n == 0 {
            break;
        }
        if magic_len < 4 {
            let take = (4 - magic_len).min(n);
            magic[magic_len..magic_len + take].copy_from_slice(&buf[..take]);
            magic_len += take;
        }
        total = total
            .checked_add(n as u64)
            .ok_or_else(|| anyhow::anyhow!("plugin binary size overflow"))?;
        ensure!(
            total <= MAX_BINARY_BYTES,
            "plugin binary '{}' exceeds {MAX_BINARY_BYTES} bytes",
            binary_path.display()
        );
        ctx.update(&buf[..n]);
    }
    ensure!(
        magic_len == 4 && &magic == b"\x7fELF",
        "plugin binary '{}' must be a compiled ELF executable (got non-ELF header)",
        binary_path.display()
    );
    let digest = ctx.finish();
    let actual_hex = hex(digest.as_ref());
    ensure!(
        ct_eq(actual_hex.as_bytes(), expected_sha256_hex.as_bytes()),
        "plugin binary '{}' SHA-256 mismatch (got {actual_hex})",
        binary_path.display()
    );
    Ok(file)
}

/// Convenience wrapper verifying a plugin binary's SHA-256 without keeping the FD open.
pub fn verify_binary_sha256(
    binary_path: &Path,
    expected_sha256_hex: &str,
    expected_owner_uid: Option<u32>,
) -> Result<()> {
    let _ = open_and_verify_binary_fd(binary_path, expected_sha256_hex, expected_owner_uid)?;
    Ok(())
}

/// Load and validate every `*.toml` manifest inside `dir` (non-recursive,
/// rejects symlinks and group/world-writable files/directory).
pub fn load_manifests_from_dir(dir: &Path) -> Result<Vec<PluginManifest>> {
    validate_abs_clean_path(dir, "plugin_dir")?;
    verify_no_symlink_ancestors(dir, None)?;
    let dir_meta = fs::symlink_metadata(dir)
        .with_context(|| format!("failed to stat plugin directory '{}'", dir.display()))?;
    ensure!(
        dir_meta.is_dir() && !dir_meta.file_type().is_symlink(),
        "plugin directory '{}' must be a real directory",
        dir.display()
    );
    ensure!(
        dir_meta.mode() & 0o022 == 0,
        "plugin directory '{}' must not be group- or world-writable",
        dir.display()
    );

    let mut entries: Vec<PathBuf> = Vec::new();
    for entry in fs::read_dir(dir)
        .with_context(|| format!("failed to read plugin directory '{}'", dir.display()))?
    {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) == Some("toml") {
            entries.push(path);
        }
    }
    entries.sort();

    let mut manifests = Vec::new();
    let mut seen_ids = BTreeSet::new();
    for path in entries {
        let mut f = File::options()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&path)
            .with_context(|| format!("failed to open manifest '{}'", path.display()))?;
        let meta = f.metadata()?;
        ensure!(
            meta.is_file(),
            "manifest '{}' must be a regular file",
            path.display()
        );
        ensure!(
            meta.mode() & 0o022 == 0,
            "manifest '{}' must not be group- or world-writable",
            path.display()
        );
        ensure!(
            meta.len() <= MAX_MANIFEST_BYTES,
            "manifest '{}' exceeds {MAX_MANIFEST_BYTES} bytes",
            path.display()
        );
        let mut content = String::new();
        f.read_to_string(&mut content)?;
        let manifest = PluginManifest::from_toml_str(&content)
            .with_context(|| format!("invalid manifest '{}'", path.display()))?;
        ensure!(
            seen_ids.insert(manifest.id.clone()),
            "duplicate plugin id '{}' in '{}'",
            manifest.id,
            path.display()
        );
        manifests.push(manifest);
    }
    Ok(manifests)
}

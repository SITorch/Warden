//! Out-of-process, multi-language plugin architecture (`warden.plugin.v1`).
//!
//! # Security Design
//!
//! Plugins never run inside the `warden` daemon address space and never inherit
//! `CAP_BPF`, `CAP_SYS_ADMIN`, `CAP_PERFMON`, `CAP_NET_ADMIN`, `CAP_KILL`, or
//! `CAP_SYS_PTRACE`. Instead:
//!
//! - **Process isolation:** Every plugin executes in a separate process over a
//!   local `AF_UNIX` stream socket using bounded length-prefixed JSON frames
//!   (4-byte big-endian length + UTF-8 JSON, capped at [`MAX_FRAME_BYTES`]).
//! - **Peer authentication:** Connections are verified against the kernel-level
//!   `SO_PEERCRED` UID/GID declared in the plugin's `plugin.toml` manifest via
//!   [`crate::broker::peer_credentials`].
//! - **Supply-chain pinning:** Managed plugin binaries are opened with
//!   `O_NOFOLLOW`, checked for unsafe permissions, and verified against a
//!   pinned SHA-256 digest in constant time (`crate::hmac::ct_eq`).
//! - **Propose, never execute:** Plugins receive read-only event payloads and
//!   may only return structured *proposals* restricted to their manifest
//!   capability allowlist. Core policy, rate limits, and `audit_chain` remain
//!   authoritative inside `warden`.
//! - **Fault isolation:** Each plugin has a bounded non-blocking queue, strict
//!   socket timeouts, a per-plugin proposal rate limiter, and a circuit breaker
//!   so a slow, buggy, or crashed plugin can never stall eBPF telemetry.

pub mod host;
pub mod manifest;
pub mod protocol;
pub mod supervisor;

#[cfg(test)]
mod tests;

pub use host::{
    AcceptedProposal, CircuitState, DispatchOutcome, PluginHandle, PluginHealthSnapshot,
    PluginHost, PluginMetrics, ProposalRejection,
};
pub use manifest::{
    load_manifests_from_dir, open_and_verify_binary_fd, verify_binary_sha256,
    verify_no_symlink_ancestors, verify_socket_path, PluginManifest, PluginTrustStore,
    DEFAULT_CIRCUIT_COOLDOWN_SECS, DEFAULT_CIRCUIT_THRESHOLD, DEFAULT_MAX_PROPOSALS_PER_MIN,
    DEFAULT_MAX_QUEUE_LEN, DEFAULT_TIMEOUT_MS, MANIFEST_SIGNING_DOMAIN,
    MAX_CIRCUIT_COOLDOWN_SECS, MAX_PROPOSALS_PER_MIN, MAX_QUEUE_LEN, MAX_TIMEOUT_MS,
    MIN_TIMEOUT_MS,
};
pub use protocol::{
    is_disallowed_quarantine_ip, is_valid_plugin_id, read_frame, validate_proposal, write_frame,
    EventEnvelope, HelloAckPayload, HelloPayload, PluginCapability, PluginEventKind, PluginMessage,
    PluginProposal, ResponsePayload, MAX_FRAME_BYTES, MAX_METADATA_ENTRIES, MAX_METADATA_KEY_LEN,
    MAX_METADATA_VALUE_LEN, MAX_PROPOSALS_PER_RESPONSE, MAX_SUMMARY_LEN, PLUGIN_PROTOCOL_VERSION,
};
pub use supervisor::{PluginSupervisor, SupervisorPolicy, SupervisorState};

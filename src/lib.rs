//! Library facade exposing WARDEN's internal modules for fuzzing harnesses
//! and external verification tools.

#![allow(dead_code, unused_imports)]

pub mod anomaly;
#[cfg(test)]
mod arb;
pub mod audit_chain;
pub mod binary_provenance;
pub mod bridge;
/// Active Cargo build profile (`core`, `network`, or `enterprise`).
pub const BUILD_PROFILE: &str = if cfg!(feature = "enterprise") {
    "enterprise"
} else if cfg!(feature = "network") {
    "network"
} else {
    "core"
};

pub mod blind_spots;
pub(crate) mod bounded_lru;
pub mod broker;
pub mod btf_compat;
pub mod c2;
pub mod cis_audit;
pub mod cloud_ai_defense;
#[cfg(feature = "enterprise")]
pub mod cloud_sync;
pub mod config;
pub mod config_engine;
pub mod containment;
pub mod coverage_upgrade;
pub mod crypto;
pub mod daemon;
pub mod deliver;
pub mod detect;
pub mod doctor;
pub mod dpi_meta;
pub mod egress;
pub mod enterprise_guard;
pub mod events;
pub mod explain;
pub mod fleet_context;
pub mod guard;
pub mod health;
pub mod heartbeat;
pub mod hmac;
pub mod incident;
pub mod inventory;
pub mod ioc_engine;
pub mod kernel_integrity;
pub mod lineage;
pub mod loader;
pub mod net_canon;
pub mod net_defense;
#[cfg(feature = "network")]
pub mod net_sketch;
pub mod net_snap;
pub mod net_vol;
pub mod network_intel;
pub mod os_hardening;
pub mod persistence;
pub mod plugins;
pub mod policy;
pub mod priv_broker;
pub mod privilege;
pub mod proc_reader;
pub mod process_identity;
pub mod procscan;
pub mod quarantine;
pub mod ransomware_defense;
pub mod remote_control;
pub mod resources;
pub mod respond;
pub mod rootkit_defense;
pub mod rule_engine;
pub mod safe_log;
pub mod secure_fs;
#[cfg(feature = "enterprise")]
pub mod siem_export;
#[cfg(feature = "network")]
pub mod socket_coverage;
pub mod stage3_hardening;
mod systemd_notify;
pub mod taint;
pub mod telemetry;
pub mod threat_intel;
pub mod tls;
pub mod wire_tap;
pub mod xdp;

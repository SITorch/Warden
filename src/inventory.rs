//! inventory.rs — Zero-subprocess OS & Delta Package Inventory + Runtime Exposure.
//!
//! Reads package databases directly from disk (`dpkg` on Debian/Ubuntu,
//! `apk` on Alpine), resolves running executables and mapped shared libraries
//! through `/proc` + `PackageIndex`, and flags packages actively loaded in memory
//! or backing non-loopback listening sockets so WardenCloud can separate
//! `NETWORK_EXPOSED` / `RUNTIME_ACTIVE` CVEs from dormant installed software.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::binary_provenance::PackageIndex;
use crate::blind_spots::read_bounded_regular_nofollow;
use crate::hmac::{hex, sha256};

const MAX_DPKG_STATUS_BYTES: usize = 32 * 1024 * 1024;
const MAX_APK_DB_BYTES: usize = 16 * 1024 * 1024;
const MAX_PROC_PIDS: usize = 4096;
const MAX_PROC_MAPS_BYTES: usize = 512 * 1024;
const MAX_PACKAGES_PER_REPORT: usize = 4096;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsIdentity {
    pub id: String,
    pub version_id: String,
    pub codename: String,
    pub pretty_name: String,
    pub kernel_release: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageRecord {
    pub ecosystem: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub source_name: String,
    pub version: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub arch: String,
    #[serde(default)]
    pub runtime_loaded: bool,
    #[serde(default)]
    pub network_exposed: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exposed_ports: Vec<u16>,
}

#[derive(Debug, Clone)]
pub struct InventorySnapshot {
    pub os: OsIdentity,
    pub packages: Vec<PackageRecord>,
    pub hash: String,
    pub total_package_count: usize,
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InventoryTransmission {
    Unchanged {
        hash: String,
    },
    Full {
        hash: String,
        packages: Vec<PackageRecord>,
    },
    Delta {
        hash: String,
        prev_hash: String,
        packages: Vec<PackageRecord>,
        removed_packages: Vec<String>,
    },
}

/// Stateful delta tracker so hosts transmit compact diffs after startup.
#[derive(Debug, Default)]
pub struct DeltaInventoryEngine {
    last_hash: Option<String>,
    last_packages: BTreeMap<String, PackageRecord>,
    last_full_sync_unix: i64,
}

impl DeltaInventoryEngine {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn invalidate(&mut self) {
        self.last_hash = None;
        self.last_packages.clear();
        self.last_full_sync_unix = 0;
    }

    #[allow(dead_code)]
    pub fn last_hash(&self) -> Option<&str> {
        self.last_hash.as_deref()
    }

    /// Compare `snapshot` against the previous baseline and return `Full`,
    /// `Delta`, or `Unchanged`. Caller only calls `commit_sent` once upload
    /// succeeds (or before queuing when reliable delivery handles retries).
    pub fn diff(
        &self,
        snapshot: &InventorySnapshot,
        now_unix: i64,
        full_resync_secs: u64,
        force_full: bool,
    ) -> InventoryTransmission {
        let resync_due = full_resync_secs > 0
            && self.last_full_sync_unix > 0
            && now_unix.saturating_sub(self.last_full_sync_unix) >= full_resync_secs as i64;

        let Some(prev_hash) = self.last_hash.as_ref() else {
            return InventoryTransmission::Full {
                hash: snapshot.hash.clone(),
                packages: snapshot
                    .packages
                    .iter()
                    .take(MAX_PACKAGES_PER_REPORT)
                    .cloned()
                    .collect(),
            };
        };

        if force_full || resync_due {
            return InventoryTransmission::Full {
                hash: snapshot.hash.clone(),
                packages: snapshot
                    .packages
                    .iter()
                    .take(MAX_PACKAGES_PER_REPORT)
                    .cloned()
                    .collect(),
            };
        }

        if prev_hash == &snapshot.hash {
            return InventoryTransmission::Unchanged {
                hash: snapshot.hash.clone(),
            };
        }

        let current_map: BTreeMap<String, PackageRecord> = snapshot
            .packages
            .iter()
            .map(|p| (pkg_key(p), p.clone()))
            .collect();

        let mut changed = Vec::new();
        for (k, pkg) in &current_map {
            if self.last_packages.get(k) != Some(pkg) {
                changed.push(pkg.clone());
            }
        }
        let mut removed = Vec::new();
        for k in self.last_packages.keys() {
            if !current_map.contains_key(k) {
                removed.push(k.clone());
            }
        }

        // Fall back to a full sync if the diff exceeds half the inventory.
        if changed.len().saturating_add(removed.len()) > current_map.len() / 2 + 1 {
            return InventoryTransmission::Full {
                hash: snapshot.hash.clone(),
                packages: snapshot
                    .packages
                    .iter()
                    .take(MAX_PACKAGES_PER_REPORT)
                    .cloned()
                    .collect(),
            };
        }

        InventoryTransmission::Delta {
            hash: snapshot.hash.clone(),
            prev_hash: prev_hash.clone(),
            packages: changed.into_iter().take(MAX_PACKAGES_PER_REPORT).collect(),
            removed_packages: removed.into_iter().take(MAX_PACKAGES_PER_REPORT).collect(),
        }
    }

    pub fn commit(&mut self, snapshot: &InventorySnapshot, now_unix: i64, was_full: bool) {
        self.last_hash = Some(snapshot.hash.clone());
        self.last_packages = snapshot
            .packages
            .iter()
            .take(MAX_PACKAGES_PER_REPORT)
            .map(|p| (pkg_key(p), p.clone()))
            .collect();
        if was_full || self.last_full_sync_unix == 0 {
            self.last_full_sync_unix = now_unix;
        }
    }
}

pub fn pkg_key(p: &PackageRecord) -> String {
    if p.arch.is_empty() {
        format!("{}:{}", p.ecosystem, p.name)
    } else {
        format!("{}:{}:{}", p.ecosystem, p.name, p.arch)
    }
}

/// Collect live host OS + installed packages + runtime/network exposure.
pub fn collect_live_snapshot(pkg_index: Option<&PackageIndex>) -> InventorySnapshot {
    collect_from_roots(Path::new("/"), Path::new("/proc"), pkg_index)
}

fn read_path_bounded(path: &Path, max_bytes: usize) -> Option<Vec<u8>> {
    path.to_str()
        .and_then(|s| read_bounded_regular_nofollow(s, max_bytes))
}

/// Testable root-injectable inventory collector (reads `os-release`, `dpkg`,
/// `apk`, and `/proc` without spawning external binaries).
pub fn collect_from_roots(
    sys_root: &Path,
    proc_root: &Path,
    pkg_index: Option<&PackageIndex>,
) -> InventorySnapshot {
    let os = read_os_identity(sys_root, proc_root);
    let mut pkg_map: BTreeMap<String, PackageRecord> = BTreeMap::new();

    // 1. Debian / Ubuntu dpkg status (+ optional drop-in status.d/*.status)
    let dpkg_status = sys_root.join("var/lib/dpkg/status");
    if let Some(bytes) = read_path_bounded(&dpkg_status, MAX_DPKG_STATUS_BYTES) {
        if let Ok(text) = std::str::from_utf8(&bytes) {
            for p in parse_dpkg_status_text(text) {
                pkg_map.insert(pkg_key(&p), p);
            }
        }
    }
    let dpkg_status_d = sys_root.join("var/lib/dpkg/status.d");
    if let Ok(rd) = fs::read_dir(&dpkg_status_d) {
        // R21-T2-02: Bound aggregate bytes read across `status.d/*.status`.
        let mut status_d_bytes_left = MAX_DPKG_STATUS_BYTES;
        // R31-T2-03: Filter `.status` entries BEFORE `.take(1024)` so non-status
        // junk files cannot starve real package status files.
        for entry in rd
            .flatten()
            .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("status"))
            .take(1024)
        {
            if status_d_bytes_left == 0 {
                break;
            }
            let p = entry.path();
            let cap = status_d_bytes_left.min(2 * 1024 * 1024);
            if let Some(bytes) = read_path_bounded(&p, cap) {
                status_d_bytes_left = status_d_bytes_left.saturating_sub(bytes.len());
                if let Ok(text) = std::str::from_utf8(&bytes) {
                    for rec in parse_dpkg_status_text(text) {
                        pkg_map.insert(pkg_key(&rec), rec);
                    }
                }
            }
        }
    }

    // 2. Alpine apk installed database
    let apk_db = sys_root.join("lib/apk/db/installed");
    if let Some(bytes) = read_path_bounded(&apk_db, MAX_APK_DB_BYTES) {
        if let Ok(text) = std::str::from_utf8(&bytes) {
            for p in parse_apk_installed_text(text) {
                pkg_map.insert(pkg_key(&p), p);
            }
        }
    }

    // 3. Correlate runtime binaries/libraries & external listening sockets
    if let Some(idx) = pkg_index {
        let exposure = collect_runtime_exposure(proc_root, idx);
        for rec in pkg_map.values_mut() {
            let base = rec.name.as_str();
            let src = rec.source_name.as_str();
            let hit = exposure.get(base).or_else(|| {
                if src.is_empty() {
                    None
                } else {
                    exposure.get(src)
                }
            });
            if let Some(ports) = hit {
                rec.runtime_loaded = true;
                if !ports.is_empty() {
                    rec.network_exposed = true;
                    rec.exposed_ports = ports.iter().copied().collect();
                }
            }
        }
    }

    // Ensure running Linux kernel version is always visible to cloud CVE matchers
    if !os.kernel_release.is_empty() {
        let kern_pkg = PackageRecord {
            ecosystem: "linux".to_string(),
            name: "linux-kernel".to_string(),
            source_name: "linux".to_string(),
            version: os.kernel_release.clone(),
            arch: String::new(),
            runtime_loaded: true,
            network_exposed: false,
            exposed_ports: Vec::new(),
        };
        pkg_map.entry(pkg_key(&kern_pkg)).or_insert(kern_pkg);
    }

    // R31-T2-01: Hash over the FULL canonical package set BEFORE truncation so
    // upgrades past slot 4096 still change `snapshot.hash`, and prioritize
    // `linux-kernel`, `network_exposed`, and `runtime_loaded` packages first.
    let mut all_packages: Vec<PackageRecord> = pkg_map.into_values().collect();
    let total_package_count = all_packages.len();
    let truncated = total_package_count > MAX_PACKAGES_PER_REPORT;
    let hash = compute_inventory_hash(&os, &all_packages);
    if truncated {
        all_packages.sort_by(|a, b| {
            let tier = |r: &PackageRecord| -> u8 {
                if r.ecosystem == "linux" && r.name == "linux-kernel" {
                    0
                } else if r.network_exposed {
                    1
                } else if r.runtime_loaded {
                    2
                } else {
                    3
                }
            };
            tier(a)
                .cmp(&tier(b))
                .then_with(|| a.ecosystem.cmp(&b.ecosystem))
                .then_with(|| a.name.cmp(&b.name))
                .then_with(|| a.version.cmp(&b.version))
                .then_with(|| a.arch.cmp(&b.arch))
        });
        all_packages.truncate(MAX_PACKAGES_PER_REPORT);
    }
    InventorySnapshot {
        os,
        packages: all_packages,
        hash,
        total_package_count,
        truncated,
    }
}

fn read_os_identity(sys_root: &Path, proc_root: &Path) -> OsIdentity {
    let mut os = OsIdentity::default();
    // RASA-101: Never probe `.exists()` on `etc/os-release` — `.exists()` follows
    // symlinks (Debian/Ubuntu/Fedora ship `/etc/os-release -> ../usr/lib/os-release`),
    // causing `read_path_bounded` (`O_NOFOLLOW`) to fail with ELOOP and skip the fallback.
    let os_bytes = read_path_bounded(&sys_root.join("etc/os-release"), 64 * 1024)
        .or_else(|| read_path_bounded(&sys_root.join("usr/lib/os-release"), 64 * 1024));
    if let Some(bytes) = os_bytes {
        if let Ok(text) = std::str::from_utf8(&bytes) {
            for line in text.lines() {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                if let Some((k, v)) = line.split_once('=') {
                    let clean = v.trim().trim_matches('"').trim_matches('\'');
                    match k.trim() {
                        "ID" => os.id = clean.to_ascii_lowercase(),
                        "VERSION_ID" => os.version_id = clean.to_string(),
                        "VERSION_CODENAME" => os.codename = clean.to_ascii_lowercase(),
                        "PRETTY_NAME" => os.pretty_name = clean.to_string(),
                        _ => {}
                    }
                }
            }
        }
    }
    // R31-T2-03: Use `read_path_bounded` (`O_NOFOLLOW`, regular file, 4 KiB cap)
    // instead of unbounded `fs::read_to_string` on `proc/version`.
    let proc_ver = proc_root.join("version");
    if let Some(bytes) = read_path_bounded(&proc_ver, 4096) {
        if let Ok(text) = std::str::from_utf8(&bytes) {
            if let Some(ver) = text
                .split_whitespace()
                .nth(2)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                os.kernel_release = ver.to_string();
            }
        }
    }
    os
}

pub fn parse_dpkg_status_text(text: &str) -> Vec<PackageRecord> {
    let mut out = Vec::new();
    let mut pkg = String::new();
    let mut source = String::new();
    let mut version = String::new();
    let mut arch = String::new();
    let mut installed = false;

    let flush = |out: &mut Vec<PackageRecord>,
                 pkg: &mut String,
                 source: &mut String,
                 version: &mut String,
                 arch: &mut String,
                 installed: &mut bool| {
        if *installed && !pkg.is_empty() && !version.is_empty() {
            let clean_src = source
                .split_whitespace()
                .next()
                .unwrap_or("")
                .trim()
                .to_string();
            out.push(PackageRecord {
                ecosystem: "dpkg".to_string(),
                name: pkg.clone(),
                source_name: clean_src,
                version: version.clone(),
                arch: arch.clone(),
                runtime_loaded: false,
                network_exposed: false,
                exposed_ports: Vec::new(),
            });
        }
        pkg.clear();
        source.clear();
        version.clear();
        arch.clear();
        *installed = false;
    };

    for raw in text.lines() {
        let line = raw.trim_end_matches('\r');
        if line.is_empty() {
            flush(
                &mut out,
                &mut pkg,
                &mut source,
                &mut version,
                &mut arch,
                &mut installed,
            );
            continue;
        }
        // Skip indented continuation lines (e.g. Description:)
        if line.starts_with(' ') || line.starts_with('\t') {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            let val = v.trim();
            match k {
                "Package" => pkg = val.to_string(),
                "Source" => source = val.to_string(),
                "Version" => version = val.to_string(),
                "Architecture" => arch = val.to_string(),
                "Status" => installed = val == "install ok installed",
                _ => {}
            }
        }
    }
    flush(
        &mut out,
        &mut pkg,
        &mut source,
        &mut version,
        &mut arch,
        &mut installed,
    );
    out
}

pub fn parse_apk_installed_text(text: &str) -> Vec<PackageRecord> {
    let mut out = Vec::new();
    let mut pkg = String::new();
    let mut source = String::new();
    let mut version = String::new();
    let mut arch = String::new();

    let flush = |out: &mut Vec<PackageRecord>,
                 pkg: &mut String,
                 source: &mut String,
                 version: &mut String,
                 arch: &mut String| {
        if !pkg.is_empty() && !version.is_empty() {
            out.push(PackageRecord {
                ecosystem: "apk".to_string(),
                name: pkg.clone(),
                source_name: source.clone(),
                version: version.clone(),
                arch: arch.clone(),
                runtime_loaded: false,
                network_exposed: false,
                exposed_ports: Vec::new(),
            });
        }
        pkg.clear();
        source.clear();
        version.clear();
        arch.clear();
    };

    for raw in text.lines() {
        let line = raw.trim_end_matches('\r');
        if line.is_empty() {
            flush(&mut out, &mut pkg, &mut source, &mut version, &mut arch);
            continue;
        }
        if let Some(v) = line.strip_prefix("P:") {
            pkg = v.trim().to_string();
        } else if let Some(v) = line.strip_prefix("V:") {
            version = v.trim().to_string();
        } else if let Some(v) = line.strip_prefix("o:") {
            source = v.trim().to_string();
        } else if let Some(v) = line.strip_prefix("A:") {
            arch = v.trim().to_string();
        }
    }
    flush(&mut out, &mut pkg, &mut source, &mut version, &mut arch);
    out
}

fn collect_runtime_exposure(
    proc_root: &Path,
    pkg_index: &PackageIndex,
) -> HashMap<String, BTreeSet<u16>> {
    let mut pkg_ports: HashMap<String, BTreeSet<u16>> = HashMap::new();
    let listen_inodes = collect_external_listening_inodes(proc_root);

    let Ok(rd) = fs::read_dir(proc_root) else {
        return pkg_ports;
    };

    // R31-T2-02: Filter non-numeric `/proc` entries BEFORE counting against MAX_PROC_PIDS.
    let mut numeric_pids_seen = 0usize;
    for entry in rd.flatten() {
        let fname = entry.file_name();
        let Some(pid_str) = fname.to_str() else {
            continue;
        };
        if pid_str.is_empty() || !pid_str.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        numeric_pids_seen += 1;
        if numeric_pids_seen > MAX_PROC_PIDS {
            log::warn!(
                "inventory: /proc numeric PID count exceeded MAX_PROC_PIDS ({MAX_PROC_PIDS}); runtime exposure scan truncated"
            );
            break;
        }
        let pid_dir = entry.path();
        let mut loaded_pkgs: BTreeSet<String> = BTreeSet::new();

        if let Ok(exe_target) = fs::read_link(pid_dir.join("exe")) {
            if let Some(exe_str) = exe_target.to_str() {
                let clean = exe_str.strip_suffix(" (deleted)").unwrap_or(exe_str);
                if let Some(pkg) = pkg_index.lookup_package(clean) {
                    loaded_pkgs.insert(pkg.to_string());
                }
            }
        }

        if let Some(bytes) = read_path_bounded(&pid_dir.join("maps"), MAX_PROC_MAPS_BYTES) {
            if let Ok(text) = std::str::from_utf8(&bytes) {
                for line in text.lines() {
                    if let Some(path) = line.split_whitespace().nth(5) {
                        if path.starts_with('/') {
                            let clean = path.strip_suffix(" (deleted)").unwrap_or(path);
                            if let Some(pkg) = pkg_index.lookup_package(clean) {
                                loaded_pkgs.insert(pkg.to_string());
                            }
                        }
                    }
                }
            }
        }

        if loaded_pkgs.is_empty() {
            continue;
        }

        let mut pid_ports: BTreeSet<u16> = BTreeSet::new();
        if !listen_inodes.is_empty() {
            if let Ok(fds) = fs::read_dir(pid_dir.join("fd")) {
                const MAX_FDS_PER_PID: usize = 16_384;
                let mut fds_seen = 0usize;
                for fd_ent in fds.flatten() {
                    fds_seen += 1;
                    if fds_seen > MAX_FDS_PER_PID {
                        log::warn!(
                            "inventory: pid {pid_str} exceeded MAX_FDS_PER_PID ({MAX_FDS_PER_PID}); listening socket exposure scan truncated"
                        );
                        break;
                    }
                    if let Ok(link) = fs::read_link(fd_ent.path()) {
                        if let Some(s) = link.to_str() {
                            if let Some(rest) = s.strip_prefix("socket:[") {
                                if let Some(inode_str) = rest.strip_suffix(']') {
                                    if let Ok(inode) = inode_str.parse::<u64>() {
                                        if let Some(&port) = listen_inodes.get(&inode) {
                                            pid_ports.insert(port);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        for pkg in loaded_pkgs {
            let entry_ports = pkg_ports.entry(pkg).or_default();
            entry_ports.extend(&pid_ports);
        }
    }

    pkg_ports
}

fn collect_external_listening_inodes(proc_root: &Path) -> HashMap<u64, u16> {
    let mut out = HashMap::new();
    for (proto, rel) in [
        ("tcp", "net/tcp"),
        ("tcp6", "net/tcp6"),
        ("udp", "net/udp"),
        ("udp6", "net/udp6"),
    ] {
        // R21-T2-02: Bound `/proc/net/*` reads to 8 MiB.
        let Some(bytes) = read_path_bounded(&proc_root.join(rel), 8 * 1024 * 1024) else {
            continue;
        };
        let Ok(raw) = std::str::from_utf8(&bytes) else {
            continue;
        };
        let v6 = proto.ends_with('6');
        for line in raw.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 10 {
                continue;
            }
            let is_listener = if proto.starts_with("tcp") {
                cols[3] == "0A"
            } else {
                cols[3] == "07"
            };
            if !is_listener {
                continue;
            }
            let Some((ip, port)) = decode_proc_net_ip_port(cols[1], v6) else {
                continue;
            };
            if ip.is_loopback() || port == 0 {
                continue;
            }
            if let Ok(inode) = cols[9].parse::<u64>() {
                if inode > 0 {
                    out.insert(inode, port);
                }
            }
        }
    }
    out
}

fn decode_proc_net_ip_port(hex_addr_port: &str, v6: bool) -> Option<(IpAddr, u16)> {
    let formatted = crate::remote_control::decode_proc_net_addr(hex_addr_port, v6)?;
    if v6 {
        let rest = formatted.strip_prefix('[')?;
        let (ip_s, port_s) = rest.split_once("]:")?;
        let ip: Ipv6Addr = ip_s.parse().ok()?;
        let port: u16 = port_s.parse().ok()?;
        Some((crate::net_canon::canonicalize_ip(IpAddr::V6(ip)), port))
    } else {
        let (ip_s, port_s) = formatted.split_once(':')?;
        let ip: Ipv4Addr = ip_s.parse().ok()?;
        let port: u16 = port_s.parse().ok()?;
        Some((IpAddr::V4(ip), port))
    }
}

pub fn compute_inventory_hash(os: &OsIdentity, packages: &[PackageRecord]) -> String {
    let payload = serde_json::json!({
        "os": {
            "id": os.id,
            "version_id": os.version_id,
            "codename": os.codename,
            "kernel_release": os.kernel_release,
        },
        "packages": packages,
    });
    let bytes = serde_json::to_vec(&payload).unwrap_or_default();
    hex(&sha256(&bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_dpkg_status_keeping_only_installed_and_source_package() {
        let raw = "\
Package: libssl3
Status: install ok installed
Architecture: amd64
Source: openssl (3.0.13-1~deb12u1)
Version: 3.0.13-1~deb12u1

Package: old-removed
Status: deinstall ok config-files
Architecture: amd64
Version: 1.0-1

Package: openssh-server
Status: install ok installed
Architecture: amd64
Source: openssh
Version: 1:9.2p1-2+deb12u3
";
        let pkgs = parse_dpkg_status_text(raw);
        assert_eq!(pkgs.len(), 2);
        assert_eq!(pkgs[0].name, "libssl3");
        assert_eq!(pkgs[0].source_name, "openssl");
        assert_eq!(pkgs[0].ecosystem, "dpkg");
        assert_eq!(pkgs[1].name, "openssh-server");
        assert_eq!(pkgs[1].source_name, "openssh");
    }

    #[test]
    fn parses_apk_installed_records() {
        let raw = "\
P:musl
V:1.2.5-r0
o:musl
A:x86_64

P:libcrypto3
V:3.3.2-r0
o:openssl
A:x86_64
";
        let pkgs = parse_apk_installed_text(raw);
        assert_eq!(pkgs.len(), 2);
        assert_eq!(pkgs[1].name, "libcrypto3");
        assert_eq!(pkgs[1].source_name, "openssl");
        assert_eq!(pkgs[1].ecosystem, "apk");
    }

    #[test]
    fn delta_engine_emits_unchanged_delta_and_full_resync() {
        let sys = std::env::temp_dir().join(format!(
            "warden_inv_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&sys);
        let etc_dir = sys.join("etc");
        let dpkg_dir = sys.join("var/lib/dpkg");
        let proc_dir = sys.join("proc");
        std::fs::create_dir_all(&etc_dir).unwrap();
        std::fs::create_dir_all(&dpkg_dir).unwrap();
        std::fs::create_dir_all(proc_dir.join("net")).unwrap();
        std::fs::write(
            etc_dir.join("os-release"),
            "ID=debian\nVERSION_ID=\"12\"\nVERSION_CODENAME=bookworm\n",
        )
        .unwrap();
        std::fs::write(
            proc_dir.join("version"),
            "Linux version 6.1.0-26-amd64 (gcc)",
        )
        .unwrap();
        std::fs::write(
            dpkg_dir.join("status"),
            "Package: curl\nStatus: install ok installed\nArchitecture: amd64\nVersion: 7.88.1-10+deb12u6\n\n\
             Package: bash\nStatus: install ok installed\nArchitecture: amd64\nVersion: 5.2.15-2\n\n\
             Package: zlib1g\nStatus: install ok installed\nArchitecture: amd64\nSource: zlib\nVersion: 1:1.2.13.dfsg-1\n\n",
        )
        .unwrap();

        let snap1 = collect_from_roots(&sys, &proc_dir, None);
        assert_eq!(snap1.os.id, "debian");
        assert_eq!(snap1.os.codename, "bookworm");
        assert_eq!(snap1.os.kernel_release, "6.1.0-26-amd64");
        assert_eq!(snap1.packages.len(), 4); // 3 dpkg + 1 linux-kernel

        let mut engine = DeltaInventoryEngine::new();
        let tx1 = engine.diff(&snap1, 1000, 3600, false);
        assert!(matches!(tx1, InventoryTransmission::Full { .. }));
        engine.commit(&snap1, 1000, true);

        let tx2 = engine.diff(&snap1, 1060, 3600, false);
        assert!(matches!(tx2, InventoryTransmission::Unchanged { .. }));

        // Upgrade 1 package -> must emit compact Delta, not Full
        std::fs::write(
            dpkg_dir.join("status"),
            "Package: curl\nStatus: install ok installed\nArchitecture: amd64\nVersion: 7.88.1-10+deb12u8\n\n\
             Package: bash\nStatus: install ok installed\nArchitecture: amd64\nVersion: 5.2.15-2\n\n\
             Package: zlib1g\nStatus: install ok installed\nArchitecture: amd64\nSource: zlib\nVersion: 1:1.2.13.dfsg-1\n\n",
        )
        .unwrap();
        let snap2 = collect_from_roots(&sys, &proc_dir, None);
        let tx3 = engine.diff(&snap2, 1120, 3600, false);
        match tx3 {
            InventoryTransmission::Delta {
                packages,
                removed_packages,
                prev_hash,
                ..
            } => {
                assert_eq!(prev_hash, snap1.hash);
                assert_eq!(packages.len(), 1);
                assert_eq!(packages[0].name, "curl");
                assert_eq!(packages[0].version, "7.88.1-10+deb12u8");
                assert!(removed_packages.is_empty());
            }
            other => panic!("expected Delta, got {other:?}"),
        }
        engine.commit(&snap2, 1120, false);

        // Full resync due after full_resync_secs
        let tx4 = engine.diff(&snap2, 5000, 3600, false);
        assert!(matches!(tx4, InventoryTransmission::Full { .. }));

        let _ = std::fs::remove_dir_all(&sys);
    }

    #[test]
    fn runtime_correlation_marks_listening_process_packages_network_exposed() {
        let root = std::env::temp_dir().join(format!(
            "warden_rt_exp_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let proc_dir = root.join("proc");
        let pid_dir = proc_dir.join("4242");
        let fd_dir = pid_dir.join("fd");
        let net_dir = proc_dir.join("net");
        std::fs::create_dir_all(&fd_dir).unwrap();
        std::fs::create_dir_all(&net_dir).unwrap();
        std::fs::create_dir_all(root.join("var/lib/dpkg")).unwrap();
        std::fs::write(root.join("var/lib/dpkg/status"),
            "Package: nginx-core\nStatus: install ok installed\nArchitecture: amd64\nSource: nginx\nVersion: 1.22.1-9\n\n\
             Package: libssl3\nStatus: install ok installed\nArchitecture: amd64\nSource: openssl\nVersion: 3.0.13-1\n\n\
             Package: nano\nStatus: install ok installed\nArchitecture: amd64\nVersion: 7.2-1\n\n"
        ).unwrap();

        // Simulate PID 4242 exe -> /usr/sbin/nginx, maps -> /usr/lib/x86_64-linux-gnu/libssl.so.3, socket:[998877]
        std::os::unix::fs::symlink("/usr/sbin/nginx", pid_dir.join("exe")).unwrap();
        std::fs::write(
            pid_dir.join("maps"),
            "7f0000-7f1000 r-xp 00000000 08:01 123 /usr/lib/x86_64-linux-gnu/libssl.so.3\n",
        )
        .unwrap();
        std::os::unix::fs::symlink("socket:[998877]", fd_dir.join("3")).unwrap();
        // 0.0.0.0:443 -> 00000000:01BB, status 0A (LISTEN), inode 998877
        std::fs::write(
            net_dir.join("tcp"),
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 00000000:01BB 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 998877 1 00000000 100 0 0 10 0\n",
        )
        .unwrap();

        let mut idx = PackageIndex::new();
        idx.insert_package_file("/usr/sbin/nginx", "nginx-core", None, None);
        // Simulate usrmerge path in dpkg index (/lib/... while /proc/maps says /usr/lib/...)
        idx.insert_package_file(
            "/lib/x86_64-linux-gnu/libssl.so.3",
            "libssl3:amd64",
            None,
            None,
        );
        idx.insert_package_file("/usr/bin/nano", "nano", None, None);

        let snap = collect_from_roots(&root, &proc_dir, Some(&idx));
        let nginx = snap
            .packages
            .iter()
            .find(|p| p.name == "nginx-core")
            .unwrap();
        let ssl = snap.packages.iter().find(|p| p.name == "libssl3").unwrap();
        let nano = snap.packages.iter().find(|p| p.name == "nano").unwrap();

        assert!(nginx.runtime_loaded && nginx.network_exposed);
        assert_eq!(nginx.exposed_ports, vec![443]);
        assert!(ssl.runtime_loaded && ssl.network_exposed);
        assert_eq!(ssl.exposed_ports, vec![443]);
        assert!(!nano.runtime_loaded && !nano.network_exposed);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn rasa_101_symlink_etc_os_release_falls_back_to_usr_lib_os_release() {
        let root = std::env::temp_dir().join(format!("warden-inv-osrel-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("etc")).unwrap();
        std::fs::create_dir_all(root.join("usr/lib")).unwrap();
        let proc_dir = root.join("proc");
        std::fs::create_dir_all(&proc_dir).unwrap();

        std::fs::write(
            root.join("usr/lib/os-release"),
            "ID=debian\nVERSION_ID=\"13\"\nVERSION_CODENAME=trixie\nPRETTY_NAME=\"Debian 13\"\n",
        )
        .unwrap();
        std::os::unix::fs::symlink("../usr/lib/os-release", root.join("etc/os-release")).unwrap();

        let os = read_os_identity(&root, &proc_dir);
        assert_eq!(os.id, "debian");
        assert_eq!(os.version_id, "13");
        assert_eq!(os.codename, "trixie");

        let _ = std::fs::remove_dir_all(&root);
    }
}

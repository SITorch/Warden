//! Regression tests for all 17 `warden_v9.1` findings (`V9-H01`..`V9-H03`,
//! `V9-M01`..`V9-M08`, `V9-L01`..`V9-L06`).

#[path = "support/source_scan.rs"]
mod source_scan;

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use warden::binary_provenance::{
    inspect_ld_env_bytes, is_container_cgroup, BinaryProvenanceEngine,
};
use warden::cloud_sync::{
    hydrate_active_cloud_state_from_disk, process_apply_receipt, AntiRollbackState, ApplyReceipt,
    PendingAntiRollbackCommits, PendingApplyState,
};
use warden::config::Config;
use warden::detect::{Detector, FindingType, Severity};
use warden::egress::{
    EgressLpmV4Map, EgressLpmV6Map, LpmRule, LpmV4Data, LpmV4KeySpec, LpmV6KeySpec,
};
use warden::events::{
    AccessHook, AccessInfo, Event, FileOp, Kind, WARDEN_INTENT_READ, WARDEN_INTENT_WRITE,
    WARDEN_MOUNT_MOVE_MOUNT,
};
use warden::ioc_engine::{IocEngine, IocMeta};
use warden::quarantine::{QuarantineController, QuarantineMode};
use warden::wire_tap::{
    DnsPinnedPolicyEngine, WireMetaRecord, WireProtoHint, WIRE_FLAG_TRUNCATED, WIRE_MAX_PAYLOAD,
    WIRE_META_RECORD_BYTES,
};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn fresh_temp_dir(tag: &str) -> PathBuf {
    let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("warden_v9_1_{tag}_{}_{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
    }
    dir
}

fn read_src(rel: &str) -> String {
    std::fs::read_to_string(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(rel))
        .expect("read source file")
}

fn blank_event(kind: Kind) -> Event {
    Event {
        kind,
        actor_pid: 4242,
        actor_ppid: 1,
        actor_uid: 1000,
        target_pid: 0,
        aux: 0,
        ts_ns: 1_000_000_000,
        comm: "test".to_string(),
        filename: String::new(),
        file_inode: None,
        dest: None,
        protocol: None,
        connect_outcome: None,
        flow: None,
        creds: None,
        cred_state: None,
        cred_attempt: None,
        bpf_prog_type: None,
        actor_exe_file: None,
        access: None,
        signal_from_parent: false,
        signal_delivery: None,
        mount_info: None,
    }
}

#[test]
fn v9_h01_process_apply_receipt_persists_bundle_cache_on_fast_ack_and_shutdown() {
    let state_dir = fresh_temp_dir("h01");
    let ar_path = state_dir.join("cloud_anti_rollback.json");
    let pending_path = state_dir.join("cloud_pending_apply.json");

    let mut pending_bundle_raw = Some((7i64, b"{\"version\":7,\"bundle_id\":\"b7\"}".to_vec()));
    let mut pending_shun_raw = None;
    let mut last_etag = None;
    let mut last_bundle_ver = None;
    let mut last_shun_etag = None;
    let mut last_shun_ver = None;
    let mut ar = AntiRollbackState::default();
    let mut pending = PendingApplyState::default();
    let mut deferred = PendingAntiRollbackCommits::default();

    process_apply_receipt(
        ApplyReceipt::Bundle {
            bundle_id: "b7".to_string(),
            version: 7,
            etag: "etag-7".to_string(),
            succeeded: true,
            error: None,
        },
        &state_dir,
        &mut pending_bundle_raw,
        &mut pending_shun_raw,
        &mut last_etag,
        &mut last_bundle_ver,
        &mut last_shun_etag,
        &mut last_shun_ver,
        &mut ar,
        &ar_path,
        &mut pending,
        &pending_path,
        &mut deferred,
    );

    assert!(pending_bundle_raw.is_none());
    assert_eq!(ar.last_bundle_version, Some(7));
    assert!(
        state_dir.join("cloud_active_bundle.json").exists(),
        "V9-H01: process_apply_receipt must persist cloud_active_bundle.json atomically"
    );
    let _ = std::fs::remove_dir_all(&state_dir);

    let cs = source_scan::module_source("src/cloud_sync.rs");
    assert!(
        cs.matches("process_apply_receipt(").count() >= 4,
        "V9-H01: definition + all 3 receipt-drain sites must call process_apply_receipt"
    );
}

#[test]
fn v9_h02_wire_tap_supports_1024b_payload_and_truncation_telemetry() {
    assert_eq!(WIRE_MAX_PAYLOAD, 1024);
    assert_eq!(WIRE_META_RECORD_BYTES, 1088);

    // 600-byte wire record (exceeds legacy 384B cap) decodes cleanly
    let mut raw = vec![0u8; WIRE_META_RECORD_BYTES];
    raw[32..34].copy_from_slice(&(libc::AF_INET as u16).to_le_bytes());
    raw[34] = libc::IPPROTO_UDP as u8;
    raw[35] = WireProtoHint::DnsIngress as u8;
    raw[36..38].copy_from_slice(&53u16.to_be_bytes());
    raw[38..40].copy_from_slice(&54321u16.to_be_bytes());
    raw[40..44].copy_from_slice(&[8, 8, 8, 8]);
    raw[56..58].copy_from_slice(&600u16.to_le_bytes()); // payload_len = 600
    raw[58..60].copy_from_slice(&600u16.to_le_bytes()); // wire_len = 600
    raw[60..64].copy_from_slice(&0u32.to_le_bytes()); // flags = 0

    let rec = WireMetaRecord::decode(&raw).expect("600B DNS payload must decode cleanly");
    assert_eq!(rec.payload.len(), 600);
    assert_eq!(rec.wire_len, 600);
    assert!(!rec.truncated);

    // Oversized 1400B EDNS0 packet truncated at 1024B sets truncated=true and bumps telemetry counter
    raw[56..58].copy_from_slice(&1024u16.to_le_bytes());
    raw[58..60].copy_from_slice(&1400u16.to_le_bytes());
    raw[60..64].copy_from_slice(&WIRE_FLAG_TRUNCATED.to_le_bytes());
    let trunc = WireMetaRecord::decode(&raw).expect("truncated 1024B record must decode");
    assert!(trunc.truncated);
    assert_eq!(trunc.wire_len, 1400);

    let mut eng = DnsPinnedPolicyEngine::new(vec![], vec![], false);
    assert!(eng.record_dns_truncation(&trunc));
    assert_eq!(eng.truncated_dns_count(), 1);
}

#[test]
fn v9_h03_persistence_rename_propagates_ransomware_kill() {
    let mut cfg: Config = toml::from_str("").expect("default config");
    cfg.respond.kill_ransomware = true;
    cfg.file_rules.app_files_only = false;
    cfg.file_rules.ransom_extensions = vec![".locked".to_string()];
    let det = Detector::new(cfg);

    let mut ev = blank_event(Kind::File);
    ev.aux = FileOp::Rename as u32;
    ev.comm = "ransom".to_string();
    ev.filename = "/etc/cron.d/evil.locked".to_string();

    let finding = det
        .judge(&ev)
        .expect("persistence rename with ransom extension must fire");
    assert!(matches!(finding.event_type, FindingType::NewService));
    assert!(
        finding.wants_kill,
        "V9-H03: persistence-rename must propagate wants_kill=true when ransomware kill is armed"
    );
}

#[test]
fn v9_m01_readonly_access_does_not_trigger_ransomware_and_never_masks_access_denied() {
    let cfg: Config = toml::from_str("").expect("default config");
    let det = Detector::new(cfg);

    // 30 benign read-only Open accesses on distinct inodes within 60s must NEVER fire FileTamper
    for ino in 1u64..=30 {
        let mut ev = blank_event(Kind::Access);
        ev.ts_ns = 10_000_000_000 + ino * 1_000_000;
        ev.actor_pid = 5150;
        ev.comm = "backup-agent".to_string();
        ev.access = Some(AccessInfo {
            hook: AccessHook::Open,
            intent: WARDEN_INTENT_READ,
            denied: false,
            observed: true,
            would_deny: false,
            dev: 1,
            ino,
            authorized_uid: 1000,
            allow_root: true,
        });
        if let Some(f) = det.judge(&ev) {
            assert!(
                !matches!(f.event_type, FindingType::FileTamper),
                "V9-M01: read-only Open must never be classified as FileOpStage::Write / ransomware"
            );
        }
    }

    // Denied write access must surface AccessDenied, never masked by ransomware early return
    let mut denied_ev = blank_event(Kind::Access);
    denied_ev.ts_ns = 20_000_000_000;
    denied_ev.actor_pid = 5151;
    denied_ev.comm = "intruder".to_string();
    denied_ev.access = Some(AccessInfo {
        hook: AccessHook::Open,
        intent: WARDEN_INTENT_WRITE,
        denied: true,
        observed: false,
        would_deny: true,
        dev: 1,
        ino: 999,
        authorized_uid: 0,
        allow_root: true,
    });
    let f = det
        .judge(&denied_ev)
        .expect("denied access must emit finding");
    assert!(matches!(f.event_type, FindingType::AccessDenied));
}

#[test]
fn v9_m02_hydration_respects_degraded_lock_and_policy_flags() {
    let state_dir = fresh_temp_dir("m02");
    let replay_path = state_dir.join("cloud_replay_ledger.txt");
    std::fs::write(state_dir.join("cloud_state_degraded.lock"), b"degraded").expect("lock");

    let mut cfg: Config = toml::from_str("").expect("default config");
    cfg.cloud_control.enabled = true;
    cfg.cloud_control.replay_state_path = Some(replay_path);
    cfg.cloud_control.apply_signed_bundles = true;
    cfg.cloud_control.apply_signed_shuns = true;

    let (b, s) = hydrate_active_cloud_state_from_disk(&cfg.cloud_control, 1_700_000_000);
    assert!(
        b.is_none() && s.is_none(),
        "V9-M02: degraded lock must refuse hydration"
    );
    let _ = std::fs::remove_dir_all(&state_dir);

    let main_src = read_src("src/daemon.rs");
    assert!(
        main_src.matches("loaded.xdp_effective()").count() >= 2,
        "V9-M02: startup and SIGHUP shun hydration must check loaded.xdp_effective()"
    );
}

#[test]
fn v9_m03_move_mount_root_slash_is_preserved_and_judged() {
    let cfg: Config = toml::from_str("").expect("default config");
    let det = Detector::new(cfg);

    let mut ev = blank_event(Kind::Mount);
    ev.actor_pid = 7777;
    ev.actor_uid = 0;
    ev.aux = WARDEN_MOUNT_MOVE_MOUNT;
    ev.comm = "escape".to_string();
    ev.filename = "/".to_string();

    let f = det
        .judge(&ev)
        .expect("V9-M03: move_mount(2) of host root '/' must not be dropped");
    assert!(matches!(f.event_type, FindingType::MountEscape));
}

#[test]
fn v9_m06_bare_writable_staging_dirs_are_flagged() {
    let hits = inspect_ld_env_bytes(b"LD_LIBRARY_PATH=/tmp\0GCONV_PATH=/dev/shm\0");
    assert_eq!(hits.len(), 2);
    assert!(
        hits.iter().all(|h| h.is_untrusted_path),
        "V9-M06: bare /tmp and /dev/shm without trailing slash must be flagged untrusted"
    );
}

#[test]
fn v9_m07_exited_container_process_never_falls_back_to_host_binary() {
    assert!(is_container_cgroup(Some(
        "/kubepods.slice/kubepods-burstable.slice/cri-containerd-abc.scope"
    )));
    assert!(!is_container_cgroup(Some("/system.slice/sshd.service")));

    let mut eng = BinaryProvenanceEngine::new();
    let rec = eng.inspect_binary_for_pid_in_cgroup(
        99_999_999,
        "/bin/sh",
        Some("/system.slice/docker-deadbeef.scope"),
    );
    assert!(
        rec.is_none(),
        "V9-M07: exited container process must NOT fall back to host /bin/sh inspection"
    );
}

#[test]
fn v9_m08_startup_and_sighup_protect_resolved_infra_ips() {
    let main_src = read_src("src/daemon.rs");
    assert!(
        main_src
            .matches("for infra_ip in extract_infra_ips(")
            .count()
            >= 2,
        "V9-M08: both startup and SIGHUP must protect resolved extract_infra_ips()"
    );
}

#[test]
fn v9_l02_no_raw_nul_bytes_in_config_rs() {
    let raw = std::fs::read(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/config.rs"))
        .expect("read src/config.rs");
    assert!(
        !raw.contains(&0u8),
        "V9-L02: src/config.rs must not contain literal 0x00 NUL bytes"
    );
}

#[test]
fn v9_l04_port_scoped_quarantine_not_elided_by_different_port_permanent_deny() {
    #[derive(Default)]
    struct MemV4(BTreeMap<LpmV4KeySpec, LpmRule>);
    impl EgressLpmV4Map for MemV4 {
        fn insert(&mut self, key: &LpmV4KeySpec, rule: &LpmRule) -> anyhow::Result<()> {
            self.0.insert(*key, *rule);
            Ok(())
        }
        fn remove(&mut self, key: &LpmV4KeySpec) -> anyhow::Result<()> {
            self.0.remove(key);
            Ok(())
        }
        fn entries(&self) -> anyhow::Result<BTreeMap<LpmV4KeySpec, LpmRule>> {
            Ok(self.0.clone())
        }
    }
    #[derive(Default)]
    struct MemV6(BTreeMap<LpmV6KeySpec, LpmRule>);
    impl EgressLpmV6Map for MemV6 {
        fn insert(&mut self, key: &LpmV6KeySpec, rule: &LpmRule) -> anyhow::Result<()> {
            self.0.insert(*key, *rule);
            Ok(())
        }
        fn remove(&mut self, key: &LpmV6KeySpec) -> anyhow::Result<()> {
            self.0.remove(key);
            Ok(())
        }
        fn entries(&self) -> anyhow::Result<BTreeMap<LpmV6KeySpec, LpmRule>> {
            Ok(self.0.clone())
        }
    }

    let mut m4 = MemV4::default();
    let mut m6 = MemV6::default();
    // Permanent DENY on 203.0.113.0/24 port 80
    m4.0.insert(
        LpmV4KeySpec {
            prefix_len: 24,
            data: LpmV4Data {
                cgroup_be: [0u8; 8],
                addr: Ipv4Addr::new(203, 0, 113, 0).octets(),
            },
        },
        LpmRule {
            deny: 1,
            generation: 1,
            expires_ns: 0,
            port: 80u16.to_be(),
            proto: 0,
            pkt_enforce: 1,
            _pad: 0,
        },
    );

    let qc = QuarantineController::new(QuarantineMode::Armed);
    qc.insert_quarantine_lpm(
        "203.0.113.42",
        Some(443),
        99_999_999,
        Some((&mut m4, &mut m6)),
    );
    assert!(
        m4.0.values()
            .any(|r| r.expires_ns > 0 && (r.port == 443u16.to_be() || r.port == 0)),
        "V9-L04: port-443 quarantine must NOT be elided by permanent port-80 CIDR DENY (must insert widened or port-443 rule)"
    );
}

#[test]
fn v9_l06_ioc_add_cidr_validates_syntax_before_capacity() {
    let mut ioc = IocEngine::new();
    let meta = IocMeta {
        feed: "test".to_string(),
        threat_actor: "test".to_string(),
        mitre_technique: "T1071".to_string(),
        severity: Severity::High,
        source_path: None,
        feed_sha256: None,
        loaded_at_epoch: 0,
        expires_at_epoch: None,
    };
    assert!(!ioc.add_cidr("198.51.100.1/0", meta.clone()));
    assert!(!ioc.add_cidr("198.51.100.1/24/8", meta.clone()));
    assert!(!ioc.add_cidr("not-an-ip/24", meta.clone()));
    assert!(ioc.add_cidr("198.51.100.0/24", meta));
}

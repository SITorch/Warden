//! proc_reader.rs — one boundary for the process metadata Warden reads from
//! another process.
//!
//! Two modes share this type:
//!
//! * **local** (default) — direct `/proc/<pid>` reads. The shipped unit keeps
//!   `CAP_SYS_PTRACE`, which is what makes another user's `exe` link readable.
//! * **brokered** (opt-in `--priv-socket`) — bounded `ReadProcIdentity`
//!   requests through `warden-priv`. The core drops `CAP_SYS_PTRACE` (and
//!   `CAP_KILL`) once the broker is configured, so this reader must never fall
//!   back to a direct `/proc` read for a field the broker supplies. A broker
//!   failure is an explicit "unavailable" answer, not an empty one dressed up
//!   as "the process has no executable".
//!
//! The broker's fixed verb returns `uid`, `comm`, `exe`, `cgroup`, a bounded
//! `cmdline` and the start-time anchor in one atomic record (the broker
//! re-reads `/proc/<pid>/stat` after collecting the fields and refuses if the
//! process changed hands mid-read). Callers that need several fields should ask
//! for [`ProcReader::metadata`] once rather than paying one round trip per
//! field.

use crate::events::ProcIdentity;
use crate::priv_broker::{current_boot_id, PrivBrokerClient, ProcIdentityRecord};

/// Fields read for one process. Every optional field is `None` when the source
/// could not supply it; `unavailable` distinguishes a source failure (broker
/// refusal, protocol error, identity mismatch) from a readable process that
/// genuinely has no `exe` (a kernel thread).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ProcMetadata {
    pub pid: u32,
    /// Populated only when the source supplied the anchor in the same record
    /// (brokered reads). Local callers already obtain the anchor through
    /// [`ProcReader::identity`] / [`ProcReader::starttime`].
    pub starttime: Option<u64>,
    pub uid: Option<u32>,
    pub comm: Option<String>,
    pub exe: Option<String>,
    pub cgroup: Option<String>,
    pub cmdline: Option<String>,
    pub unavailable: bool,
}

/// The configured way to read another process's identity metadata.
#[derive(Debug, Clone, Default)]
pub struct ProcReader {
    broker: Option<PrivBrokerClient>,
}

impl ProcReader {
    /// Direct `/proc` reads. The default path used when no priv broker is
    /// configured.
    pub fn local() -> Self {
        Self { broker: None }
    }

    /// Route metadata through an authenticated `warden-priv` broker. No direct
    /// `/proc` fallback is attempted for brokered fields.
    pub fn with_broker(client: PrivBrokerClient) -> Self {
        Self {
            broker: Some(client),
        }
    }

    /// Build from an optional client, preserving the local default.
    pub fn from_broker(client: Option<PrivBrokerClient>) -> Self {
        Self { broker: client }
    }

    #[allow(dead_code)]
    pub fn broker(&self) -> Option<&PrivBrokerClient> {
        self.broker.as_ref()
    }

    pub fn is_brokered(&self) -> bool {
        self.broker.is_some()
    }

    /// Whether process `pid` is at that number and, if so, its start-time
    /// anchor. In brokered mode any failure to obtain and validate a record is
    /// [`ProcIdentity::Unavailable`] — never `Gone`.
    pub fn identity(&self, pid: u32) -> ProcIdentity {
        let Some(client) = &self.broker else {
            return crate::events::identity_of(pid);
        };
        let record = match client.read_proc_identity(pid) {
            Ok(record) => record,
            Err(err) => {
                log::debug!("priv broker identity read for pid {pid} failed: {err:#}");
                return ProcIdentity::Unavailable;
            }
        };
        match current_boot_id() {
            Ok(boot_id) => match validate_record(pid, &record, &boot_id) {
                Ok(()) => ProcIdentity::Known(record.starttime),
                Err(reason) => {
                    log::warn!("priv broker identity record for pid {pid} rejected: {reason}");
                    ProcIdentity::Unavailable
                }
            },
            Err(err) => {
                log::warn!("priv broker identity for pid {pid} could not verify boot id: {err:#}");
                ProcIdentity::Unavailable
            }
        }
    }

    pub fn starttime(&self, pid: u32) -> Option<u64> {
        self.identity(pid).as_starttime()
    }

    /// Read all enrichment fields in one call. `unavailable` is never folded
    /// into the optional fields as ordinary absence.
    pub fn metadata(&self, pid: u32) -> ProcMetadata {
        let Some(client) = &self.broker else {
            // R21-T2-03: Bracket local `/proc/<pid>` reads with pre/post `starttime`
            // so a PID recycled mid-read never mixes attributes from two processes.
            let st_before = crate::events::starttime_of(pid);
            let uid = crate::procscan::uid_of(pid);
            let comm = crate::procscan::comm_of(pid);
            let exe = crate::events::exe_of(pid);
            let cgroup = crate::events::cgroup_of(pid);
            let cmdline = crate::events::cmdline_of(pid);
            let st_after = crate::events::starttime_of(pid);
            // R31-T3-03: Reject any pre/post starttime mismatch including None -> Some spawn.
            if st_before != st_after {
                return ProcMetadata {
                    pid,
                    unavailable: true,
                    ..ProcMetadata::default()
                };
            }
            return ProcMetadata {
                pid,
                starttime: st_before,
                uid,
                comm,
                exe,
                cgroup,
                cmdline,
                unavailable: false,
            };
        };
        let record = match client.read_proc_identity(pid) {
            Ok(record) => record,
            Err(err) => {
                log::debug!("priv broker metadata read for pid {pid} failed: {err:#}");
                return ProcMetadata {
                    pid,
                    unavailable: true,
                    ..ProcMetadata::default()
                };
            }
        };
        let boot_id = match current_boot_id() {
            Ok(boot_id) => boot_id,
            Err(err) => {
                log::warn!("priv broker metadata for pid {pid} could not verify boot id: {err:#}");
                return ProcMetadata {
                    pid,
                    unavailable: true,
                    ..ProcMetadata::default()
                };
            }
        };
        if let Err(reason) = validate_record(pid, &record, &boot_id) {
            log::warn!("priv broker metadata record for pid {pid} rejected: {reason}");
            return ProcMetadata {
                pid,
                unavailable: true,
                ..ProcMetadata::default()
            };
        }
        ProcMetadata {
            pid,
            starttime: Some(record.starttime),
            uid: Some(record.uid),
            comm: Some(record.comm),
            exe: record.exe,
            cgroup: record.cgroup,
            cmdline: record.cmdline,
            unavailable: false,
        }
    }

    pub fn exe(&self, pid: u32) -> Option<String> {
        self.metadata(pid).exe
    }

    pub fn cgroup(&self, pid: u32) -> Option<String> {
        self.metadata(pid).cgroup
    }

    #[allow(dead_code)]
    pub fn cmdline(&self, pid: u32) -> Option<String> {
        self.metadata(pid).cmdline
    }

    #[allow(dead_code)]
    pub fn comm(&self, pid: u32) -> Option<String> {
        self.metadata(pid).comm
    }

    #[allow(dead_code)]
    pub fn uid(&self, pid: u32) -> Option<u32> {
        self.metadata(pid).uid
    }
}

/// The record must describe the pid that was asked for and belong to this boot;
/// a stale or mismatched record is refused rather than spent as identity.
fn validate_record(
    expected_pid: u32,
    record: &ProcIdentityRecord,
    boot_id: &[u8; 16],
) -> Result<(), &'static str> {
    if record.pid != expected_pid {
        return Err("record pid does not match the requested pid");
    }
    if &record.boot_id != boot_id {
        return Err("record boot_id does not match this boot");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(pid: u32, starttime: u64, boot_id: [u8; 16]) -> ProcIdentityRecord {
        ProcIdentityRecord {
            pid,
            uid: 1000,
            starttime,
            boot_id,
            comm: "demo".to_string(),
            exe: Some("/usr/bin/demo".to_string()),
            cgroup: Some("/system.slice/demo.service".to_string()),
            cmdline: Some("demo --flag".to_string()),
        }
    }

    #[test]
    fn local_reader_reads_this_process() {
        let reader = ProcReader::local();
        assert!(!reader.is_brokered());
        let me = std::process::id();
        let meta = reader.metadata(me);
        assert!(!meta.unavailable);
        assert_eq!(meta.pid, me);
        assert!(meta.exe.is_some());
        assert!(meta.comm.is_some());
        assert!(reader.starttime(me).is_some());
    }

    #[test]
    fn brokered_reader_uses_the_broker_record() {
        let broker = crate::priv_broker::TestPrivBroker::start("proc_reader");
        let reader = ProcReader::with_broker(broker.client());
        assert!(reader.is_brokered());
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("spawn sleep");
        let pid = child.id();
        let live_start = crate::events::starttime_of(pid).expect("local starttime");

        let identity = reader.identity(pid);
        assert_eq!(identity, ProcIdentity::Known(live_start));
        let meta = reader.metadata(pid);
        assert!(!meta.unavailable, "healthy broker must answer");
        assert_eq!(meta.pid, pid);
        assert_eq!(meta.starttime, Some(live_start));
        assert_eq!(meta.comm.as_deref(), Some("sleep"));
        assert_eq!(meta.exe, crate::events::exe_of(pid));
        assert!(meta.uid.is_some());
        assert!(meta.cgroup.is_some());

        let _ = child.kill();
        let _ = child.wait();
        broker.stop().expect("stop broker");
    }

    #[test]
    fn brokered_reader_is_unavailable_without_falling_back_to_proc() {
        // Bind a broker client to a socket that does not exist, yet the process
        // is readable locally. A brokered reader must report Unavailable and
        // leave every brokered field empty instead of falling back to /proc.
        let missing = PrivBrokerClient::new(
            std::env::temp_dir().join(format!("warden_missing_priv_{}.sock", std::process::id())),
            0,
            0,
        );
        let reader = ProcReader::with_broker(missing);
        let me = std::process::id();
        assert_eq!(reader.identity(me), ProcIdentity::Unavailable);
        assert_eq!(reader.starttime(me), None);
        let meta = reader.metadata(me);
        assert!(meta.unavailable);
        assert_eq!(meta.exe, None);
        assert_eq!(meta.comm, None);
        assert_eq!(meta.uid, None);
        assert_eq!(meta.cgroup, None);
        assert_eq!(meta.cmdline, None);
        assert_eq!(meta.starttime, None);
    }

    #[test]
    fn record_validation_rejects_pid_and_boot_mismatches() {
        let boot = [7u8; 16];
        let good = record(42, 1234, boot);
        assert!(validate_record(42, &good, &boot).is_ok());
        assert!(validate_record(43, &good, &boot).is_err());
        assert!(validate_record(42, &good, &[8u8; 16]).is_err());
    }
}

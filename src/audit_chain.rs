//! audit_chain.rs — Tamper-evident cryptographic hash-chained audit ledger for
//! Warden findings.
//!
//! Every emitted finding receives a monotonic sequence number and a SHA-256
//! hash bound to the previous record's hash (`H(seq || ts || type || severity ||
//! pid || summary || prev_hash)`), plus an optional HMAC-SHA256 seal when a
//! signing key is configured. Deleting, reordering, or altering even one byte
//! of a historical finding breaks the chain and is immediately detectable by
//! `verify_chain()`.

use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::detect::Finding;
use crate::hmac::{ct_eq, hex, hmac_sha256, sha256};

/// Genesis hash anchor for sequence 1 (`32` zero bytes in lowercase hex).
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Cryptographic seal embedded in `Finding.detail["audit_chain"]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AuditSeal {
    pub seq: u64,
    pub prev_hash: String,
    pub record_hash: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hmac_tag: Option<String>,
}

/// Canonical payload snapshot used to verify a persisted chain offline.
#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct VerifiableRecord {
    pub seal: AuditSeal,
    pub ts_ns: u64,
    pub event_type: String,
    pub severity: String,
    pub pid: u32,
    pub summary: String,
}

/// On-disk chain head: enough to resume the ledger after a restart without
/// resetting `seq` to 1 (which a Cloud verifier correctly reads as a chain
/// reset and a tamper signal).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct ChainHead {
    version: u32,
    next_seq: u64,
    last_hash: String,
}

/// Only the chain head is persisted, never the finding bodies: the ledger stays
/// a cryptographic commitment, not a second copy of the detection data.
const CHAIN_HEAD_VERSION: u32 = 1;
const MAX_CHAIN_HEAD_BYTES: usize = 4096;

/// Stateful, tamper-evident hash chain maintained inside `Detector`.
#[derive(Debug)]
pub struct AuditChain {
    next_seq: u64,
    last_hash: String,
    signing_key: Option<Vec<u8>>,
    /// Optional durable chain head. `None` (the default, and always the case
    /// for a `Detector` built in a test) keeps the chain purely in memory.
    state_path: Option<PathBuf>,
}

impl Default for AuditChain {
    fn default() -> Self {
        Self::new()
    }
}

impl AuditChain {
    /// Current monotonic audit sequence number for live SIEM/Prometheus reporting.
    pub fn seq(&self) -> u64 {
        self.next_seq.saturating_sub(1)
    }

    pub fn new() -> Self {
        Self {
            next_seq: 1,
            last_hash: GENESIS_HASH.to_string(),
            signing_key: None,
            state_path: None,
        }
    }

    #[allow(dead_code)]
    pub fn with_hmac_key(key: Vec<u8>) -> Self {
        Self {
            next_seq: 1,
            last_hash: GENESIS_HASH.to_string(),
            signing_key: if key.is_empty() { None } else { Some(key) },
            state_path: None,
        }
    }

    /// Load a persisted chain head, if one exists and is well-formed.
    ///
    /// A corrupt or unreadable head is a hard reset, and it is logged loudly:
    /// inventing continuity from a file we cannot parse would defeat the point
    /// of the ledger. The Cloud verifier will see the reset and flag it, which
    /// is the honest outcome.
    pub fn load_or_new(path: Option<PathBuf>) -> Self {
        let Some(ref path) = path else {
            return Self::new();
        };
        let mut chain = Self::new();
        chain.state_path = Some(path.clone());
        let Some(bytes) =
            crate::blind_spots::read_bounded_regular_nofollow_path(path, MAX_CHAIN_HEAD_BYTES)
        else {
            return chain;
        };
        match serde_json::from_slice::<ChainHead>(&bytes) {
            Ok(head)
                if head.version == CHAIN_HEAD_VERSION
                    && head.next_seq >= 1
                    && is_sha256_hex(&head.last_hash) =>
            {
                chain.next_seq = head.next_seq;
                chain.last_hash = head.last_hash;
            }
            Ok(_) | Err(_) => {
                log::error!(
                    "audit_chain: state file {} is corrupt or from another schema; \
                     starting a NEW chain at seq 1 — the verifier will see the reset",
                    path.display()
                );
            }
        }
        chain
    }

    /// Attach a durable head path to an in-memory chain and adopt the persisted
    /// position, but only while the chain is still pristine. Called by the
    /// daemon at startup; never by `Detector::new`, so a library/test detector
    /// cannot start writing to `/var/lib/warden`.
    pub fn set_state_path(&mut self, path: Option<PathBuf>) {
        if self.next_seq != 1 || self.last_hash != GENESIS_HASH {
            return;
        }
        *self = Self::load_or_new(path);
    }

    /// Persist the current head atomically (`0600`, `O_NOFOLLOW`, no fsync).
    ///
    /// Deliberately does NOT fsync: this runs on every sealed finding, on the
    /// same single-threaded event loop that drains the kernel ring, and an
    /// `fsync` of file + directory on a slow disk stalls that loop long enough
    /// to lose sensor events (measured on the qualification VMs: a multi-second
    /// gap per finding). The head must survive a *process* restart, and the page
    /// cache provides that; a machine crash can still lose the latest position,
    /// in which case the verifier sees the gap and says so.
    pub fn persist(&self) -> io::Result<()> {
        let Some(ref path) = self.state_path else {
            return Ok(());
        };
        let head = ChainHead {
            version: CHAIN_HEAD_VERSION,
            next_seq: self.next_seq,
            last_hash: self.last_hash.clone(),
        };
        let bytes = serde_json::to_vec(&head).map_err(io::Error::other)?;
        write_head_atomic_fast(path, &bytes)
    }

    /// Seal a [`Finding`] into the chain and return its [`AuditSeal`].
    pub fn seal_finding(&mut self, finding: &Finding) -> AuditSeal {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        let prev_hash = self.last_hash.clone();

        let canonical = canonical_preimage(
            seq,
            finding.source_ts_ns,
            finding.event_type.as_str(),
            finding.severity.as_str(),
            finding.process.pid,
            &finding.summary,
            &prev_hash,
        );
        let record_hash = hex(&sha256(canonical.as_bytes()));
        let hmac_tag = self
            .signing_key
            .as_deref()
            .map(|k| hex(&hmac_sha256(k, canonical.as_bytes())));

        self.last_hash = record_hash.clone();
        AuditSeal {
            seq,
            prev_hash,
            record_hash,
            hmac_tag,
        }
    }
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Replace `path` with `data` via a 0600 `O_NOFOLLOW` temp file + `rename`,
/// without any `fsync`. Atomic against process crashes; not against power loss
/// (see [`AuditChain::persist`] for why that trade is deliberate).
fn write_head_atomic_fast(path: &Path, data: &[u8]) -> io::Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt;

    let tmp = path.with_extension("json.tmp");
    let result = (|| {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&tmp)?;
        f.write_all(data)?;
        f.flush()?;
        drop(f);
        std::fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

fn canonical_preimage(
    seq: u64,
    ts_ns: u64,
    event_type: &str,
    severity: &str,
    pid: u32,
    summary: &str,
    prev_hash: &str,
) -> String {
    format!("{seq}|{ts_ns}|{event_type}|{severity}|{pid}|{summary}|{prev_hash}")
}

/// Independently verify a sequence of persisted findings for deletion,
/// reordering, or modification. Returns `Ok(())` only if every link matches.
#[allow(dead_code)]
pub fn verify_chain(
    records: &[VerifiableRecord],
    signing_key: Option<&[u8]>,
) -> Result<(), String> {
    let mut expected_prev = GENESIS_HASH.to_string();
    let mut expected_seq = 1u64;

    for rec in records {
        if rec.seal.seq != expected_seq {
            return Err(format!(
                "audit chain sequence gap: expected {expected_seq}, got {}",
                rec.seal.seq
            ));
        }
        if rec.seal.prev_hash != expected_prev {
            return Err(format!(
                "audit chain broken prev_hash at seq {}",
                rec.seal.seq
            ));
        }
        let canonical = canonical_preimage(
            rec.seal.seq,
            rec.ts_ns,
            &rec.event_type,
            &rec.severity,
            rec.pid,
            &rec.summary,
            &rec.seal.prev_hash,
        );
        let recomputed = hex(&sha256(canonical.as_bytes()));
        if rec.seal.record_hash != recomputed {
            return Err(format!(
                "audit chain hash mismatch (tampered record) at seq {}",
                rec.seal.seq
            ));
        }
        if let Some(key) = signing_key {
            let expected_mac = hex(&hmac_sha256(key, canonical.as_bytes()));
            let ok = rec
                .seal
                .hmac_tag
                .as_deref()
                .is_some_and(|tag| ct_eq(tag.as_bytes(), expected_mac.as_bytes()));
            if !ok {
                return Err(format!("audit chain HMAC mismatch at seq {}", rec.seal.seq));
            }
        }
        expected_prev = rec.seal.record_hash.clone();
        expected_seq = expected_seq.saturating_add(1);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::{FindingType, ProcessInfo, Severity};

    fn mk_finding(ts: u64, summary: &str) -> Finding {
        Finding {
            event_type: FindingType::ProcessCreation,
            severity: Severity::High,
            summary: summary.to_string(),
            source_ts_ns: ts,
            process: ProcessInfo {
                pid: 42,
                ppid: 1,
                uid: 0,
                comm: "sh".to_string(),
                exe: Some("/bin/sh".to_string()),
                cmdline: None,
                cgroup: None,
                starttime: Some(10),
            },
            target_pid: None,
            wants_kill: false,
            detail: serde_json::json!({}),
        }
    }

    #[test]
    fn valid_chain_verifies_and_detects_tampering_or_deletion() {
        let key = b"warden-audit-signing-key";
        let mut chain = AuditChain::with_hmac_key(key.to_vec());
        let f1 = mk_finding(100, "finding one");
        let f2 = mk_finding(200, "finding two");
        let f3 = mk_finding(300, "finding three");

        let mut recs = Vec::new();
        for f in [&f1, &f2, &f3] {
            let seal = chain.seal_finding(f);
            recs.push(VerifiableRecord {
                seal,
                ts_ns: f.source_ts_ns,
                event_type: f.event_type.as_str().to_string(),
                severity: f.severity.as_str().to_string(),
                pid: f.process.pid,
                summary: f.summary.clone(),
            });
        }
        assert!(verify_chain(&recs, Some(key)).is_ok());

        // Tampering with summary breaks verification
        let mut tampered = recs.clone();
        tampered[1].summary = "finding two (altered)".to_string();
        assert!(verify_chain(&tampered, Some(key)).is_err());

        // Deleting a middle record breaks sequence & prev_hash
        let deleted = vec![recs[0].clone(), recs[2].clone()];
        assert!(verify_chain(&deleted, Some(key)).is_err());
    }

    #[test]
    fn persisted_head_resumes_after_restart_without_a_gap() {
        let dir = std::env::temp_dir().join(format!(
            "warden-audit-head-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("audit_chain_head.json");

        let mut first = AuditChain::load_or_new(Some(path.clone()));
        assert_eq!(first.seq(), 0);
        let f1 = mk_finding(100, "before restart");
        let seal1 = first.seal_finding(&f1);
        first.persist().expect("persist head");
        assert_eq!(seal1.seq, 1);

        // A new process (a restart) loads the head and continues the chain:
        // the next seal is seq 2 and its prev_hash is the persisted record hash.
        let mut second = AuditChain::load_or_new(Some(path.clone()));
        assert_eq!(second.seq(), 1);
        let f2 = mk_finding(200, "after restart");
        let seal2 = second.seal_finding(&f2);
        assert_eq!(seal2.seq, 2);
        assert_eq!(seal2.prev_hash, seal1.record_hash);

        // A truncated head is rejected rather than silently reused.
        std::fs::write(&path, b"{\"version\":1,\"next_seq\":").unwrap();
        let reset = AuditChain::load_or_new(Some(path.clone()));
        assert_eq!(reset.seq(), 0);

        let _ = std::fs::remove_dir_all(&dir);
    }
}

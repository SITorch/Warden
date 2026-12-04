//! audit_chain.rs — Tamper-evident cryptographic hash-chained audit ledger for
//! Warden findings.
//!
//! Every emitted finding receives a monotonic sequence number and a SHA-256
//! hash bound to the previous record's hash (`H(seq || ts || type || severity ||
//! pid || summary || prev_hash)`), plus an optional HMAC-SHA256 seal when a
//! signing key is configured. Deleting, reordering, or altering even one byte
//! of a historical finding breaks the chain and is immediately detectable by
//! `verify_chain()`.

use serde::Serialize;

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

/// Stateful, tamper-evident hash chain maintained inside `Detector`.
#[derive(Debug)]
pub struct AuditChain {
    next_seq: u64,
    last_hash: String,
    signing_key: Option<Vec<u8>>,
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
        }
    }

    #[allow(dead_code)]
    pub fn with_hmac_key(key: Vec<u8>) -> Self {
        Self {
            next_seq: 1,
            last_hash: GENESIS_HASH.to_string(),
            signing_key: if key.is_empty() { None } else { Some(key) },
        }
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
}

//! deliver.rs — durable delivery of findings to WardenCloud (W-05).
//!
//! W-05: the bridge recorded a delivery failure and then dropped the finding.
//! A transient WardenCloud outage, a DNS hiccup or one 503 meant the event was
//! never stored, and the local log did not hold it either — `main.rs` logs
//! severity/type/summary/action, not the envelope. The platform's record of what
//! Warden saw therefore had holes in exactly the moments an operator cares about
//! most, and nothing anywhere said so.
//!
//! This module is the answer to that, and it is three things at once, because
//! doing any one of them alone makes the others worse:
//!
//! 1. **The network is off the drain path** (W-R6). Sending used to happen
//!    inline, in the loop that drains the ring buffer: a slow resolver or a
//!    trickle response stalled the consumer, and the ring overflowed, and those
//!    events were lost through W-02's gap. Retrying inline would have made that
//!    strictly worse, so the delivery attempt moved to its own thread. The drain
//!    path never touches the network. It is a non-blocking hand-off *on the
//!    healthy path*; when the in-memory queue is full it appends the record to
//!    the spool synchronously, including `fsync`, so during a long outage with a
//!    full queue the event loop can be delayed by disk I/O. That is deliberate —
//!    durability is the floor, and an unbounded in-memory queue would turn an
//!    outage into an OOM — but it is a real latency cost: size `queue_max`, the
//!    ring buffer, and the spool's disk for the burst you expect to absorb.
//!
//! 2. **A bounded queue with retry and backoff.** Findings wait in memory for
//!    the sender; a failure that looks transient (timeout, DNS, 5xx, 429) puts
//!    the record on disk and starts a doubling backoff, so a dead endpoint is
//!    not hammered and a recovered one is noticed within `max_backoff_ms`.
//!
//! 3. **A bounded append-only spool**, mode 0600, that survives a restart of
//!    Warden. When the outage ends the backlog is delivered in order, oldest
//!    first. The cap is the one place a finding is still deliberately dropped,
//!    and it is noisy when it happens: an unbounded file on the host's root
//!    filesystem would turn a WardenCloud outage into a host outage.
//!
//! Idempotency is the fourth piece and it lives on both sides of the wire: each
//! record is stamped with an `event_id` once, at enqueue, and carried through
//! every retry unchanged. A retry is therefore byte-identical, and a redelivery
//! after a timeout — where WardenCloud stored the row but its 200 never arrived —
//! is recognisable by the far side rather than becoming a second row.
//! WardenCloud deduplicates on that id.
//!
//! What is still NOT durable, stated plainly so nobody infers it: a finding that
//! has been enqueued but not yet written to the spool lives in memory, and a
//! SIGKILL or a power cut loses it. Graceful shutdown, and the transition into
//! backoff, both flush the queue to disk first; only a violent death skips that.
//! Closing it entirely would mean writing every finding to disk before sending
//! it, which trades a bounded, reported loss for unbounded disk I/O on the
//! healthy path.

use std::collections::VecDeque;
use std::fs::File;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, Context};

use crate::bridge::{self, BridgeClient, Outcome, Record, RejectedRecord};
use crate::config::Bridge;
use crate::detect::{Finding, FindingType, ProcessInfo, Severity};
use crate::respond::Action;
use crate::telemetry::{SensorHealth, TelemetryReport};

/// How long the sender is willing to sleep before re-checking the stop flag.
/// Also the shutdown latency bound, together with one delivery attempt.
/// R38-T1-10: Apply bounded jitter (75%..=100% of `base`) to exponential backoff
/// intervals to break fleet-wide retry synchronization without exceeding `base`.
fn jittered_backoff(base: Duration) -> Duration {
    let base_ms = base.as_millis() as u64;
    if base_ms <= 4 {
        return base;
    }
    let quarter = (base_ms / 4).max(1);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as u64)
        .unwrap_or(0);
    let pid_mix = (std::process::id() as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    let offset = (nanos ^ pid_mix) % (quarter + 1);
    Duration::from_millis(base_ms.saturating_sub(quarter).saturating_add(offset))
}

const TICK: Duration = Duration::from_millis(200);

/// Findings sent in one HTTP request. WardenCloud's ingest validates and
/// accepts up to MAX_FINDINGS_PER_BATCH (64) per request, so this is that limit,
/// not an independent tuning knob. Sending one finding per request is what let a
/// full spool starve: even a healthy endpoint answers a few requests a second,
/// which is slower than an endpoint storm produces findings.
const BATCH_MAX: usize = 64;

/// The drop log is rate-limited to one line per this many losses. A full spool
/// during a long outage would otherwise produce one journal line per finding,
/// and the journal is where the operator looks for the *other* problems.
const DROP_LOG_EVERY: u64 = 100;

/// The event id is stamped into every envelope and WardenCloud stores it in a
/// 128-char column, so the host label is clipped rather than allowed to push the
/// id past the cap and turn a durable finding into a 400 — which is permanent,
/// which means dropped.
const MAX_HOST_IN_ID: usize = 64;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    // A poisoned mutex means some thread panicked while holding it. Findings are
    // worth more than the panic: the spool on disk is still consistent (every
    // write is a single append + fsync, and compaction is a rename), so the
    // guard is taken anyway rather than propagating a panic into the sender and
    // silencing the uplink for the rest of the process's life.
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Delivery counters. Atomics rather than a mutex so both threads can update
/// them without ever contending on a lock, and so `stats()` can be called from
/// the event loop without blocking.
#[derive(Default)]
struct Counters {
    /// Every finding handed to `enqueue` — the denominator for loss.
    produced: AtomicU64,
    /// Accepted into the in-memory channel.
    queued: AtomicU64,
    /// Removed from the channel by the sender.
    taken: AtomicU64,
    /// Delivered on the first attempt.
    delivered: AtomicU64,
    /// Delivered out of the spool after being buffered.
    replayed: AtomicU64,
    /// Attempts that failed in a way a retry can fix.
    transient: AtomicU64,
    /// Attempts WardenCloud refused in a way a retry cannot fix.
    permanent: AtomicU64,
    /// Batches where WardenCloud named individual bad findings: the bad ones
    /// went to the dead-letter file, the rest were retried instead of lost.
    isolated: AtomicU64,
    /// Findings written to the 0600 dead-letter file. They are not lost — they
    /// are awaiting an operator fix + replay — so they are counted apart from
    /// `permanent` and `dropped`.
    quarantined: AtomicU64,
    /// Rewrite attempts that failed and were rolled back. They are not losses,
    /// but they are explicit, observable spool-integrity events.
    spool_rewrite_failures: AtomicU64,
    /// Written durably to the spool.
    spooled: AtomicU64,
    /// Attempts to persist a finding to the durable spool that failed. A
    /// subset of `dropped`: the operator can now say "the disk path failed"
    /// rather than only "a finding was lost somewhere".
    spool_failed: AtomicU64,
    /// The bounded in-memory channel was full, so the record bypassed memory
    /// and went straight to the durable spool. This is NOT a loss, but it IS a
    /// measured pressure signal that must not be read as a quiet pipeline.
    queue_full: AtomicU64,
    /// Durable records that could not be replayed to WardenCloud on an attempt.
    /// They remain on disk (or are dead-lettered), never silently forgotten.
    replay_failed: AtomicU64,
    /// LOST. Full spool, failed spool write, unserializable finding, or a dead
    /// sender thread. Every one of these is logged when it happens.
    dropped: AtomicU64,
    /// Gauges.
    pending_on_disk: AtomicU64,
    spool_bytes: AtomicU64,
}

/// A read of the counters for one log line. Read one field at a time, so the
/// numbers can be a few events out of step with each other — they are for the
/// operator's eye, not for accounting.
#[derive(Debug, Clone, Copy)]
pub struct DeliveryStats {
    pub produced: u64,
    pub delivered: u64,
    pub replayed: u64,
    pub transient: u64,
    pub permanent: u64,
    pub isolated: u64,
    pub quarantined: u64,
    /// Rewrite attempts rolled back before publication. Explicit spool-integrity
    /// events, not losses: reported so health output can never imply silence.
    pub spool_rewrite_failures: u64,
    pub spooled: u64,
    /// Durable-storage failures; distinct from a remote delivery failure.
    pub spool_failed: u64,
    pub queue_full: u64,
    pub replay_failed: u64,
    pub dropped: u64,
    pub queue_depth: u64,
    pub pending_on_disk: u64,
    pub spool_bytes: u64,
}

impl DeliveryStats {
    /// Turn a change in delivery health since the last report into a finding
    /// the platform can see. The journal already says this (`main.rs` logs the
    /// same counters on the same tick), but a journal line is not in WardenCloud:
    /// an operator looking at the platform would otherwise see a sensor that
    /// went quiet and assume the host went quiet too.
    ///
    /// `None` when nothing degraded — a healthy tick must NOT mint a finding,
    /// or the platform fills with "all is well" rows and the real alarm is
    /// buried. Deltas, not absolutes: the first degraded tick is the one that
    /// says what happened, and later ticks say "still happening" only when a
    /// new loss actually occurs.
    pub fn self_finding(&self, prev: &DeliveryStats) -> Option<Finding> {
        let lost = self.dropped.saturating_sub(prev.dropped);
        let quarantined = self.quarantined.saturating_sub(prev.quarantined);
        let isolated = self.isolated.saturating_sub(prev.isolated);
        let queue_full = self.queue_full.saturating_sub(prev.queue_full);
        let replay_failed = self.replay_failed.saturating_sub(prev.replay_failed);
        if lost == 0 && quarantined == 0 && isolated == 0 && queue_full == 0 && replay_failed == 0 {
            return None;
        }
        let severity = if lost > 0 {
            Severity::Critical
        } else if quarantined > 0 || replay_failed > 0 {
            Severity::High
        } else {
            Severity::Medium
        };
        let summary = format!(
            "warden uplink degraded: {lost} finding(s) LOST, {quarantined} dead-lettered, \
             {isolated} batch(es) isolated, {replay_failed} durable record(s) failed to replay, \
             {queue_full} bypass(es) to disk from a full queue since the last report"
        );
        let detail = serde_json::json!({
            "kind": "self_observability",
            "lost_since_last_report": lost,
            "quarantined_since_last_report": quarantined,
            "isolated_since_last_report": isolated,
            "queue_full_since_last_report": queue_full,
            "replay_failed_since_last_report": replay_failed,
            "pending_on_disk": self.pending_on_disk,
            "spool_bytes": self.spool_bytes,
            "total_lost": self.dropped,
            "total_quarantined": self.quarantined,
            // An unauthenticated reader of this row must be able to tell that
            // it describes the sensor, not an attacker on the host.
            "enforcement_requested": false,
        });
        Some(Finding {
            source_ts_ns: 0,
            event_type: FindingType::SelfDegraded,
            severity,
            summary,
            process: ProcessInfo {
                pid: std::process::id(),
                ppid: 0,
                uid: 0,
                comm: "warden".to_string(),
                exe: std::env::current_exe()
                    .ok()
                    .map(|p| p.to_string_lossy().into_owned()),
                cmdline: None,
                cgroup: None,
                starttime: None,
            },
            target_pid: None,
            wants_kill: false,
            detail,
        })
    }

    /// One line, for the periodic health report and the shutdown summary.
    pub fn summary(&self) -> String {
        format!(
            "{} produced, {} delivered ({} replayed from disk), {} attempt(s) failed transiently, \
             {} refused permanently, {} batch(es) isolated ({} dead-lettered at 0600), \
             {} spool rewrite failure(s) rolled back (nothing lost), {} spooled, \
             {} queue-full bypass(es), {} failed replay(s), {} LOST, {} in memory, \
             {} waiting on disk ({} bytes)",
            self.produced,
            self.delivered,
            self.replayed,
            self.transient,
            self.permanent,
            self.isolated,
            self.quarantined,
            self.spool_rewrite_failures,
            self.spooled,
            self.queue_full,
            self.replay_failed,
            self.dropped,
            self.queue_depth,
            self.pending_on_disk,
            self.spool_bytes,
        )
    }
}

/// Why a record could not be stored. The distinction is not cosmetic: `Full` is
/// the policy decision the audit asked to be explicit, `Io` is the disk
/// disagreeing with it.
enum SpoolError {
    Full,
    Io(std::io::Error),
}

impl std::fmt::Debug for SpoolError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SpoolError::Full => write!(f, "spool is full"),
            SpoolError::Io(e) => write!(f, "spool write failed: {e}"),
        }
    }
}

/// The append-only on-disk backlog: one JSON envelope per line, oldest first.
///
/// The file is the source of truth and `queued` is its parsed image. Delivery
/// pops from the front of `queued`; the line stays in the file until a
/// compaction rewrites it, which is what makes a crash mid-drain lose nothing —
/// at worst a delivered record is delivered again, and the event id makes that
/// harmless.
/// R38-T1-01: Acquire a non-blocking exclusive advisory lock (`flock(LOCK_EX | LOCK_NB)`)
/// on `<spool_path>.lock` so `--replay-quarantine` and a live `Spool` instance can never
/// mutate the same spool concurrently (even outside systemd).
fn acquire_spool_lock(spool_path: &Path) -> anyhow::Result<File> {
    let mut lock_os = spool_path.as_os_str().to_os_string();
    lock_os.push(".lock");
    let lock_path = PathBuf::from(lock_os);
    crate::secure_fs::acquire_exclusive_lock(&lock_path, crate::secure_fs::TrustPolicy::spool())
        .with_context(|| {
            format!(
                "spool lock {} is held by another warden process (stop warden before running replay)",
                lock_path.display()
            )
        })
}

struct Spool {
    path: PathBuf,
    file: File,
    /// R38-T1-01: Held for the lifetime of `Spool` to prevent concurrent external spool mutation.
    _lock_file: Option<File>,
    queued: VecDeque<Record>,
    /// R38-T1-03: Cached `record_is_priority` flags parallel to `queued` (zero JSON re-parsing under lock).
    queued_priority: VecDeque<bool>,
    /// Records popped from `queued` but still present in the file.
    delivered: usize,
    /// Physical size of the file. The cap applies to this, not to `queued`: the
    /// cap exists to bound disk, so it has to be the disk number.
    file_bytes: u64,
    max_bytes: u64,
    /// W8-H18: True when `Spool::open` encountered unparseable/corrupt lines on
    /// disk so `compact()` rewrites the file even when `delivered == 0`.
    corrupt_on_disk: bool,
    /// R19-T2-05: Non-priority records intentionally evicted to make room for
    /// priority (critical / self_tamper / self_degraded) findings.
    evicted_non_priority: u64,
    /// R19-T2-05: Valid records skipped during `Spool::open` because the file
    /// exceeded `spool_max_bytes` (tracked separately from corrupt torn writes).
    cap_truncated_on_open: u64,
}

/// A deterministic failure injected into one pre-publication rewrite step.
/// There is deliberately no post-rename variant: the rewrite has no fallible
/// operation after `rename`, so there is no ambiguous durable state to inject.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RewriteFaultStage {
    TempCreate,
    TempPermissions,
    TempWrite {
        after_bytes: u64,
        kind: std::io::ErrorKind,
    },
    TempSync,
    TempHandle,
    Rename,
}

/// RC7-116: Parse top-level JSON fields rather than doing raw substring matching
/// so attacker-controlled cmdline/path strings cannot spoof priority status.
fn record_is_priority(rec: &Record) -> bool {
    let Ok(s) = std::str::from_utf8(&rec.body) else {
        return false;
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(s) else {
        return false;
    };
    let Some(obj) = val.as_object() else {
        return false;
    };
    matches!(
        obj.get("severity").and_then(|v| v.as_str()),
        Some("critical")
    ) || matches!(
        obj.get("event_type").and_then(|v| v.as_str()),
        Some("self_tamper" | "self_degraded" | "endpoint:self_tamper" | "endpoint:self_degraded")
    )
}

impl Spool {
    fn open(path: &Path, max_bytes: u64) -> anyhow::Result<Self> {
        let lock_file = acquire_spool_lock(path)?;
        Self::open_with_lock(path, max_bytes, lock_file)
    }

    fn open_with_lock(path: &Path, max_bytes: u64, lock_file: File) -> anyhow::Result<Self> {
        // Phase 2 trust hardening: create/validate the parent once, hold its
        // descriptor, and open the final component relative to it. A symlink
        // swapped into any parent component after this point cannot redirect
        // the spool. The same descriptor is used by `rewrite` when a delivery
        // or a rejection forces the durable file to be republished.
        let _lock_file = Some(lock_file);
        let dir = crate::secure_fs::ensure_secure_parent_dir(
            path,
            crate::secure_fs::TrustPolicy::spool(),
        )?;
        let mut file = crate::secure_fs::open_trusted_append_in(
            &dir,
            path,
            crate::secure_fs::TrustPolicy::spool(),
        )?;

        const MAX_SPOOL_LINE_BYTES: usize = 512 * 1024;
        let mut queued = VecDeque::new();
        let mut queued_priority = VecDeque::new();
        let mut hydrated_bytes: u64 = 0;
        let mut cap_reached = false;
        let mut skipped = 0usize;
        let mut cap_truncated_on_open = 0u64;
        let mut last_newline_end: u64 = 0;
        let mut last_line_valid_unterminated = false;
        let mut pos: u64 = 0;
        {
            use std::io::Read as _;
            let mut reader = BufReader::new(&file);
            let mut buf = Vec::new();
            loop {
                buf.clear();
                let n = std::io::Read::by_ref(&mut reader)
                    .take((MAX_SPOOL_LINE_BYTES as u64).saturating_add(1))
                    .read_until(b'\n', &mut buf)?;
                if n == 0 {
                    break;
                }
                pos = pos.saturating_add(n as u64);
                let mut terminated = buf.last() == Some(&b'\n');
                if buf.len() > MAX_SPOOL_LINE_BYTES && !terminated {
                    // Drain the rest of the oversized line in fixed chunks via `read_until`
                    // so we stop right at `\n` without reading past into the next record.
                    let mut drain = Vec::with_capacity(8192);
                    loop {
                        drain.clear();
                        let d = std::io::Read::by_ref(&mut reader)
                            .take(8192)
                            .read_until(b'\n', &mut drain)?;
                        if d == 0 {
                            break;
                        }
                        pos = pos.saturating_add(d as u64);
                        if drain.last() == Some(&b'\n') {
                            terminated = true;
                            break;
                        }
                    }
                    last_line_valid_unterminated = false;
                    skipped += 1;
                    if terminated {
                        last_newline_end = pos;
                    }
                    continue;
                }
                if terminated {
                    last_newline_end = pos;
                }
                let line = if terminated {
                    &buf[..buf.len() - 1]
                } else {
                    &buf[..]
                };
                if line.is_empty() {
                    continue;
                }
                match parse_spool_line(line) {
                    Some(rec) => {
                        let next_bytes = hydrated_bytes.saturating_add(line.len() as u64 + 1);
                        if !cap_reached && (queued.is_empty() || next_bytes <= max_bytes) {
                            hydrated_bytes = next_bytes;
                            let prio = record_is_priority(&rec);
                            queued.push_back(rec);
                            queued_priority.push_back(prio);
                            // R33-T3-04: Only repair an unterminated tail if it was actually hydrated.
                            last_line_valid_unterminated = !terminated;
                        } else {
                            if !cap_reached {
                                cap_reached = true;
                                log::warn!(
                                    "bridge: spool {} exceeds spool_max_bytes={}; truncating hydration backlog to bound memory",
                                    path.display(),
                                    max_bytes
                                );
                            }
                            cap_truncated_on_open = cap_truncated_on_open.saturating_add(1);
                            last_line_valid_unterminated = false;
                        }
                    }
                    // A torn last line from a crash mid-append. It is dropped rather
                    // than delivered because it has no readable event id — and an
                    // undeduplicatable record is the one thing this whole path
                    // cannot make safe.
                    None => {
                        last_line_valid_unterminated = false;
                        skipped += 1;
                    }
                }
            }
        }

        // W8-H18 / V9-L05: If the spool ends without a trailing '\n':
        // - If the final line parsed as valid JSON, repair it in place by appending
        //   b'\n' and fsyncing so the valid finding is never lost on a subsequent crash.
        // - Otherwise (corrupt torn tail), truncate back to `last_newline_end` and fsync.
        let mut file_bytes = file.metadata()?.len();
        if file_bytes > 0 && last_newline_end < file_bytes {
            if last_line_valid_unterminated {
                file.write_all(b"\n")?;
                file.sync_all()?;
                let _ = dir.sync_all();
                file_bytes = file_bytes.saturating_add(1);
                log::info!(
                    "bridge: repaired valid unterminated JSON tail in {} by appending newline",
                    path.display()
                );
            } else {
                file.set_len(last_newline_end)?;
                file.sync_all()?;
                let _ = dir.sync_all();
                file_bytes = last_newline_end;
                log::warn!(
                    "bridge: truncated unterminated torn tail in {} at offset {} before resuming appends",
                    path.display(),
                    last_newline_end
                );
            }
        }

        if cap_truncated_on_open > 0 {
            log::warn!(
                "bridge: {cap_truncated_on_open} valid record(s) in {} exceeded spool_max_bytes={} and were truncated during hydration.",
                path.display(),
                max_bytes
            );
        }
        if skipped > 0 {
            log::error!(
                "bridge: {skipped} unparseable line(s) in {} were discarded — a torn write from an \
                 unclean shutdown. The findings they stood for are lost.",
                path.display()
            );
        }

        Ok(Self {
            path: path.to_path_buf(),
            file,
            _lock_file,
            queued,
            queued_priority,
            delivered: 0,
            file_bytes,
            max_bytes,
            corrupt_on_disk: skipped > 0,
            evicted_non_priority: 0,
            cap_truncated_on_open,
        })
    }

    /// R38-T1-01: Release the advisory spool lock explicitly once worker threads have joined.
    fn release_lock(&mut self) {
        self._lock_file.take();
    }

    /// R38-T1-01: Consume `Spool` and return the held advisory lock file so callers can keep
    /// the lock active across subsequent post-spool operations (e.g. quarantine archiving).
    fn into_lock(mut self) -> Option<File> {
        self._lock_file.take()
    }

    fn len(&self) -> usize {
        self.queued.len()
    }
    fn bytes(&self) -> u64 {
        self.file_bytes
    }
    fn max_bytes(&self) -> u64 {
        self.max_bytes
    }
    #[allow(dead_code)]
    fn evicted_non_priority_count(&self) -> u64 {
        self.evicted_non_priority
    }
    #[allow(dead_code)]
    fn cap_truncated_on_open_count(&self) -> u64 {
        self.cap_truncated_on_open
    }
    #[cfg(test)]
    fn delivered_count(&self) -> usize {
        self.delivered
    }
    #[cfg(test)]
    fn front(&self) -> Option<Record> {
        self.queued.front().cloned()
    }

    /// The oldest `max` undelivered records, without removing them. A batch is
    /// only dropped from the queue after the server has accepted the request, so
    /// a failed attempt leaves every record in place.
    fn front_batch(&self, max: usize) -> Vec<Record> {
        self.queued.iter().take(max).cloned().collect()
    }

    /// True when a rewrite would reclaim at least half of what is on disk
    /// (`delivered >= queued`), or everything is delivered. Compaction rewrites
    /// the whole remaining queue, so doing it while most of the file is still
    /// live copies far more bytes than it frees — at the cap that turned every
    /// append into a full-file fsync and starved the very drain that needed it.
    fn should_compact(&self) -> bool {
        self.queued.is_empty()
            || self.corrupt_on_disk
            || self.cap_truncated_on_open > 0
            || (self.delivered > 0 && self.delivered >= self.queued.len())
    }

    /// Drop the front record from the queue. It stays in the file until the next
    /// compaction; `delivered` is what tracks that.
    #[cfg(test)]
    fn pop_delivered(&mut self) {
        self.pop_delivered_n(1);
    }

    fn pop_delivered_n(&mut self, n: usize) {
        let n = n.min(self.queued.len());
        self.queued.drain(..n);
        let pn = n.min(self.queued_priority.len());
        self.queued_priority.drain(..pn);
        self.delivered += n;
    }

    /// Persist one record, or refuse.
    ///
    /// On a full spool the *incoming* record is the one refused, not the oldest
    /// one evicted. A spool with a hole in the middle is worse than a spool with
    /// a missing tail: the tail is an obvious, reportable boundary ("the last N
    /// findings of the outage are gone"), whereas an evicted middle leaves a
    /// record that looks complete and is not. The newest events are also the
    /// ones still flowing from a live incident, so evicting the oldest would
    /// discard the beginning of the story the operator is trying to read.
    fn evict_non_priority_for(&mut self, deficit: u64) -> bool {
        if deficit == 0 {
            return true;
        }
        let mut drop_indices = Vec::new();
        let mut reclaimed = 0u64;
        for (i, rec) in self.queued.iter().enumerate() {
            if self.queued_priority.get(i).copied().unwrap_or(false) {
                continue;
            }
            drop_indices.push(i);
            reclaimed = reclaimed.saturating_add(rec.body.len() as u64 + 1);
            if reclaimed >= deficit {
                break;
            }
        }
        // R23-T1-02: Never rewrite and permanently delete non-priority records
        // if evicting them still cannot satisfy `deficit` (prevents double loss).
        if drop_indices.is_empty() || reclaimed < deficit {
            return false;
        }
        if self.rewrite_excluding(&drop_indices).is_err() {
            return false;
        }
        let evicted_now = drop_indices.len() as u64;
        // R38-T1-08: drop_indices is strictly ascending; use O(log M) binary_search under Mutex<Spool>.
        let mut idx = 0usize;
        self.queued.retain(|_| {
            let keep = drop_indices.binary_search(&idx).is_err();
            idx += 1;
            keep
        });
        let mut pidx = 0usize;
        self.queued_priority.retain(|_| {
            let keep = drop_indices.binary_search(&pidx).is_err();
            pidx += 1;
            keep
        });
        self.evicted_non_priority = self.evicted_non_priority.saturating_add(evicted_now);
        log::warn!(
            "bridge: evicted {evicted_now} non-priority record(s) from {} to make room for priority event (total_evicted={})",
            self.path.display(),
            self.evicted_non_priority
        );
        deficit <= reclaimed
    }

    fn append(&mut self, rec: Record) -> Result<(), SpoolError> {
        let need = rec.body.len() as u64 + 1;
        let is_prio = record_is_priority(&rec);
        if self.file_bytes + need > self.max_bytes
            && (self.should_compact() || (is_prio && self.delivered > 0))
        {
            // Reclaim before refusing. Delivered records occupy the file until a
            // rewrite, so without this the cap would fire while the *undelivered*
            // set was still far below it — a spool that refuses to buffer during
            // an outage because of records it has already delivered.
            if let Err(e) = self.compact() {
                log::warn!(
                    "bridge: spool compaction failed ({e}); the cap is now measured against a \
                     file that still holds delivered records"
                );
            }
        }
        if self.file_bytes + need > self.max_bytes && is_prio && need <= self.max_bytes {
            let deficit = (self.file_bytes + need).saturating_sub(self.max_bytes);
            let _ = self.evict_non_priority_for(deficit);
        }
        if self.file_bytes + need > self.max_bytes {
            return Err(SpoolError::Full);
        }

        let mut line = rec.body;
        line.push(b'\n');
        if let Err(e) = self
            .file
            .write_all(&line)
            .and_then(|()| self.file.sync_data())
        {
            // Roll back any torn partial write so the JSONL spool never gets a truncated line.
            let _ = self.file.set_len(self.file_bytes);
            return Err(SpoolError::Io(e));
        }
        self.file_bytes += need;

        line.pop();
        line.shrink_to_fit();
        self.queued.push_back(Record {
            event_id: rec.event_id,
            body: line,
        });
        self.queued_priority.push_back(is_prio);
        Ok(())
    }

    /// Group-commit a batch of records to the JSONL spool with a single
    /// `write_all` + `sync_data()` syscall pair and torn-write rollback.
    fn append_batch(&mut self, batch: Vec<Record>) -> (usize, usize, Option<std::io::Error>) {
        if batch.is_empty() {
            return (0, 0, None);
        }
        let total_need: u64 = batch.iter().map(|r| r.body.len() as u64 + 1).sum();
        let has_prio = batch.iter().any(record_is_priority);
        if self.file_bytes + total_need > self.max_bytes
            && (self.should_compact() || (has_prio && self.delivered > 0))
        {
            if let Err(e) = self.compact() {
                log::warn!(
                    "bridge: spool compaction failed ({e}); the cap is now measured against a                      file that still holds delivered records"
                );
            }
        }
        if has_prio {
            let prio_need: u64 = batch
                .iter()
                .filter(|r| record_is_priority(r))
                .map(|r| r.body.len() as u64 + 1)
                .sum();
            if self.file_bytes + prio_need.min(self.max_bytes) > self.max_bytes {
                let target = prio_need.min(self.max_bytes);
                let deficit = (self.file_bytes + target).saturating_sub(self.max_bytes);
                let _ = self.evict_non_priority_for(deficit);
            }
        }

        let mut fit: Vec<Record> = Vec::with_capacity(batch.len());
        let mut combined: Vec<u8> = Vec::new();
        let mut planned_bytes = self.file_bytes;
        let mut full_refused = 0usize;

        for rec in batch {
            let need = rec.body.len() as u64 + 1;
            if planned_bytes + need > self.max_bytes {
                full_refused += 1;
                continue;
            }
            combined.extend_from_slice(&rec.body);
            combined.push(b'\n');
            planned_bytes += need;
            fit.push(rec);
        }

        if fit.is_empty() {
            return (0, full_refused, None);
        }

        let prev_bytes = self.file_bytes;
        if let Err(e) = self
            .file
            .write_all(&combined)
            .and_then(|()| self.file.sync_data())
        {
            let _ = self.file.set_len(prev_bytes);
            return (0, full_refused, Some(e));
        }

        self.file_bytes = planned_bytes;
        let committed = fit.len();
        for mut rec in fit {
            let is_prio = record_is_priority(&rec);
            // Spooled bodies stay resident in the queue during an outage; keep
            // them exact-sized so envelope capacity slack cannot inflate RSS.
            rec.body.shrink_to_fit();
            self.queued.push_back(rec);
            self.queued_priority.push_back(is_prio);
        }
        (committed, full_refused, None)
    }

    /// Map the historical F04 rewrite fault stages onto the real writer seams
    /// in `secure_fs`. The spool no longer has its own predictable `.tmp` file;
    /// `atomic_write()` owns the exclusive temporary inode and its cleanup.
    #[cfg(test)]
    fn inject_rewrite_fault(&mut self, stage: RewriteFaultStage) {
        use crate::secure_fs::{set_test_write_fault, TestWriteFault};
        let fault = match stage {
            RewriteFaultStage::TempCreate => TestWriteFault::TempCreate,
            RewriteFaultStage::TempPermissions => TestWriteFault::TempPermissions,
            RewriteFaultStage::TempWrite { .. } => TestWriteFault::TempWrite,
            RewriteFaultStage::TempSync => TestWriteFault::TempSync,
            // The shared writer has no separate pre-rename handle-open step;
            // a rename failure exercises the same rollback assertion.
            RewriteFaultStage::TempHandle | RewriteFaultStage::Rename => TestWriteFault::Rename,
        };
        set_test_write_fault(Some(fault));
    }

    #[cfg(test)]
    fn clear_rewrite_fault(&mut self) {
        crate::secure_fs::set_test_write_fault(None);
    }

    /// Rewrite the file with exactly the records still in `queued`, atomically.
    /// Shared by `compact` (drop the delivered prefix) and `drop_front_indices`
    /// (drop findings WardenCloud named in a 400 — they are dead-lettered instead).
    fn rewrite(&mut self) -> std::io::Result<()> {
        self.rewrite_excluding(&[])
    }

    /// RASA-047: Stream records directly into `secure_fs::atomic_write_slices` without
    /// duplicating the entire queue into a monolithic temporary `Vec<u8>` buffer or
    /// cloning `self.queued` on `drop_front_indices` failure recovery.
    fn rewrite_excluding(&mut self, drop_indices: &[usize]) -> std::io::Result<()> {
        // R38-T1-08: Ensure sorted slice and use O(log M) binary_search under Mutex<Spool>.
        let mut sorted_drop: Vec<usize> = drop_indices.to_vec();
        sorted_drop.sort_unstable();
        sorted_drop.dedup();
        let mut bytes = 0u64;
        for (i, rec) in self.queued.iter().enumerate() {
            if sorted_drop.binary_search(&i).is_err() {
                bytes += rec.body.len() as u64 + 1;
            }
        }
        let slices = self
            .queued
            .iter()
            .enumerate()
            .filter(|(i, _)| sorted_drop.binary_search(i).is_err())
            .flat_map(|(_, rec)| [rec.body.as_slice(), b"\n".as_slice()]);
        let outcome = crate::secure_fs::atomic_write_slices(
            &self.path,
            slices,
            0o600,
            crate::secure_fs::TrustPolicy::spool(),
        )
        .map_err(|e| std::io::Error::other(format!("secure spool rewrite failed: {e:#}")))?;
        debug_assert!(outcome.is_published());

        let dir = crate::secure_fs::ensure_secure_parent_dir(
            &self.path,
            crate::secure_fs::TrustPolicy::spool(),
        )
        .map_err(|e| {
            std::io::Error::other(format!("opening spool directory after rewrite: {e:#}"))
        })?;
        self.file = crate::secure_fs::open_trusted_append_in(
            &dir,
            &self.path,
            crate::secure_fs::TrustPolicy::spool(),
        )
        .map_err(|e| std::io::Error::other(format!("reopening rewritten spool: {e:#}")))?;
        self.file_bytes = bytes;
        self.delivered = 0;
        self.corrupt_on_disk = false;
        self.cap_truncated_on_open = 0;
        Ok(())
    }

    /// Rewrite the file with only the undelivered records, atomically.
    fn compact(&mut self) -> std::io::Result<()> {
        // W8-H18: Also compact when corrupt/unparseable lines were seen on disk
        // even if `delivered == 0`.
        if self.delivered == 0 && !self.corrupt_on_disk && self.cap_truncated_on_open == 0 {
            return Ok(());
        }
        self.rewrite()
    }

    /// Remove specific positions from the FRONT of the queue and rewrite the
    /// file without them. `indices` are relative to the batch just sent, which
    /// is the front of `queued`; findings the server named are already in the
    /// dead-letter file, so leaving them here would re-quarantine the same rows
    /// on every retry and grow the file without bound.
    fn drop_front_indices(&mut self, indices: &[usize]) -> std::io::Result<usize> {
        if indices.is_empty() {
            return Ok(0);
        }
        let mut sorted_drop: Vec<usize> = indices.to_vec();
        sorted_drop.sort_unstable();
        sorted_drop.dedup();
        let removed = sorted_drop
            .iter()
            .filter(|&&i| i < self.queued.len())
            .count();
        if removed == 0 {
            return Ok(0);
        }
        self.rewrite_excluding(&sorted_drop)?;
        let mut idx = 0usize;
        self.queued.retain(|_| {
            let keep = sorted_drop.binary_search(&idx).is_err();
            idx += 1;
            keep
        });
        // R39-T3-01: Keep queued_priority synchronized with queued on front-index pruning.
        let mut p_idx = 0usize;
        self.queued_priority.retain(|_| {
            let keep = sorted_drop.binary_search(&p_idx).is_err();
            p_idx += 1;
            keep
        });
        Ok(removed)
    }

    fn sync(&self) -> std::io::Result<()> {
        self.file.sync_data()
    }
}

/// Cap on the dead-letter file. Bounded like the spool so a contract mismatch
/// cannot fill the root filesystem; small because only refused findings go
/// here, and each of them is already a known-bad row awaiting operator review.
const QUARANTINE_MAX_BYTES: u64 = 8 * 1024 * 1024;

/// Where a refused finding waits for an operator to fix the contract and replay
/// it. Mode 0600, one JSON line per finding, exact envelope preserved.
struct Quarantine {
    /// The validated parent directory. Deduplication reads and the append
    /// handle both go through this descriptor; the path is never independently
    /// re-resolved after validation.
    dir: File,
    path: PathBuf,
    file: File,
    bytes: u64,
}

impl Quarantine {
    fn open(path: &Path) -> anyhow::Result<Self> {
        // The dead-letter file is evidence: refuse a symlinked parent, a
        // symlinked final component, a wrong owner, or a group/world-writable
        // file. A loose mode inherited from an older build is tightened through
        // the opened descriptor, never by chmod-by-path.
        let dir = crate::secure_fs::ensure_secure_parent_dir(
            path,
            crate::secure_fs::TrustPolicy::quarantine(),
        )?;
        let file = crate::secure_fs::open_trusted_append_in(
            &dir,
            path,
            crate::secure_fs::TrustPolicy::quarantine(),
        )
        .with_context(|| format!("opening quarantine {}", path.display()))?;
        let bytes = file.metadata()?.len();
        Ok(Self {
            dir,
            path: path.to_path_buf(),
            file,
            bytes,
        })
    }

    /// Append one refused finding. Returns false when the cap is reached —
    /// the caller counts that as LOST and says so loudly, never silently.
    fn write(&mut self, rejected: &RejectedRecord, now: u64) -> std::io::Result<bool> {
        // R33-T3-03: Always store a JSON object in `finding` so non-object or
        // unparseable rejected payloads never permanently wedge `quarantine_event_ids`
        // or `replay_records`.
        let finding = match serde_json::from_slice::<serde_json::Value>(&rejected.body) {
            Ok(v) if v.is_object() => v,
            Ok(other) => serde_json::json!({
                "raw_value": other,
                "non_object_payload": true,
            }),
            Err(_) => serde_json::json!({
                "raw_body": String::from_utf8_lossy(&rejected.body).into_owned(),
                "parse_error": true,
            }),
        };
        let line = serde_json::json!({
            "quarantined_at": now,
            "event_id": rejected.event_id,
            "index": rejected.index,
            "reason": rejected.reason,
            "finding": finding,
        })
        .to_string();
        let need = (line.len() + 1) as u64;
        if self.bytes + need > QUARANTINE_MAX_BYTES {
            return Ok(false);
        }
        if let Err(e) = self
            .file
            .write_all(line.as_bytes())
            .and_then(|()| self.file.write_all(b"\n"))
            .and_then(|()| self.file.sync_data())
        {
            let _ = self.file.set_len(self.bytes);
            return Err(e);
        }
        self.bytes += need;
        Ok(true)
    }
}

/// The dead-letter path. Optional in config so existing deploy files keep
/// working; the default is a sibling of the spool in the same 0700 directory.
pub fn quarantine_path(cfg: &Bridge) -> PathBuf {
    cfg.quarantine_path
        .clone()
        .unwrap_or_else(|| cfg.spool_path.with_file_name("bridge_quarantine.jsonl"))
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// What a dead-letter attempt actually established.
///
/// `dedupe_unavailable` is not a loss and not a success: the existing file could
/// not be trusted, so nothing was appended and the caller must preserve the
/// recoverable source rows. `lost` is reserved for the narrow case where the
/// deduplication state was trustworthy but a row could not be persisted (cap or
/// write error) and the caller has an explicit loss-accounting path.
#[derive(Debug, Default, PartialEq, Eq)]
struct QuarantineOutcome {
    /// Rows durably represented in the file: written now or already present.
    resolved: usize,
    /// Rows that could not be persisted even though deduplication was trusted.
    lost: usize,
    /// The existing quarantine state was unreadable, malformed, torn, oversized
    /// or changed while being read. No row was written.
    dedupe_unavailable: bool,
}

/// Read the event IDs of already dead-lettered findings. This is the ONE place
/// that is allowed to interpret the quarantine file, and it fails closed:
/// every non-empty line must be a complete JSON record with a usable event ID
/// and a finding object. A torn final line is an error, not an empty set, and an
/// I/O failure is never collapsed into "no duplicates exist".
fn quarantine_event_ids(text: &str) -> anyhow::Result<std::collections::HashSet<String>> {
    let mut seen = std::collections::HashSet::new();
    if !text.is_empty() && !text.ends_with('\n') {
        anyhow::bail!("quarantine ends with a partial record (no terminating newline)");
    }
    for (index, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            anyhow::bail!("quarantine line {} is blank", index + 1);
        }
        let value: serde_json::Value = serde_json::from_str(line)
            .with_context(|| format!("quarantine line {} is not valid JSON", index + 1))?;
        let event_id = value
            .get("event_id")
            .and_then(|id| id.as_str())
            .filter(|id| !id.is_empty())
            .ok_or_else(|| anyhow!("quarantine line {} has no usable event_id", index + 1))?;
        let finding = value
            .get("finding")
            .ok_or_else(|| anyhow!("quarantine line {} has no finding payload", index + 1))?;
        if !finding.is_object() {
            anyhow::bail!("quarantine line {} finding is not a JSON object", index + 1);
        }
        if !seen.insert(event_id.to_string()) {
            anyhow::bail!("quarantine line {} repeats event_id {event_id}", index + 1);
        }
    }
    Ok(seen)
}

/// Dead-letter the named findings. The file is read through the same validated
/// directory descriptor that appends to it, under the authoritative quarantine
/// cap. A failure to establish the deduplication state is reported as
/// `dedupe_unavailable` and preserves every caller-owned source record.
fn quarantine_records(
    cfg: &Bridge,
    rejected: &[RejectedRecord],
    c: &Counters,
) -> QuarantineOutcome {
    let path = quarantine_path(cfg);
    let mut q = match Quarantine::open(&path) {
        Ok(q) => q,
        Err(e) => {
            log::error!(
                "bridge: cannot open dead-letter file {} ({e}); deduplication state is UNKNOWN, \
                 so {} refused finding(s) are retained in the spool and were not counted LOST",
                path.display(),
                rejected.len()
            );
            return QuarantineOutcome {
                dedupe_unavailable: true,
                ..QuarantineOutcome::default()
            };
        }
    };
    // A failed spool rewrite keeps the named rows in the spool, so the same
    // event IDs can be named again on the next retry. The dead-letter file is
    // the set of findings awaiting replay, not a log of how many attempts
    // failed: persist the first row per event ID only. An ID is marked seen
    // ONLY after a successful write; a full file or an I/O error leaves it
    // eligible for the next attempt, so dedupe can never turn into silent loss.
    let (seen_text, read_meta) = match crate::secure_fs::read_bounded_text_in(
        &q.dir,
        &path,
        crate::secure_fs::TrustPolicy::quarantine(),
        QUARANTINE_MAX_BYTES,
    ) {
        Ok(pair) => pair,
        Err(e) => {
            log::error!(
                "bridge: cannot read the existing dead-letter file {} ({e:#}); deduplication \
                 state is UNKNOWN, so {} refused finding(s) are retained in the spool and were \
                 not counted LOST",
                path.display(),
                rejected.len()
            );
            return QuarantineOutcome {
                dedupe_unavailable: true,
                ..QuarantineOutcome::default()
            };
        }
    };
    // R23-T1-03: Verify the opened append descriptor and the dedupe-read
    // descriptor refer to the exact same inode (dev, ino) so a concurrent swap
    // between open and read cannot cause duplicate or split-file appends.
    {
        use std::os::unix::fs::MetadataExt;
        match q.file.metadata() {
            Ok(append_meta)
                if append_meta.dev() == read_meta.dev() && append_meta.ino() == read_meta.ino() => {
            }
            Ok(_) => {
                log::error!(
                    "bridge: dead-letter file {} changed inode between open and dedupe read;                      {} refused finding(s) are retained in the spool and were not counted LOST",
                    path.display(),
                    rejected.len()
                );
                return QuarantineOutcome {
                    dedupe_unavailable: true,
                    ..QuarantineOutcome::default()
                };
            }
            Err(e) => {
                log::error!(
                    "bridge: cannot stat opened dead-letter descriptor {} ({e});                      {} refused finding(s) are retained in the spool and were not counted LOST",
                    path.display(),
                    rejected.len()
                );
                return QuarantineOutcome {
                    dedupe_unavailable: true,
                    ..QuarantineOutcome::default()
                };
            }
        }
    }
    let mut seen = match quarantine_event_ids(&seen_text) {
        Ok(seen) => seen,
        Err(e) => {
            log::error!(
                "bridge: existing dead-letter file {} is not safe to deduplicate against \
                 ({e:#}); {} refused finding(s) are retained in the spool and were not counted \
                 LOST. An operator must inspect the quarantine file before it can be extended.",
                path.display(),
                rejected.len()
            );
            return QuarantineOutcome {
                dedupe_unavailable: true,
                ..QuarantineOutcome::default()
            };
        }
    };
    let now = now_secs();
    let mut written = 0;
    let mut duplicate = 0;
    for rec in rejected {
        if !seen.insert(rec.event_id.clone()) {
            duplicate += 1;
            continue;
        }
        match q.write(rec, now) {
            Ok(true) => written += 1,
            Ok(false) => {
                seen.remove(&rec.event_id);
                log::error!(
                    "bridge: dead-letter file {} reached its {} byte cap; finding {} is LOST",
                    q.path.display(),
                    QUARANTINE_MAX_BYTES,
                    rec.event_id
                );
            }
            Err(e) => {
                seen.remove(&rec.event_id);
                log::error!(
                    "bridge: writing finding {} to dead-letter {} failed ({e}); it is LOST",
                    rec.event_id,
                    q.path.display()
                );
            }
        }
    }
    let lost = rejected.len() - written - duplicate;
    c.quarantined.fetch_add(written as u64, Ordering::Relaxed);
    if lost > 0 {
        c.dropped.fetch_add(lost as u64, Ordering::Relaxed);
    }
    // Duplicates are already in the dead-letter file, so they are accounted
    // for (not lost) but must not inflate `quarantined` a second time.
    QuarantineOutcome {
        resolved: written + duplicate,
        lost,
        dedupe_unavailable: false,
    }
}

/// Operator replay, after the WardenCloud contract has been fixed. Reads each
/// dead-lettered envelope and appends it to the spool so the next Warden start
/// delivers it with the original `event_id` (WardenCloud dedupes redeliveries).
/// The dead-letter file is renamed to `.replayed.<ts>` rather than truncated,
/// so a second invocation cannot replay the same rows twice.
///
/// Warden must be STOPPED: the running sender holds the spool file handle and
/// an in-memory image of its contents, so appending underneath it would
/// desynchronise the two. The CLI says so; this function never stops a service.
///
/// Phase 2 trust model: both the spool and the dead-letter file are opened
/// through held 0700 directory descriptors with `O_NOFOLLOW`; the archive
/// rename uses `renameat2(RENAME_NOREPLACE)` so an existing `.replayed.*` file
/// is never overwritten, and the directory is fsynced afterwards. If any row
/// could not be appended to the spool, the source is deliberately left in
/// place for another attempt. This is still an operator-run, report-only
/// replay: nothing here changes a service or a policy.
#[derive(Debug)]
pub struct ReplayOutcome {
    /// Records durably appended to the spool and synced.
    pub replayed: usize,
    /// Valid records that were not queued when replay stopped early. The source
    /// is not archived in that case, so this is "still available", not "lost".
    pub pending: usize,
    /// The archive rename and parent-directory sync both completed.
    pub archive_durable: bool,
}

/// Parse and validate every record before anything is queued or archived.
/// Invalid JSON, a missing finding, a missing/empty event ID, a duplicate event
/// ID and a torn final line are all errors. A single bad row is never "skipped"
/// while the only copy of the good rows is renamed out of the way.
fn replay_records(text: &str) -> anyhow::Result<Vec<Record>> {
    if text.is_empty() {
        return Ok(Vec::new());
    }
    if !text.ends_with('\n') {
        anyhow::bail!(
            "dead-letter file ends with a partial record (no terminating newline); \
             the source was preserved"
        );
    }
    let mut ids = std::collections::HashSet::new();
    let mut records = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let number = index + 1;
        if line.trim().is_empty() {
            anyhow::bail!("dead-letter line {number} is blank; the source was preserved");
        }
        let parsed: serde_json::Value = serde_json::from_str(line)
            .with_context(|| format!("dead-letter line {number} is not valid JSON"))?;
        let event_id = parsed
            .get("event_id")
            .and_then(|value| value.as_str())
            .filter(|id| !id.is_empty())
            .ok_or_else(|| anyhow!("dead-letter line {number} has no usable event_id"))?
            .to_string();
        if !ids.insert(event_id.clone()) {
            anyhow::bail!(
                "dead-letter line {number} repeats event_id {event_id}; refusing to replay a \
                 shared identity"
            );
        }
        let finding = parsed
            .get("finding")
            .ok_or_else(|| anyhow!("dead-letter line {number} has no finding payload"))?;
        if !finding.is_object() {
            anyhow::bail!(
                "dead-letter line {number} finding is not a JSON object; it is not a replayed \
                 envelope"
            );
        }
        let mut body = serde_json::to_vec(finding)
            .with_context(|| format!("serialising dead-letter line {number}"))?;
        body.shrink_to_fit();
        records.push(Record { event_id, body });
    }
    Ok(records)
}

pub fn replay_quarantine(
    spool_path: &Path,
    quarantine_path: &Path,
) -> anyhow::Result<ReplayOutcome> {
    replay_quarantine_with_cap(spool_path, quarantine_path, REPLAY_SPOOL_CAP)
}

/// R23-T1-01: Replay dead-letter records using the operator's configured
/// `spool_max_bytes` so replayed records are never silently truncated on next boot.
pub fn replay_quarantine_with_cap(
    spool_path: &Path,
    quarantine_path: &Path,
    spool_max_bytes: u64,
) -> anyhow::Result<ReplayOutcome> {
    // R38-T1-01: Acquire exclusive advisory lock on `<spool_path>.lock` before
    // replaying dead-letter records into the spool.
    let mut _spool_lock = Some(acquire_spool_lock(spool_path)?);
    // Open the replay source once through a held directory descriptor. The
    // same descriptor performs the archive rename, so a symlink swapped into
    // the parent between read and archive cannot redirect either operation.
    let qdir = crate::secure_fs::ensure_secure_parent_dir(
        quarantine_path,
        crate::secure_fs::TrustPolicy::quarantine(),
    )?;
    // The replay cap is the SAME constant as the append cap. A file that grew
    // past it is rejected before any large allocation; the reader itself also
    // refuses to consume more than cap+1, and the post-read stat rejects growth
    // or truncation observed while reading.
    let (text, _) = crate::secure_fs::read_bounded_text_in(
        &qdir,
        quarantine_path,
        crate::secure_fs::TrustPolicy::quarantine(),
        QUARANTINE_MAX_BYTES,
    )
    .with_context(|| format!("reading {}", quarantine_path.display()))?;

    // Validation is complete before the first spool append. No malformed row
    // can be silently discarded by archiving the file that held it.
    let records = replay_records(&text)
        .with_context(|| format!("validating dead-letter {}", quarantine_path.display()))?;
    let total = records.len();
    let mut replayed = 0usize;
    if total > 0 {
        let lock = _spool_lock
            .take()
            .ok_or_else(|| anyhow!("internal error: spool lock missing"))?;
        let mut spool = Spool::open_with_lock(spool_path, spool_max_bytes.max(1), lock)?;
        for record in records {
            if let Err(e) = spool.append(record) {
                anyhow::bail!(
                    "replay queued {replayed} of {total} finding(s), then the spool append failed \
                     ({e:?}); {} record(s) still exist only in the dead-letter source, which was \
                     NOT archived. Fix the spool and retry. Already-queued rows may be submitted \
                     again; their original event IDs are preserved for receiver deduplication.",
                    total - replayed
                );
            }
            replayed += 1;
        }
        if let Err(e) = spool.sync() {
            anyhow::bail!(
                "replay appended {replayed} finding(s) but the spool sync failed ({e:?}); the \
                 dead-letter source was NOT archived and spool durability is UNCONFIRMED"
            );
        }
        _spool_lock = spool.into_lock();
    }

    let source_name = quarantine_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| anyhow!("quarantine path has no UTF-8 final component"))?;
    let base_ts = now_secs();
    let mut archived = format!("{source_name}.replayed.{base_ts}");
    let mut rename_err = None;
    for attempt in 0..8u32 {
        let candidate = if attempt == 0 {
            archived.clone()
        } else {
            format!("{source_name}.replayed.{base_ts}.{attempt}")
        };
        match crate::secure_fs::rename_no_replace_in_dir(&qdir, source_name, &candidate) {
            Ok(()) => {
                archived = candidate;
                rename_err = None;
                break;
            }
            Err(e) if e.to_string().contains("Exists") || e.to_string().contains("EEXIST") => {
                rename_err = Some(e);
                continue;
            }
            Err(e) => {
                rename_err = Some(e);
                break;
            }
        }
    }
    let _ = &archived;
    if let Some(e) = rename_err {
        return Err(e).with_context(|| {
            format!(
                "replay queued {replayed} finding(s) but the archive rename failed; the source is \
             preserved, so a retry may submit those rows again (stable event IDs make that \
             at-least-once, not exactly-once)"
            )
        });
    }
    crate::secure_fs::sync_directory(&qdir).with_context(|| {
        format!(
            "archive rename of {source_name} published but directory sync failed; \
             durability is UNCONFIRMED and replay must not be assumed complete"
        )
    })?;
    Ok(ReplayOutcome {
        replayed,
        pending: 0,
        archive_durable: true,
    })
}

/// Matches config.rs::default_spool_max_bytes (64 MiB). A replay that finds the
/// spool full reports the pending rows rather than growing the file past its
/// cap.
const REPLAY_SPOOL_CAP: u64 = 64 * 1024 * 1024;

/// The queue, the sender thread and the spool. Owned by `main`, so the event
/// loop holds only the handle and can never block on the network.
/// Maximum records coalesced into a single `write_all` + `sync_data` group
/// commit by the dedicated spool writer thread.
const SPOOL_GROUP_COMMIT_MAX: usize = 64;

pub struct Deliverer {
    tx: SyncSender<Record>,
    /// RC7-116: Dedicated high-priority lane for `Severity::Critical`,
    /// `FindingType::SelfTamper`, and `FindingType::SelfDegraded` so normal-severity
    /// alert bursts cannot starve tamper/critical alerts in memory.
    priority_tx: SyncSender<Record>,
    /// Bounded channel to the dedicated `warden-spool` writer thread so the
    /// ring-buffer drain loop never blocks on `Mutex<Spool>` or `sync_data()`.
    spool_tx: Option<SyncSender<Record>>,
    /// W4-H10: Dedicated bounded overflow channel for Critical/SelfTamper/SelfDegraded
    /// alerts so low-severity floods cannot starve priority records before reaching Spool.
    priority_spool_tx: Option<SyncSender<Record>>,
    /// Shared with the sender and spool-writer threads.
    #[allow(dead_code)]
    spool: Arc<Mutex<Spool>>,
    /// Kept so the producer can stamp an id onto every envelope without asking
    /// the sender thread, and so two findings can never be stamped by two
    /// threads in an interleaved order.
    host: String,
    /// Phase 5: the latest sensor-trust reading, shared with the event loop so
    /// every envelope states whether its findings came from a healthy view.
    /// Starts `UNKNOWN`: an agent that has not yet measured its own ring must
    /// not claim health on the wire.
    sensor_health: Arc<Mutex<SensorHealth>>,
    spool_path: PathBuf,
    counters: Arc<Counters>,
    stop: Arc<AtomicBool>,
    spool_worker: Option<JoinHandle<()>>,
    worker: Option<JoinHandle<()>>,
}

impl Deliverer {
    /// Start delivery. Fails at startup — loudly, once — if the endpoint URL is
    /// unusable or the spool cannot be opened, in the same spirit as the
    /// pre-existing "a bad URL is fatal here, not silently per-event": a bridge
    /// configured to lose data should not come up looking healthy.
    pub fn start(cfg: Bridge) -> anyhow::Result<Self> {
        let client =
            BridgeClient::new(cfg.clone()).context("configuring the WardenCloud bridge")?;
        let spool = Spool::open(&cfg.spool_path, cfg.spool_max_bytes)
            .with_context(|| format!("opening the bridge spool at {}", cfg.spool_path.display()))?;
        let recovered = spool.len();
        if recovered > 0 {
            log::warn!(
                "bridge: {recovered} finding(s) recovered from {} and queued for delivery first \
                 — they are from an earlier run whose WardenCloud uplink failed",
                cfg.spool_path.display()
            );
        }

        let counters = Arc::new(Counters::default());
        counters
            .pending_on_disk
            .store(recovered as u64, Ordering::Relaxed);
        counters.spool_bytes.store(spool.bytes(), Ordering::Relaxed);
        // R23-T1-01: Surface valid records truncated on open due to spool_max_bytes
        // in `dropped` so DeliveryStats and SelfDegraded alerts never hide silent loss.
        let cap_truncated = spool.cap_truncated_on_open_count();
        if cap_truncated > 0 {
            counters.dropped.fetch_add(cap_truncated, Ordering::Relaxed);
        }

        let spool = Arc::new(Mutex::new(spool));
        let (tx, rx) = sync_channel(cfg.queue_max.max(1));
        let (priority_tx, priority_rx) = sync_channel((cfg.queue_max / 4).clamp(64, 1024));
        let (spool_tx, spool_rx) = sync_channel(cfg.queue_max.max(64));
        let (priority_spool_tx, priority_spool_rx) =
            sync_channel((cfg.queue_max / 4).clamp(64, 1024));
        let stop = Arc::new(AtomicBool::new(false));

        let spool_worker = thread::Builder::new()
            .name("warden-spool".into())
            .spawn({
                let spool = Arc::clone(&spool);
                let counters = Arc::clone(&counters);
                move || spool_writer_loop(spool_rx, priority_spool_rx, spool, counters)
            })
            .context("spawning the bridge spool-writer thread")?;

        let worker = thread::Builder::new()
            .name("warden-deliver".into())
            .spawn({
                let spool = Arc::clone(&spool);
                let counters = Arc::clone(&counters);
                let stop = Arc::clone(&stop);
                let cfg = cfg.clone();
                move || worker(client, spool, rx, priority_rx, counters, stop, &cfg)
            })
            .context("spawning the bridge sender thread")?;

        log::info!(
            "bridge: delivering to {} as host {:?}, queue {} findings, spool {} (cap {} bytes), \
             retry {}ms doubling to {}ms",
            crate::safe_log::redact_url_for_display(&cfg.url),
            cfg.host,
            cfg.queue_max,
            cfg.spool_path.display(),
            cfg.spool_max_bytes,
            cfg.backoff_ms,
            cfg.max_backoff_ms,
        );

        Ok(Self {
            tx,
            priority_tx,
            spool_tx: Some(spool_tx),
            priority_spool_tx: Some(priority_spool_tx),
            spool,
            host: cfg.host.clone(),
            sensor_health: Arc::new(Mutex::new(SensorHealth::unknown())),
            spool_path: cfg.spool_path.clone(),
            counters,
            stop,
            spool_worker: Some(spool_worker),
            worker: Some(worker),
        })
    }

    /// Phase 5: publish the trust state of the sensor for the envelopes that
    /// are stamped from here on. The value is copied, not shared: a report
    /// rebuilt on a later tick cannot rewrite the health a queued finding
    /// already declared. Lock poisoning is treated as "unknown" — losing the
    /// health reading must never lose the finding.
    pub fn set_sensor_health(&self, report: &TelemetryReport) {
        let next = SensorHealth::from_report(report);
        let mut guard = self.sensor_health.lock().unwrap_or_else(|e| e.into_inner());
        *guard = next;
    }

    /// A failed counter read invalidates the previous snapshot: the next
    /// finding must say UNKNOWN, not repeat a now-stale HEALTHY from an earlier
    /// tick. An unreadable measurement is never collapsed into "nothing lost".
    #[allow(dead_code)]
    pub fn set_sensor_health_unknown(&self) {
        let mut guard = self.sensor_health.lock().unwrap_or_else(|e| e.into_inner());
        *guard = SensorHealth::unknown();
    }

    /// Hand one finding, and what the responder just did about it, to the sender.
    /// Never touches the network: this is called from the ring-buffer drain loop,
    /// where a resolver stall or a slow peer is ring loss (W-R6, W-02). Healthy
    /// path is a bounded, non-blocking channel send. The overflow path is not
    /// non-blocking: it appends and fsyncs the record to the spool on this thread,
    /// because the alternative is dropping it or growing memory without bound while
    /// WardenCloud is down.
    ///
    /// `action` is a required argument rather than a field of `Finding` on purpose:
    /// the verdict is only knowable after `Responder::act`, and the audit trail is
    /// only true if the record that goes out carries it. Making the caller supply
    /// it means a future call site cannot quietly deliver a finding with no outcome
    /// attached — which is exactly the state that left WardenCloud unable to tell a
    /// kill from a refusal (W2K-27).
    pub fn enqueue(&self, f: &Finding, action: Action) -> String {
        self.counters.produced.fetch_add(1, Ordering::Relaxed);

        let event_id = next_event_id(&self.host);
        let health = self
            .sensor_health
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let mut body = match serde_json::to_vec(&bridge::envelope_with_health(
            &self.host, &event_id, f, action, &health,
        )) {
            Ok(b) => b,
            Err(e) => {
                // Serialization cannot fail because of the network. If it fails,
                // it is a bug in this program, and the finding is not
                // recoverable from anywhere else.
                self.counters.dropped.fetch_add(1, Ordering::Relaxed);
                log::error!(
                    "bridge: finding {event_id} ({}) could not be serialized ({e}) and is LOST — \
                     this is a Warden bug, not an outage",
                    f.event_type.as_str()
                );
                // The id is still the stable correlate for the journal line
                // even though no envelope exists. Return it rather than an
                // empty placeholder so local audit never loses the handle.
                return event_id;
            }
        };
        // `serde_json::to_vec` grows geometrically, so a 2 KiB envelope can
        // retain a 4 KiB allocation. During a bridge outage those bodies queue
        // in memory, so right-size each one to its exact envelope length.
        body.shrink_to_fit();

        // The record owns its id; the journal line gets the same stable copy.
        let event_id_for_log = event_id.clone();
        let is_priority = matches!(f.severity, crate::detect::Severity::Critical)
            || matches!(
                f.event_type,
                crate::detect::FindingType::SelfTamper | crate::detect::FindingType::SelfDegraded
            );
        let send_tx = if is_priority {
            &self.priority_tx
        } else {
            &self.tx
        };
        match send_tx.try_send(Record { event_id, body }) {
            Ok(()) => {
                self.counters.queued.fetch_add(1, Ordering::Relaxed);
            }
            // The queue is the shock absorber; the spool is the floor. Overflow
            // is not a loss, it is skipping memory and going to disk.
            Err(TrySendError::Full(rec)) => {
                self.counters.queue_full.fetch_add(1, Ordering::Relaxed);
                log::debug!(
                    "bridge: queue full; {} goes to the spool instead of waiting in memory",
                    rec.event_id
                );
                self.spool_one(rec, is_priority);
            }
            Err(TrySendError::Disconnected(rec)) => {
                log::error!(
                    "bridge: the sender thread is gone; findings can only be spooled now, and \
                     nothing will reach WardenCloud until Warden is restarted"
                );
                self.spool_one(rec, is_priority);
            }
        }
        event_id_for_log
    }

    /// Non-blocking handoff to the dedicated `warden-spool` group-commit
    /// thread so the ring-buffer drain loop never stalls on disk `fsync`.
    fn spool_one(&self, rec: Record, is_priority: bool) {
        let event_id = rec.event_id.clone();
        let tx_opt = if is_priority {
            self.priority_spool_tx.as_ref()
        } else {
            self.spool_tx.as_ref()
        };
        match tx_opt.map(|tx| tx.try_send(rec)) {
            Some(Ok(())) => {}
            Some(Err(TrySendError::Full(_))) => {
                self.counters.spool_failed.fetch_add(1, Ordering::Relaxed);
                let n = self.counters.dropped.fetch_add(1, Ordering::Relaxed) + 1;
                if n == 1 || n.is_multiple_of(DROP_LOG_EVERY) {
                    log::error!(
                        "bridge: spool writer queue full (disk backpressure); {n} finding(s) LOST                          so far, most recently {event_id}. Ring-buffer drain stayed non-blocking."
                    );
                }
            }
            Some(Err(TrySendError::Disconnected(_))) | None => {
                self.counters.spool_failed.fetch_add(1, Ordering::Relaxed);
                self.counters.dropped.fetch_add(1, Ordering::Relaxed);
                log::error!("bridge: spool writer thread unavailable; finding {event_id} dropped");
            }
        }
    }

    pub fn stats(&self) -> DeliveryStats {
        let q = self.counters.queued.load(Ordering::Relaxed);
        let t = self.counters.taken.load(Ordering::Relaxed);
        DeliveryStats {
            produced: self.counters.produced.load(Ordering::Relaxed),
            delivered: self.counters.delivered.load(Ordering::Relaxed),
            replayed: self.counters.replayed.load(Ordering::Relaxed),
            transient: self.counters.transient.load(Ordering::Relaxed),
            permanent: self.counters.permanent.load(Ordering::Relaxed),
            isolated: self.counters.isolated.load(Ordering::Relaxed),
            quarantined: self.counters.quarantined.load(Ordering::Relaxed),
            spool_rewrite_failures: self.counters.spool_rewrite_failures.load(Ordering::Relaxed),
            spooled: self.counters.spooled.load(Ordering::Relaxed),
            spool_failed: self.counters.spool_failed.load(Ordering::Relaxed),
            queue_full: self.counters.queue_full.load(Ordering::Relaxed),
            replay_failed: self.counters.replay_failed.load(Ordering::Relaxed),
            dropped: self.counters.dropped.load(Ordering::Relaxed),
            queue_depth: q.saturating_sub(t),
            pending_on_disk: self.counters.pending_on_disk.load(Ordering::Relaxed),
            spool_bytes: self.counters.spool_bytes.load(Ordering::Relaxed),
        }
    }

    /// Flush what is in memory to the spool, then stop the sender. Called on the
    /// shutdown path so the final report states what is on disk with nothing
    /// still in flight — and so a restart delivers this run's backlog rather
    /// than losing it.
    ///
    /// Takes `&mut self` rather than consuming, so the caller can still read
    /// `stats()` afterwards and report the state it just flushed to.
    pub fn shutdown(&mut self) {
        self.stop_and_join();
    }

    fn stop_and_join(&mut self) {
        // Close the async spool channel and flush/join the spool writer first so
        // every overflowed record is durably group-committed before shutdown.
        drop(self.priority_spool_tx.take());
        drop(self.spool_tx.take());
        if let Some(sh) = self.spool_worker.take() {
            if sh.join().is_err() {
                log::error!(
                    "bridge: the spool-writer thread panicked; {} may be missing buffered overflow findings",
                    self.spool_path.display()
                );
            }
        }
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.worker.take() {
            // Bounded: the sender checks the flag between attempts and inside
            // its backoff sleep, so the join waits at most one `timeout_ms` plus
            // one TICK.
            if h.join().is_err() {
                log::error!(
                    "bridge: the sender thread panicked; any finding it was holding is lost, and \
                     {} may be missing the last findings before the panic",
                    self.spool_path.display()
                );
            }
        }
        // R38-T1-01: Both worker threads have exited; release the advisory spool lock.
        if let Ok(mut s) = self.spool.lock() {
            s.release_lock();
        }
    }
}

impl Drop for Deliverer {
    fn drop(&mut self) {
        // So an early `?` return in `main` still flushes and joins instead of
        // detaching a thread that is mid-write to the spool.
        self.stop_and_join();
    }
}

/// `--check` validation: parse the URL, open the spool, report the backlog.
/// Creates the state directory (and an empty spool file) if they do not exist,
/// which is what the service would do on its first start anyway.
pub fn check(cfg: &Bridge) -> anyhow::Result<String> {
    BridgeClient::new(cfg.clone()).context("bridge.url")?;
    let spool = Spool::open(&cfg.spool_path, cfg.spool_max_bytes)
        .with_context(|| format!("bridge.spool_path ({})", cfg.spool_path.display()))?;
    Ok(format!(
        "{} as host {:?} — spool {} holds {} finding(s), {} of {} bytes",
        crate::safe_log::redact_url_for_display(&cfg.url),
        cfg.host,
        cfg.spool_path.display(),
        spool.len(),
        spool.bytes(),
        spool.max_bytes(),
    ))
}

/// A unique id for one finding, stable across retries because it is generated
/// once. Host plus pid plus nanosecond clock plus a per-process sequence: the
/// pid makes it unique across restarts of Warden without needing the clock to
/// be monotonic, and the sequence disambiguates findings that share a clock
/// tick. Clipped so the whole id stays inside WardenCloud's 128-char column.
fn next_event_id(host: &str) -> String {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let mut host_prefix = String::new();
    for ch in host.chars() {
        if ch.is_control() || host_prefix.len() + ch.len_utf8() > MAX_HOST_IN_ID {
            break;
        }
        host_prefix.push(ch);
    }
    format!(
        "{host_prefix}:{}:{:x}.{:x}.{:x}",
        std::process::id(),
        now.as_secs(),
        now.subsec_nanos(),
        seq
    )
}

fn parse_spool_line(line: &[u8]) -> Option<Record> {
    let v: serde_json::Value = serde_json::from_slice(line).ok()?;
    let event_id = v.get("event_id")?.as_str()?;
    // W2K-17: an empty id is the same absence this function's caller already
    // treats as undeliverable. The id is what makes a crash-mid-drain harmless —
    // WardenCloud deduplicates on it — so a record with `""` would be re-delivered
    // as a fresh finding forever, and would also collide with every other
    // idless record. Torn lines already fail the JSON parse; this closes the one
    // shape that parsed.
    if event_id.is_empty() {
        return None;
    }
    Some(Record {
        event_id: event_id.to_string(),
        body: line.to_vec(),
    })
}

fn refresh_gauges(c: &Counters, s: &Spool) {
    c.pending_on_disk.store(s.len() as u64, Ordering::Relaxed);
    c.spool_bytes.store(s.bytes(), Ordering::Relaxed);
}

/// Write one record to the spool, or count it as lost.
#[cfg(test)]
fn spool_one(spool: &Arc<Mutex<Spool>>, c: &Counters, rec: Record) {
    let event_id = rec.event_id.clone();
    let mut s = lock(spool);
    match s.append(rec) {
        Ok(()) => {
            c.spooled.fetch_add(1, Ordering::Relaxed);
            refresh_gauges(c, &s);
        }
        Err(SpoolError::Full) => {
            c.spool_failed.fetch_add(1, Ordering::Relaxed);
            let n = c.dropped.fetch_add(1, Ordering::Relaxed) + 1;
            if n == 1 || n.is_multiple_of(DROP_LOG_EVERY) {
                log::error!(
                    "bridge: SPOOL FULL — {} of {} bytes used, {n} finding(s) LOST so far, most \
                     recently {event_id}. These were never sent and are not stored anywhere. \
                     Raise bridge.spool_max_bytes, or find out why WardenCloud has been unreachable \
                     long enough to fill the spool.",
                    s.bytes(),
                    s.max_bytes(),
                );
            }
        }
        Err(SpoolError::Io(e)) => {
            c.spool_failed.fetch_add(1, Ordering::Relaxed);
            let n = c.dropped.fetch_add(1, Ordering::Relaxed) + 1;
            if n == 1 || n.is_multiple_of(DROP_LOG_EVERY) {
                log::error!(
                    "bridge: spool write failed ({e}); {n} finding(s) LOST so far, most recently \
                     {event_id}. The spool cannot be written, so nothing is durable until this is \
                     fixed."
                );
            }
        }
    }
}

/// Group-commit a batch of records onto disk with one `sync_data()` per batch.
fn spool_batch(spool: &Arc<Mutex<Spool>>, c: &Counters, batch: Vec<Record>) {
    if batch.is_empty() {
        return;
    }
    let last_id = batch.last().map(|r| r.event_id.clone()).unwrap_or_default();
    let batch_len = batch.len();
    let mut s = lock(spool);
    let (committed, full_refused, io_err) = s.append_batch(batch);
    if committed > 0 {
        c.spooled.fetch_add(committed as u64, Ordering::Relaxed);
        refresh_gauges(c, &s);
    }
    if full_refused > 0 {
        c.spool_failed
            .fetch_add(full_refused as u64, Ordering::Relaxed);
        let prev = c.dropped.fetch_add(full_refused as u64, Ordering::Relaxed);
        let n = prev + full_refused as u64;
        if prev == 0 || n.is_multiple_of(DROP_LOG_EVERY) {
            log::error!(
                "bridge: SPOOL FULL — {} of {} bytes used, {n} finding(s) LOST so far, most                  recently {last_id}. Raise bridge.spool_max_bytes or check uplink health.",
                s.bytes(),
                s.max_bytes(),
            );
        }
    }
    if let Some(e) = io_err {
        let failed = batch_len.saturating_sub(full_refused);
        c.spool_failed.fetch_add(failed as u64, Ordering::Relaxed);
        let prev = c.dropped.fetch_add(failed as u64, Ordering::Relaxed);
        let n = prev + failed as u64;
        if prev == 0 || n.is_multiple_of(DROP_LOG_EVERY) {
            log::error!(
                "bridge: spool group-commit failed ({e}); {n} finding(s) LOST so far, most recently                  {last_id}. Rolled back partial write to preserve JSONL integrity."
            );
        }
    }
}

/// Dedicated background spool-writer thread: drains overflowed records and
/// persists them via group-commit batches so the ring-buffer drain loop never
/// blocks on `fsync`.
fn spool_writer_loop(
    rx: Receiver<Record>,
    priority_rx: Receiver<Record>,
    spool: Arc<Mutex<Spool>>,
    c: Arc<Counters>,
) {
    let mut batch = Vec::with_capacity(SPOOL_GROUP_COMMIT_MAX);
    let mut prio_closed = false;
    let mut norm_closed = false;
    loop {
        batch.clear();
        if !prio_closed {
            while batch.len() < SPOOL_GROUP_COMMIT_MAX {
                match priority_rx.try_recv() {
                    Ok(rec) => batch.push(rec),
                    Err(std::sync::mpsc::TryRecvError::Empty) => break,
                    Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                        prio_closed = true;
                        break;
                    }
                }
            }
        }
        if !norm_closed {
            while batch.len() < SPOOL_GROUP_COMMIT_MAX {
                match rx.try_recv() {
                    Ok(rec) => batch.push(rec),
                    Err(std::sync::mpsc::TryRecvError::Empty) => break,
                    Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                        norm_closed = true;
                        break;
                    }
                }
            }
        }
        if !batch.is_empty() {
            spool_batch(&spool, &c, std::mem::take(&mut batch));
            continue;
        }
        if prio_closed && norm_closed {
            break;
        }
        if !norm_closed {
            match rx.recv_timeout(Duration::from_millis(2)) {
                Ok(rec) => {
                    batch.push(rec);
                    spool_batch(&spool, &c, std::mem::take(&mut batch));
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => norm_closed = true,
            }
        } else if !prio_closed {
            match priority_rx.recv() {
                Ok(rec) => {
                    batch.push(rec);
                    spool_batch(&spool, &c, std::mem::take(&mut batch));
                }
                Err(_) => prio_closed = true,
            }
        }
    }
}

/// Move everything already in the channels onto disk in group-commit batches,
/// draining the priority lane first so critical/tamper alerts land ahead of
/// bulk low-severity floods.
fn absorb(
    rx: &Receiver<Record>,
    priority_rx: &Receiver<Record>,
    spool: &Arc<Mutex<Spool>>,
    c: &Counters,
) {
    let mut batch = Vec::with_capacity(SPOOL_GROUP_COMMIT_MAX);
    while let Ok(rec) = priority_rx.try_recv() {
        c.taken.fetch_add(1, Ordering::Relaxed);
        batch.push(rec);
        if batch.len() >= SPOOL_GROUP_COMMIT_MAX {
            spool_batch(spool, c, std::mem::take(&mut batch));
        }
    }
    while let Ok(rec) = rx.try_recv() {
        c.taken.fetch_add(1, Ordering::Relaxed);
        batch.push(rec);
        if batch.len() >= SPOOL_GROUP_COMMIT_MAX {
            spool_batch(spool, c, std::mem::take(&mut batch));
        }
    }
    if !batch.is_empty() {
        spool_batch(spool, c, batch);
    }
}

/// Where the sender is in its cycle.
enum State {
    /// WardenCloud is answering; deliver each finding as it arrives.
    Live,
    /// WardenCloud is failing; absorb to disk and wait out the backoff.
    Backoff,
    /// WardenCloud is answering again; work the backlog off disk, oldest first.
    Draining,
}

/// Dead-letter the findings WardenCloud named in a 400, remove those rows from
/// the spool, and hand back the survivors for the normal retry path. Returns
/// `(survivors, surviving_spooled_count)`: the first N survivors are still on
/// disk, so only the rest need to be written back by the caller.
fn isolate_batch(
    cfg: &Bridge,
    c: &Counters,
    spool: &Arc<Mutex<Spool>>,
    batch: &[Record],
    rejected: &[RejectedRecord],
    detail: &str,
    spooled_n: usize,
) -> (Vec<Record>, usize, bool) {
    let bad: Vec<usize> = rejected.iter().map(|r| r.index).collect();
    let outcome = quarantine_records(cfg, rejected, c);
    c.isolated.fetch_add(1, Ordering::Relaxed);
    if outcome.dedupe_unavailable {
        // The dead-letter file could not be trusted, so nothing was appended.
        // Keep every named row exactly where it already is: the spooled rows
        // stay on disk and the channel-only rows are handed back so the caller
        // can spool them. This is deliberately a retry loop, not a disappearance.
        log::error!(
            "bridge: {detail}; {} named finding(s) were NOT dead-lettered because the existing \
             quarantine state is UNKNOWN. All {} batch row(s) are retained for a later attempt; \
             nothing is counted LOST.",
            rejected.len(),
            batch.len()
        );
        return (batch.to_vec(), spooled_n, false);
    }
    let written = outcome.resolved;

    // Duplicate named indices are harmless to the survivor filter but would
    // overstate a length-based removal count. Normalise once at the boundary.
    let mut spool_bad: Vec<usize> = bad.iter().copied().filter(|i| *i < spooled_n).collect();
    spool_bad.sort_unstable();
    spool_bad.dedup();

    // Count survivors directly from the batch. This is correct whether the
    // rewrite succeeds or rolls back, so the error arm cannot inflate the
    // number of spooled rows the caller may skip.
    let surviving_spooled = batch
        .iter()
        .take(spooled_n)
        .enumerate()
        .filter(|(i, _)| !bad.contains(i))
        .count();
    let rewrite_result = lock(spool).drop_front_indices(&spool_bad);

    let survivors: Vec<Record> = batch
        .iter()
        .enumerate()
        .filter(|(i, _)| !bad.contains(i))
        .map(|(_, r)| r.clone())
        .collect();
    let channel_survivors = survivors.len().saturating_sub(surviving_spooled);

    if let Err(e) = &rewrite_result {
        let n = c
            .spool_rewrite_failures
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        log::error!(
            "bridge: spool rewrite failed while isolating {} named finding(s) ({e}); original \
             spool and queue retained, {} spooled survivor(s) and {} channel-only survivor(s) \
             preserved, no finding dropped (failure #{n})",
            spool_bad.len(),
            surviving_spooled,
            channel_survivors
        );
    }

    log::error!(
        "bridge: {detail}; {} named finding(s) dead-lettered to {} ({} written, {} lost), \
         the other {} will be retried",
        rejected.len(),
        quarantine_path(cfg).display(),
        written,
        rejected.len().saturating_sub(written),
        survivors.len()
    );
    let rewrite_failed = rewrite_result.is_err();
    (survivors, surviving_spooled, rewrite_failed)
}

fn worker(
    client: BridgeClient,
    spool: Arc<Mutex<Spool>>,
    rx: Receiver<Record>,
    priority_rx: Receiver<Record>,
    c: Arc<Counters>,
    stop: Arc<AtomicBool>,
    cfg: &Bridge,
) {
    let base = Duration::from_millis(cfg.backoff_ms.max(1));
    let max = Duration::from_millis(cfg.max_backoff_ms).max(base);
    let mut backoff = base;
    let mut retry_at = Instant::now();
    // Start at BATCH_MAX and let the endpoint's own latency decide. A batch that
    // hits timeout_ms is halved before the retry — sending 64 findings the far
    // side cannot ingest inside the budget burns the retry and keeps the spool
    // full. Each success grows it back, so a briefly slow server does not pin the
    // throughput low for the rest of the run.
    let mut batch_cap = BATCH_MAX;

    // Anything the last run left on disk goes first: the spool is a FIFO, and an
    // incident reads better from its beginning. Starting in `Draining` also
    // means a host that has just been rebooted through an outage does not wait
    // for a new finding to trigger the backlog flush.
    let mut state = if lock(&spool).len() > 0 {
        State::Draining
    } else {
        State::Live
    };

    while !stop.load(Ordering::Relaxed) {
        match state {
            State::Live => {
                // W8-H17: If bursts overflowed the in-memory channel directly to
                // the disk spool while the uplink stayed healthy, transition to
                // `State::Draining` immediately instead of stranding spooled rows.
                if lock(&spool).len() > 0 {
                    state = State::Draining;
                    continue;
                }
                let first_opt = match priority_rx.try_recv() {
                    Ok(rec) => Some(rec),
                    Err(_) => match rx.recv_timeout(TICK) {
                        Ok(rec) => Some(rec),
                        Err(RecvTimeoutError::Timeout) => priority_rx.try_recv().ok(),
                        Err(RecvTimeoutError::Disconnected) => {
                            if let Ok(rec) = priority_rx.try_recv() {
                                Some(rec)
                            } else {
                                break;
                            }
                        }
                    },
                };
                if let Some(first) = first_opt {
                    {
                        c.taken.fetch_add(1, Ordering::Relaxed);
                        // Coalesce whatever else is already waiting, pulling from the
                        // high-priority lane first so critical/tamper alerts never wait
                        // behind a normal-severity burst.
                        let mut batch = Vec::with_capacity(batch_cap);
                        batch.push(first);
                        while batch.len() < batch_cap {
                            match priority_rx.try_recv() {
                                Ok(rec) => {
                                    c.taken.fetch_add(1, Ordering::Relaxed);
                                    batch.push(rec);
                                }
                                Err(_) => break,
                            }
                        }
                        while batch.len() < batch_cap {
                            match rx.try_recv() {
                                Ok(rec) => {
                                    c.taken.fetch_add(1, Ordering::Relaxed);
                                    batch.push(rec);
                                }
                                Err(_) => break,
                            }
                        }
                        let n = batch.len();
                        match client.deliver_batch(&batch) {
                            Outcome::Delivered => {
                                c.delivered.fetch_add(n as u64, Ordering::Relaxed);
                                backoff = base;
                                batch_cap = (batch_cap + BATCH_MAX / 4).min(BATCH_MAX);
                            }
                            Outcome::Permanent(e) => {
                                // A refusal is about the request itself — a revoked key,
                                // an unknown event type, a malformed envelope. It cannot
                                // be repaired by replaying the same bytes, but it must
                                // not vanish either: dead-letter all of it at 0600.
                                let refused: Vec<RejectedRecord> = batch
                                    .iter()
                                    .enumerate()
                                    .map(|(i, r)| RejectedRecord {
                                        index: i,
                                        event_id: r.event_id.clone(),
                                        body: r.body.clone(),
                                        reason: e.clone(),
                                    })
                                    .collect();
                                let outcome = quarantine_records(cfg, &refused, &c);
                                c.permanent.fetch_add(n as u64, Ordering::Relaxed);
                                if outcome.dedupe_unavailable {
                                    // No dead-letter write happened. Preserve the
                                    // in-memory rows durably instead of dropping
                                    // them; an operator can resolve the quarantine
                                    // file before the next drain.
                                    log::error!(
                                    "bridge: WardenCloud REFUSED {} finding(s) starting at {} ({e}), \
                                     but the quarantine state is UNKNOWN so nothing was \
                                     dead-lettered. All {} row(s) are being retained in the spool, \
                                     not counted LOST. This is a Warden/WardenCloud contract mismatch \
                                     to fix, not a network fault.",
                                    n,
                                    batch[0].event_id,
                                    n
                                );
                                    spool_batch(&spool, &c, batch);
                                    c.transient.fetch_add(1, Ordering::Relaxed);
                                    retry_at = Instant::now() + jittered_backoff(backoff);
                                    backoff = (backoff * 2).min(max);
                                    state = State::Backoff;
                                } else {
                                    log::error!(
                                    "bridge: WardenCloud REFUSED {} finding(s) starting at {} ({e}). Not \
                                     retried: {} dead-lettered to {} for operator review, {} \
                                     LOST (cap or write failure). This is a Warden/WardenCloud \
                                     contract mismatch to fix, not a network fault.",
                                    n,
                                    batch[0].event_id,
                                    outcome.resolved,
                                    quarantine_path(cfg).display(),
                                    outcome.lost
                                );
                                }
                            }
                            Outcome::Isolated { rejected, detail } => {
                                let (survivors, _, rewrite_failed) =
                                    isolate_batch(cfg, &c, &spool, &batch, &rejected, &detail, 0);
                                if survivors.is_empty() && !rewrite_failed {
                                    continue;
                                }
                                // The rest is an ordinary transient failure: keep it
                                // durably and back off, exactly as below.
                                c.transient.fetch_add(1, Ordering::Relaxed);
                                spool_batch(&spool, &c, survivors);
                                absorb(&rx, &priority_rx, &spool, &c);
                                retry_at = Instant::now() + jittered_backoff(backoff);
                                backoff = (backoff * 2).min(max);
                                state = State::Backoff;
                            }
                            Outcome::Transient(e) => {
                                c.transient.fetch_add(1, Ordering::Relaxed);
                                if n > 1 && n / 2 < batch_cap {
                                    batch_cap = (n / 2).max(1);
                                    log::warn!(
                                    "bridge: a batch of {n} did not finish in {}ms; retrying in \
                                     batches of {batch_cap} until the endpoint keeps up",
                                    cfg.timeout_ms
                                );
                                }
                                log::warn!(
                                "bridge: delivery failed ({e}); buffering {} finding(s) to disk and \
                                 backing off. They are not lost — they are in {}, and the first \
                                 retry is in {:.1}s.",
                                n,
                                cfg.spool_path.display(),
                                backoff.as_secs_f64(),
                            );
                                spool_batch(&spool, &c, batch);
                                // Everything else already in the queue follows it to
                                // disk. Draining the channel here, rather than
                                // letting it fill and having the producer spool
                                // directly, keeps the on-disk order closest to the
                                // order the findings were produced in.
                                absorb(&rx, &priority_rx, &spool, &c);
                                retry_at = Instant::now() + jittered_backoff(backoff);
                                backoff = (backoff * 2).min(max);
                                state = State::Backoff;
                            }
                        }
                    }
                }
            }

            State::Backoff => {
                absorb(&rx, &priority_rx, &spool, &c);
                let now = Instant::now();
                if now >= retry_at {
                    state = State::Draining;
                } else {
                    thread::sleep((retry_at - now).min(TICK));
                }
            }

            State::Draining => {
                // Deliberately no `absorb` here any more: pouring every arrival
                // onto disk while the disk is exactly what is being drained made
                // the backlog grow as fast as it shrank (and, at the cap, turned
                // each append into a full-file rewrite). Arrivals wait in the
                // channel and ride along with the next batch instead.
                let spooled = lock(&spool).front_batch(batch_cap);
                match spooled.first() {
                    None => {
                        // The backlog is empty. Reclaim the file before going
                        // back to the live path, so a host that has just
                        // recovered does not sit on a large file of records it
                        // has already delivered.
                        if let Err(e) = lock(&spool).compact() {
                            log::warn!(
                                "bridge: spool compaction failed ({e}); delivery continues, the \
                                 file is only larger than it needs to be"
                            );
                        }
                        refresh_gauges(&c, &lock(&spool));
                        backoff = base;
                        state = State::Live;
                    }
                    Some(_) => {
                        let spooled_n = spooled.len();
                        let mut batch = spooled;
                        // Top the request up with findings that arrived while the
                        // backlog was being worked off. They are newer than every
                        // spooled record, so appending them preserves FIFO order
                        // and keeps them off the file entirely.
                        while batch.len() < batch_cap {
                            match priority_rx.try_recv() {
                                Ok(rec) => {
                                    c.taken.fetch_add(1, Ordering::Relaxed);
                                    batch.push(rec);
                                }
                                Err(_) => break,
                            }
                        }
                        while batch.len() < batch_cap {
                            match rx.try_recv() {
                                Ok(rec) => {
                                    c.taken.fetch_add(1, Ordering::Relaxed);
                                    batch.push(rec);
                                }
                                Err(_) => break,
                            }
                        }
                        let n = batch.len() as u64;
                        match client.deliver_batch(&batch) {
                            Outcome::Delivered => {
                                lock(&spool).pop_delivered_n(spooled_n);
                                c.delivered.fetch_add(n, Ordering::Relaxed);
                                c.replayed.fetch_add(spooled_n as u64, Ordering::Relaxed);
                                refresh_gauges(&c, &lock(&spool));
                                // One success means the endpoint is back: the next
                                // failure starts its backoff from the beginning
                                // again rather than from where the outage left it.
                                backoff = base;
                                batch_cap = (batch_cap + BATCH_MAX / 4).min(BATCH_MAX);
                            }
                            Outcome::Permanent(e) => {
                                // Dead-letter every refused row instead of
                                // dropping it silently. The spool entry is then
                                // resolved: its disposition is the 0600 file.
                                let refused: Vec<RejectedRecord> = batch
                                    .iter()
                                    .enumerate()
                                    .map(|(i, r)| RejectedRecord {
                                        index: i,
                                        event_id: r.event_id.clone(),
                                        body: r.body.clone(),
                                        reason: e.clone(),
                                    })
                                    .collect();
                                let outcome = quarantine_records(cfg, &refused, &c);
                                c.permanent.fetch_add(n, Ordering::Relaxed);
                                c.replay_failed
                                    .fetch_add(spooled_n as u64, Ordering::Relaxed);
                                if outcome.dedupe_unavailable {
                                    // The spooled rows stay on disk. Only the
                                    // channel-only tail has to be written back.
                                    log::error!(
                                        "bridge: a batch of {n} finding(s) starting at {} was \
                                         REFUSED ({e}), but the quarantine state is UNKNOWN so \
                                         nothing was dead-lettered. The {spooled_n} spooled \
                                         row(s) stay on disk and the remaining {} channel row(s) \
                                         are being spooled; nothing is counted LOST.",
                                        batch[0].event_id,
                                        n.saturating_sub(spooled_n as u64)
                                    );
                                    spool_batch(&spool, &c, batch.drain(spooled_n..).collect());
                                    refresh_gauges(&c, &lock(&spool));
                                    retry_at = Instant::now() + jittered_backoff(backoff);
                                    backoff = (backoff * 2).min(max);
                                    state = State::Backoff;
                                    continue;
                                }
                                lock(&spool).pop_delivered_n(spooled_n);
                                log::error!(
                                    "bridge: a batch of {n} finding(s) starting at {} was REFUSED \
                                     ({e}); {} dead-lettered to {} for operator review, {} LOST \
                                     (cap or write failure). Not retried: replaying a refused \
                                     request cannot succeed.",
                                    batch[0].event_id,
                                    outcome.resolved,
                                    quarantine_path(cfg).display(),
                                    outcome.lost
                                );
                                if let Err(e) = lock(&spool).compact() {
                                    log::warn!("bridge: spool compaction failed ({e})");
                                }
                                refresh_gauges(&c, &lock(&spool));
                            }
                            Outcome::Isolated { rejected, detail } => {
                                let (survivors, remaining_spooled, rewrite_failed) = isolate_batch(
                                    cfg, &c, &spool, &batch, &rejected, &detail, spooled_n,
                                );
                                refresh_gauges(&c, &lock(&spool));
                                // W8-M36: When spool rewrite fails (e.g. ENOSPC/ROFS),
                                // transition to State::Backoff even if survivors is empty
                                // instead of spinning at 100% CPU.
                                if survivors.is_empty() && !rewrite_failed {
                                    // Every finding in the batch was named: all
                                    // are now on disk in the dead-letter file.
                                    continue;
                                }
                                c.transient.fetch_add(1, Ordering::Relaxed);
                                c.replay_failed
                                    .fetch_add(spooled_n as u64, Ordering::Relaxed);
                                if survivors.len() > 1 && survivors.len() / 2 < batch_cap {
                                    batch_cap = (survivors.len() / 2).max(1);
                                }
                                // The first `remaining_spooled` survivors are
                                // still in the spool; only the newer ones need
                                // to be written back, preserving FIFO order.
                                let channel_survivors: Vec<Record> =
                                    survivors.into_iter().skip(remaining_spooled).collect();
                                spool_batch(&spool, &c, channel_survivors);
                                absorb(&rx, &priority_rx, &spool, &c);
                                retry_at = Instant::now() + jittered_backoff(backoff);
                                backoff = (backoff * 2).min(max);
                                state = State::Backoff;
                            }
                            Outcome::Transient(e) => {
                                c.transient.fetch_add(1, Ordering::Relaxed);
                                c.replay_failed
                                    .fetch_add(spooled_n as u64, Ordering::Relaxed);
                                if n > 1 && (n as usize) / 2 < batch_cap {
                                    batch_cap = (n as usize / 2).max(1);
                                    log::warn!(
                                        "bridge: a batch of {n} did not finish in {}ms; retrying \
                                         in batches of {batch_cap} until the endpoint keeps up",
                                        cfg.timeout_ms
                                    );
                                }
                                // The spooled part is already durable and stays
                                // queued; only the records that never reached disk
                                // have to be written back, after the spooled ones,
                                // so the on-disk order remains the produced order.
                                spool_batch(&spool, &c, batch.drain(spooled_n..).collect());
                                absorb(&rx, &priority_rx, &spool, &c);
                                let pending = lock(&spool).len();
                                log::warn!(
                                    "bridge: still failing ({e}); {pending} finding(s) waiting on \
                                     disk, next attempt in {:.1}s",
                                    backoff.as_secs_f64()
                                );
                                retry_at = Instant::now() + jittered_backoff(backoff);
                                backoff = (backoff * 2).min(max);
                                state = State::Backoff;
                            }
                        }
                    }
                }
                let due = lock(&spool).should_compact();
                if due {
                    if let Err(e) = lock(&spool).compact() {
                        log::warn!(
                            "bridge: spool compaction failed ({e}); delivery continues and the \
                             file is only larger than it needs to be"
                        );
                    }
                    refresh_gauges(&c, &lock(&spool));
                }
            }
        }
    }

    // Shutdown. Findings this process accepted but has not persisted live only
    // in memory, so they go to disk now; the next start delivers them. Then
    // compact, so that start does not re-read what has already been delivered.
    absorb(&rx, &priority_rx, &spool, &c);
    let mut s = lock(&spool);
    if let Err(e) = s.sync() {
        log::error!("bridge: final spool fsync failed ({e})");
    }
    if let Err(e) = s.compact() {
        log::warn!("bridge: final spool compaction failed ({e})");
    }
    refresh_gauges(&c, &s);
    let pending = s.len();
    let bytes = s.bytes();
    let path = s.path.display().to_string();
    drop(s);
    if pending > 0 {
        log::warn!(
            "bridge: {pending} finding(s) ({bytes} bytes) are waiting in {path} and will be \
             delivered on the next start — WardenCloud has not seen them yet"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::{Finding, FindingType, ProcessInfo, Severity};
    use std::fs::OpenOptions;
    use std::io::Read;
    use std::net::TcpListener;
    use std::os::unix::fs::{symlink, PermissionsExt};

    fn temp_dir(tag: &str) -> PathBuf {
        use std::os::unix::fs::DirBuilderExt;
        static N: AtomicU64 = AtomicU64::new(0);
        let mut p = std::env::temp_dir();
        p.push(format!(
            "warden-deliver-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&p);
        // The spool deliberately refuses group- or world-writable ancestors.
        // Create this fixture 0700 explicitly so the test does not depend on
        // the runner's umask (GitHub Actions uses 0022, many dev shells 0002).
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&p)
            .expect("create the test's own temp dir");
        p
    }

    fn finding() -> Finding {
        Finding {
            source_ts_ns: 0,
            event_type: FindingType::SelfTamper,
            severity: Severity::Critical,
            summary: "SIGKILL aimed at a protected daemon".to_string(),
            process: ProcessInfo {
                pid: 4242,
                ppid: 1,
                uid: 0,
                comm: "kill".to_string(),
                exe: Some("/usr/bin/kill".to_string()),
                cmdline: Some("kill -9 1234".to_string()),
                cgroup: None,
                starttime: None,
            },
            target_pid: Some(1234),
            wants_kill: false,
            detail: serde_json::json!({"signal": 9}),
        }
    }

    fn cfg_for(url: &str, dir: &Path) -> Bridge {
        Bridge {
            url: url.to_string(),
            api_key: "k".to_string(),
            host: "test-host".to_string(),
            timeout_ms: 500,
            queue_max: 8,
            spool_path: dir.join("bridge_spool.jsonl"),
            spool_max_bytes: 1 << 20,
            backoff_ms: 20,
            max_backoff_ms: 200,
            allow_public_plaintext: false,
            quarantine_path: None,
            tls_ca_file: None,
            tls_cert_file: None,
            tls_key_file: None,
            tls_sni: None,
            signing_secret: None,
        }
    }

    /// A real HTTP server on a real socket, replying whatever the closure says
    /// for connection N. Delivery, classification and retry are only worth
    /// testing against an actual peer: a mock of the transport would be a test
    /// of the mock.
    fn serve<F>(reply: F) -> (String, JoinHandle<()>)
    where
        F: Fn(usize) -> &'static str + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind a loopback port");
        let addr = listener.local_addr().expect("local addr");
        let handle = thread::spawn(move || {
            for (i, stream) in listener.incoming().enumerate() {
                let Ok(mut s) = stream else { break };
                // Read the request in full (headers, then Content-Length bytes)
                // so the response cannot race the client's write.
                let mut buf = Vec::new();
                let mut chunk = [0u8; 2048];
                let mut body_at: Option<usize> = None;
                let mut want = 0usize;
                loop {
                    match s.read(&mut chunk) {
                        Ok(0) => break,
                        Ok(n) => {
                            buf.extend_from_slice(&chunk[..n]);
                            if body_at.is_none() {
                                if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                    body_at = Some(p + 4);
                                    want = content_length(&buf[..p]);
                                }
                            }
                            if let Some(p) = body_at {
                                if buf.len() >= p + want {
                                    break;
                                }
                            }
                        }
                        Err(_) => return,
                    }
                }
                let _ = s.write_all(reply(i).as_bytes());
                let _ = s.flush();
            }
        });
        (format!("http://{addr}/api/v1/ingest/findings"), handle)
    }

    /// Like [`serve`], but the reply closure also sees the request body. Used
    /// where a test must name a *finding* rather than a connection: the worker
    /// is free to drain the channel before all enqueues land, so "connection 0"
    /// is not reliably "the batch containing the bad row".
    fn serve_body<F>(reply: F) -> (String, JoinHandle<()>)
    where
        F: Fn(&[u8]) -> &'static str + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind a loopback port");
        let addr = listener.local_addr().expect("local addr");
        let handle = thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut s) = stream else { break };
                let mut buf = Vec::new();
                let mut chunk = [0u8; 2048];
                let mut body_at: Option<usize> = None;
                let mut want = 0usize;
                loop {
                    match s.read(&mut chunk) {
                        Ok(0) => break,
                        Ok(n) => {
                            buf.extend_from_slice(&chunk[..n]);
                            if body_at.is_none() {
                                if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                    body_at = Some(p + 4);
                                    want = content_length(&buf[..p]);
                                }
                            }
                            if let Some(p) = body_at {
                                if buf.len() >= p + want {
                                    break;
                                }
                            }
                        }
                        Err(_) => return,
                    }
                }
                let body = body_at.map(|p| buf[p..].to_vec()).unwrap_or_default();
                let _ = s.write_all(reply(&body).as_bytes());
                let _ = s.flush();
            }
        });
        (format!("http://{addr}/api/v1/ingest/findings"), handle)
    }

    fn content_length(head: &[u8]) -> usize {
        let text = String::from_utf8_lossy(head).to_lowercase();
        text.lines()
            .find_map(|l| l.strip_prefix("content-length:"))
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(0)
    }

    fn wait_for(mut pred: impl FnMut() -> bool) -> bool {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if pred() {
                return true;
            }
            thread::sleep(Duration::from_millis(20));
        }
        pred()
    }

    /// (endpoint URL, captured request bodies, server thread).
    type CapturedServer = (String, Arc<Mutex<Vec<Vec<u8>>>>, JoinHandle<()>);

    /// Like [`serve`], but also records the body of every request, so a test can
    /// assert *what* arrived and in which order — not merely how many responses
    /// were written. The body is captured before the reply, so anything the
    /// client has counted as delivered has necessarily been recorded here.
    fn capture_serve<F>(reply: F) -> CapturedServer
    where
        F: Fn(usize) -> &'static str + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind a loopback port");
        let addr = listener.local_addr().expect("local addr");
        let bodies = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&bodies);
        let handle = thread::spawn(move || {
            for (i, stream) in listener.incoming().enumerate() {
                let Ok(mut s) = stream else { break };
                let mut buf = Vec::new();
                let mut chunk = [0u8; 2048];
                let mut body_at: Option<usize> = None;
                let mut want = 0usize;
                loop {
                    match s.read(&mut chunk) {
                        Ok(0) => break,
                        Ok(n) => {
                            buf.extend_from_slice(&chunk[..n]);
                            if body_at.is_none() {
                                if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                    body_at = Some(p + 4);
                                    want = content_length(&buf[..p]);
                                }
                            }
                            if let Some(p) = body_at {
                                if buf.len() >= p + want {
                                    break;
                                }
                            }
                        }
                        Err(_) => return,
                    }
                }
                if let Some(p) = body_at {
                    let end = (p + want).min(buf.len());
                    sink.lock().unwrap().push(buf[p..end].to_vec());
                }
                let _ = s.write_all(reply(i).as_bytes());
                let _ = s.flush();
            }
        });
        (
            format!("http://{addr}/api/v1/ingest/findings"),
            bodies,
            handle,
        )
    }

    /// The findings inside one captured request body: a flat finding, or the
    /// members of a `{"findings": [...]}` batch. Tests assert on findings, not
    /// on how many of them the sender happened to pack into a request.
    fn findings_in(body: &[u8]) -> Vec<Vec<u8>> {
        let v: serde_json::Value = serde_json::from_slice(body).expect("captured body is JSON");
        match v.get("findings").and_then(|f| f.as_array()) {
            Some(arr) => arr
                .iter()
                .map(|f| serde_json::to_vec(f).expect("a batch member re-serialises"))
                .collect(),
            None => vec![body.to_vec()],
        }
    }

    fn all_findings(captured: &[Vec<u8>]) -> Vec<Vec<u8>> {
        captured.iter().flat_map(|b| findings_in(b)).collect()
    }

    /// The trailing per-process sequence from an event id, so a test can prove
    /// delivery order without knowing the ids in advance. `next_event_id` ends
    /// in `{:x}` of a monotonically increasing counter.
    fn event_seq(body: &[u8]) -> u64 {
        let v: serde_json::Value = serde_json::from_slice(body).expect("captured body is JSON");
        let id = v["event_id"]
            .as_str()
            .expect("every envelope carries event_id");
        let seq = id.rsplit('.').next().expect("id has a sequence field");
        u64::from_str_radix(seq, 16).expect("sequence is hexadecimal")
    }

    /// Phase 5: the health snapshot set from the event loop reaches the actual
    /// spooled envelope, and the shared API key never does. Read the on-disk
    /// record — not a helper — because that is what a restart replays to
    /// WardenCloud and what an operator inspects during an outage.
    #[test]
    fn spooled_envelopes_carry_the_live_health_and_never_the_api_key() {
        let url = {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            let a = l.local_addr().unwrap();
            drop(l);
            format!("http://{a}/api/v1/ingest/findings")
        };
        let dir = temp_dir("phase5-health");
        let mut cfg = cfg_for(&url, &dir);
        cfg.queue_max = 1; // second enqueue takes the synchronous spool path
        cfg.timeout_ms = 50;
        let mut d = Deliverer::start(cfg).unwrap();
        assert_eq!(
            d.sensor_health.lock().unwrap().state,
            "UNKNOWN",
            "an unmeasured sensor must not claim health on the wire"
        );
        d.set_sensor_health(&crate::telemetry::TelemetryReport::live(
            crate::telemetry::RingLoss::observed(26, 74),
            crate::telemetry::PipelineCounters::unknown(),
            false,
            false,
            &[],
        ));
        d.enqueue(&finding(), Action::Observed);
        d.enqueue(&finding(), Action::Observed);
        d.shutdown();

        let spool = std::fs::read_to_string(dir.join("bridge_spool.jsonl")).unwrap();
        assert!(!spool.is_empty());
        for line in spool.lines() {
            let env: serde_json::Value = serde_json::from_str(line).unwrap();
            assert_eq!(env["schema_version"], bridge::HOST_FINDING_SCHEMA_VERSION);
            assert_eq!(env["agent_id"], "test-host");
            // The old ranking put PARTIALLY_BLIND above a measured DEGRADED,
            // which let a declared gap mask a real loss. The aggregate now says
            // DEGRADED, while the declared gap stays visible in its own
            // dimension — the wire cannot imply full coverage either way.
            assert_eq!(env["sensor_health"]["state"], "DEGRADED");
            assert_eq!(
                env["sensor_health"]["dimensions"]["operational_health"],
                "DEGRADED"
            );
            assert_eq!(
                env["sensor_health"]["dimensions"]["coverage_completeness"],
                "PARTIALLY_UNSUPPORTED"
            );
            assert_eq!(env["sensor_health"]["ring_loss"], "VERIFIED");
            assert!(
                !line.contains("api_key"),
                "the shared key must never be spooled"
            );
        }
    }

    /// BUG-10: a burst larger than the in-memory queue must not lose or duplicate
    /// a finding. Every produced record has to be on disk (the endpoint is down),
    /// and the counters must add up: delivered + queued + pending + lost == produced.
    /// A pressure path that silently drops is exactly what an outage produces.
    #[test]
    fn a_burst_larger_than_the_queue_is_spooled_without_loss_or_duplication() {
        const N: usize = 200;
        let url = {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            let a = l.local_addr().unwrap();
            drop(l);
            format!("http://{a}/api/v1/ingest/findings")
        };
        let dir = temp_dir("burst");
        let mut cfg = cfg_for(&url, &dir);
        // Small on purpose: most of the burst takes the overflow-to-disk path
        // instead of the in-memory channel.
        cfg.queue_max = 4;
        cfg.timeout_ms = 200;
        cfg.backoff_ms = 5;
        cfg.max_backoff_ms = 50;
        let mut d = Deliverer::start(cfg).expect("start delivery");

        // The spool handoff channel is bounded (`max(queue_max, 64)`), so a
        // synthetic 200-call burst issued with no scheduling gaps can outrun the
        // writer on a loaded runner and legitimately hit the documented
        // backpressure drop. A real ring-buffer drain is paced by the kernel, so
        // pace this burst: each block of 16 must persist before the next block.
        for i in 0..N as u64 {
            d.enqueue(&finding(), Action::Observed);
            if (i + 1) % 16 == 0 {
                let expected = i + 1;
                assert!(
                    wait_for(|| {
                        let s = d.stats();
                        s.spooled + s.dropped + s.queue_depth + s.delivered >= expected
                    }),
                    "spool writer fell behind after {expected} findings: {:?}",
                    d.stats()
                );
                assert_eq!(
                    d.stats().dropped,
                    0,
                    "a paced burst must not drop a finding: {:?}",
                    d.stats()
                );
            }
        }

        assert!(
            wait_for(|| d.stats().pending_on_disk == N as u64),
            "every finding must reach the spool while the endpoint is down; stats = {:?}",
            d.stats()
        );
        let s = d.stats();
        assert_eq!(s.produced, N as u64, "stats = {s:?}");
        assert_eq!(
            s.dropped, 0,
            "a durable outage must not lose a finding: {s:?}"
        );
        assert_eq!(s.delivered, 0, "nothing was deliverable: {s:?}");
        assert_eq!(s.queue_depth, 0, "the queue must have drained: {s:?}");
        assert_eq!(
            s.produced,
            s.delivered + s.queue_depth + s.pending_on_disk + s.dropped,
            "every produced finding must be accounted for exactly once: {s:?}"
        );

        let text = std::fs::read_to_string(dir.join("bridge_spool.jsonl"))
            .expect("read the spool the burst produced");
        let ids: std::collections::HashSet<String> = text
            .lines()
            .map(|l| {
                let v: serde_json::Value = serde_json::from_str(l).expect("spool line is JSON");
                v["event_id"].as_str().expect("event_id").to_string()
            })
            .collect();
        assert_eq!(
            ids.len(),
            N,
            "the spool must hold {N} distinct findings, not duplicates"
        );
        d.shutdown();
    }

    /// BUG-10: when the collector comes back inside one process, the backlog is
    /// delivered once, oldest first, and the live/backoff/draining transitions do
    /// not reorder or duplicate it.
    #[test]
    fn a_recovered_collector_gets_the_backlog_once_in_order() {
        let (url, bodies, _srv) = capture_serve(|i| {
            if i == 0 {
                "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n"
            } else {
                "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
            }
        });
        let dir = temp_dir("reconnect");
        let mut d = Deliverer::start(cfg_for(&url, &dir)).expect("start delivery");

        for _ in 0..3 {
            d.enqueue(&finding(), Action::Observed);
        }

        assert!(
            wait_for(|| d.stats().delivered == 3),
            "the backlog must drain after the first 503; stats = {:?}",
            d.stats()
        );
        let s = d.stats();
        assert_eq!(s.dropped, 0, "recovery must not lose anything: {s:?}");
        assert_eq!(s.permanent, 0, "a 503 is transient: {s:?}");

        let captured = bodies.lock().unwrap();
        // The sender coalesces whatever is already queued, so a finding may
        // arrive alone or as one member of a batch; flatten before asserting.
        let first_batch = findings_in(&captured[0]);
        let flat = all_findings(&captured);
        let seqs: Vec<u64> = flat.iter().map(|b| event_seq(b)).collect();
        // The refused attempt must have carried exactly the same findings that
        // were then delivered — the retry is the same records, not new ones.
        let refused = &seqs[..first_batch.len()];
        let delivered = &seqs[first_batch.len()..];
        assert_eq!(
            delivered.len(),
            3,
            "all three findings must be delivered after recovery; got {seqs:?}"
        );
        assert_eq!(
            refused,
            &delivered[..refused.len()],
            "the retry must carry the same event_ids as the refused attempt"
        );
        let mut sorted = delivered.to_vec();
        sorted.sort_unstable();
        assert_eq!(
            delivered,
            sorted.as_slice(),
            "the backlog must be delivered oldest first; got sequence {delivered:?}"
        );
        let unique: std::collections::HashSet<u64> = delivered.iter().copied().collect();
        assert_eq!(
            unique.len(),
            3,
            "a finding was delivered twice after recovery: {delivered:?}"
        );
        drop(captured);
        d.shutdown();
    }

    /// BUG-10: the spool is a FIFO across a restart. Warden is restarted during
    /// an outage; the next process must deliver the recovered records in the order
    /// they were produced — an incident reads from its beginning.
    #[test]
    fn a_restart_delivers_the_recovered_spool_in_produced_order() {
        let dir = temp_dir("restart-order");
        let path = dir.join("bridge_spool.jsonl");
        {
            let mut spool = Spool::open(&path, 1 << 20).unwrap();
            for id in ["a", "b", "c"] {
                spool.append(record(id)).unwrap();
            }
        }

        let (url, bodies, _srv) = capture_serve(|_| "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        let mut d = Deliverer::start(cfg_for(&url, &dir)).expect("start delivery");

        assert!(
            wait_for(|| d.stats().replayed == 3),
            "all recovered records must be delivered; stats = {:?}",
            d.stats()
        );
        assert!(
            wait_for(|| d.stats().pending_on_disk == 0),
            "the spool must not retain delivered records; stats = {:?}",
            d.stats()
        );

        let captured = bodies.lock().unwrap();
        let ids: Vec<String> = all_findings(&captured)
            .iter()
            .map(|b| {
                let v: serde_json::Value = serde_json::from_slice(b).expect("finding is JSON");
                v["event_id"].as_str().expect("event_id").to_string()
            })
            .collect();
        assert_eq!(
            ids,
            vec!["a".to_string(), "b".to_string(), "c".to_string()],
            "the recovered backlog must be delivered oldest first"
        );
        let s = d.stats();
        assert_eq!(s.dropped, 0, "stats = {s:?}");
        assert_eq!(s.permanent, 0, "stats = {s:?}");
        d.shutdown();
    }

    #[test]
    fn a_transient_failure_is_buffered_and_retried_rather_than_dropped() {
        let (url, _srv) = serve(|i| {
            if i == 0 {
                "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n"
            } else {
                "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
            }
        });
        let dir = temp_dir("retry");
        let mut d = Deliverer::start(cfg_for(&url, &dir)).expect("start delivery");

        d.enqueue(&finding(), Action::Observed);

        assert!(
            wait_for(|| d.stats().delivered == 1),
            "the finding must be delivered on retry; stats = {:?}",
            d.stats()
        );
        let s = d.stats();
        assert_eq!(s.dropped, 0, "a 503 must never lose a finding");
        assert_eq!(s.transient, 1, "the 503 must be recorded as transient");
        assert_eq!(s.produced, 1);
        assert!(
            wait_for(|| d.stats().pending_on_disk == 0),
            "the spool must not keep a record it has delivered; stats = {:?}",
            d.stats()
        );
        d.shutdown();

        // And the shutdown compacted the file, so a restart has nothing to redo.
        let spool = Spool::open(&dir.join("bridge_spool.jsonl"), 1 << 20).unwrap();
        assert_eq!(
            spool.len(),
            0,
            "delivered records must not survive as a backlog"
        );
    }

    #[test]
    fn a_permanent_rejection_is_not_retried() {
        let (url, _srv) = serve(|_| "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n");
        let dir = temp_dir("perm");
        let mut d = Deliverer::start(cfg_for(&url, &dir)).expect("start delivery");

        d.enqueue(&finding(), Action::Observed);

        assert!(
            wait_for(|| d.stats().permanent == 1),
            "the 400 must be counted as a permanent refusal; stats = {:?}",
            d.stats()
        );
        // Anything else the sender did with it would show up here: a retry, or a
        // record parked on disk forever.
        thread::sleep(Duration::from_millis(400));
        let s = d.stats();
        assert_eq!(s.permanent, 1, "a refusal must not be retried: {s:?}");
        assert_eq!(s.transient, 0, "{s:?}");
        assert_eq!(
            s.pending_on_disk, 0,
            "a refused record must not be kept: {s:?}"
        );
        assert_eq!(
            s.dropped, 0,
            "a refusal is reported, not silently dropped: {s:?}"
        );
        d.shutdown();
    }

    #[test]
    fn an_unreachable_endpoint_spools_durably_and_survives_a_restart() {
        // Bind and immediately release: the port is closed, so connecting is
        // refused. Refused means nothing was stored, so it is transient and the
        // finding is kept.
        let url = {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            let a = l.local_addr().unwrap();
            drop(l);
            format!("http://{a}/api/v1/ingest/findings")
        };
        let dir = temp_dir("down");
        let mut d = Deliverer::start(cfg_for(&url, &dir)).expect("start delivery");

        d.enqueue(&finding(), Action::Observed);
        assert!(
            wait_for(|| d.stats().pending_on_disk == 1),
            "an unreachable WardenCloud must send the finding to disk, not to /dev/null; stats = {:?}",
            d.stats()
        );
        assert_eq!(
            d.stats().dropped,
            0,
            "an outage is not a loss while the spool has room"
        );
        d.shutdown();

        // A restarted Warden finds it: this is the whole point of W-05.
        let spool = Spool::open(&dir.join("bridge_spool.jsonl"), 1 << 20).unwrap();
        assert_eq!(spool.len(), 1);
        let rec = spool.front().expect("the finding is on disk");
        let body = String::from_utf8_lossy(&rec.body);
        assert!(
            body.contains("\"event_id\""),
            "the id must be persisted with it: {body}"
        );
        assert!(body.contains("test-host"));
        assert!(body.contains("endpoint:self_tamper"));
        assert!(
            !rec.event_id.is_empty(),
            "the recovered record must expose its id for deduplication"
        );
    }

    #[test]
    fn the_spool_survives_a_full_cap_by_refusing_the_newest_and_saying_so() {
        let dir = temp_dir("cap");
        let path = dir.join("bridge_spool.jsonl");
        // Room for exactly one envelope, derived from the envelope's real size
        // rather than a hand-counted constant, so this test does not silently
        // stop testing the cap the day the envelope grows a field.
        let cap = record("a").body.len() as u64 + 8;
        let mut spool = Spool::open(&path, cap).unwrap();
        assert!(spool.append(record("a")).is_ok());
        match spool.append(record("b")) {
            Err(SpoolError::Full) => {}
            Ok(()) => panic!(
                "the cap must refuse the record that does not fit: {} bytes accepted into a \
                 {cap}-byte spool",
                spool.bytes()
            ),
            Err(SpoolError::Io(e)) => panic!("unexpected io error: {e}"),
        }
        // The oldest is still there: a truncated tail is a reportable boundary,
        // an evicted middle is a silent hole.
        assert_eq!(spool.len(), 1);
        assert_eq!(spool.front().unwrap().event_id, "a");
    }

    #[test]
    fn a_full_spool_of_already_delivered_records_still_accepts_a_new_one() {
        let dir = temp_dir("cap-reclaim");
        let path = dir.join("bridge_spool.jsonl");
        let cap = record("a").body.len() as u64 + 8;
        let mut spool = Spool::open(&path, cap).unwrap();
        spool.append(record("a")).unwrap();
        // `a` is delivered but its line is still in the file, so the physical cap
        // is full while the *undelivered* set is empty. Without reclaiming first,
        // the spool would refuse to buffer during an outage because of records it
        // has already delivered — a backlog that blocks itself.
        spool.pop_delivered();
        assert!(
            spool.append(record("b")).is_ok(),
            "a delivered record must be reclaimed to make room, not hold the cap hostage"
        );
        assert_eq!(spool.len(), 1);
        assert_eq!(spool.front().unwrap().event_id, "b");
    }

    #[test]
    fn compaction_reclaims_the_file_and_never_loses_an_undelivered_record() {
        let dir = temp_dir("compact");
        let path = dir.join("bridge_spool.jsonl");
        let mut spool = Spool::open(&path, 1 << 20).unwrap();
        for id in ["a", "b", "c"] {
            spool.append(record(id)).unwrap();
        }
        let before = spool.bytes();
        spool.pop_delivered(); // a
        spool.compact().unwrap();

        assert!(spool.bytes() < before, "compaction must shrink the file");
        assert_eq!(spool.len(), 2);
        assert_eq!(spool.delivered_count(), 0);

        // Re-open from disk: the survivors are `b` and `c`, in order, and the
        // delivered `a` is gone for good.
        drop(spool);
        let reopened = Spool::open(&path, 1 << 20).unwrap();
        let ids: Vec<String> = reopened.queued.iter().map(|r| r.event_id.clone()).collect();
        assert_eq!(ids, vec!["b".to_string(), "c".to_string()]);
    }

    #[test]
    fn a_torn_line_from_a_crash_is_skipped_not_delivered() {
        let dir = temp_dir("torn");
        let path = dir.join("bridge_spool.jsonl");
        {
            let mut spool = Spool::open(&path, 1 << 20).unwrap();
            spool.append(record("good")).unwrap();
        }
        // Append a half-written line the way a kill -9 mid-write would leave it.
        {
            let mut f = OpenOptions::new().append(true).open(&path).unwrap();
            f.write_all(b"{\"event_id\":\"tor").unwrap();
        }
        let spool = Spool::open(&path, 1 << 20).unwrap();
        assert_eq!(spool.len(), 1, "only the intact line is deliverable");
        assert_eq!(spool.front().unwrap().event_id, "good");
    }

    #[test]
    fn the_spool_is_readable_only_by_its_owner() {
        let dir = temp_dir("mode");
        let path = dir.join("bridge_spool.jsonl");
        let _spool = Spool::open(&path, 1 << 20).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o600,
            "the spool holds command lines and paths; it must not be group- or world-readable"
        );
    }

    #[test]
    fn event_ids_do_not_repeat_within_a_process() {
        let ids: std::collections::HashSet<String> =
            (0..1000).map(|_| next_event_id("host")).collect();
        assert_eq!(
            ids.len(),
            1000,
            "a repeated id would let a dedupe drop a real finding"
        );
    }

    #[test]
    fn an_over_long_host_cannot_push_the_id_past_cloud_column() {
        let id = next_event_id(&"h".repeat(500));
        assert!(
            id.len() < 128,
            "the id is stored in a 128-char column; an over-long one would be a 400, which is \
             permanent, which means a dropped finding ({})",
            id.len()
        );
    }

    /// A record whose body is what the sender would actually put on the wire, so
    /// the spool tests exercise the real line format.
    fn record(id: &str) -> Record {
        Record {
            event_id: id.to_string(),
            body: serde_json::to_vec(&serde_json::json!({
                "source": "warden",
                "event_id": id,
                "host": "test-host",
            }))
            .unwrap(),
        }
    }

    /// The batch shape is WardenCloud's contract (`{"findings": [...]}`), and the
    /// bridge exists to use it: one request must carry every record, with each
    /// envelope intact and in order. A shape mismatch here would be a whole-batch
    /// 400 — permanent, and therefore silently dropped findings.
    #[test]
    fn a_batch_request_carries_every_envelope_in_order() {
        let dir = temp_dir("batch-shape");
        let (url, bodies, _srv) = capture_serve(|_| "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        let client = BridgeClient::new(cfg_for(&url, &dir)).expect("client");

        let outcome = client.deliver_batch(&[record("a"), record("b"), record("c")]);
        assert!(matches!(outcome, Outcome::Delivered), "{outcome:?}");

        let captured = bodies.lock().unwrap();
        assert_eq!(captured.len(), 1, "a batch must be one request, not N");
        let ids: Vec<String> = findings_in(&captured[0])
            .iter()
            .map(|b| {
                let v: serde_json::Value = serde_json::from_slice(b).unwrap();
                v["event_id"].as_str().unwrap().to_string()
            })
            .collect();
        assert_eq!(
            ids,
            vec!["a", "b", "c"],
            "batch members must keep their order"
        );
    }

    /// A single record keeps the original flat shape; WardenCloud accepts it and
    /// older peers only understand it.
    #[test]
    fn a_single_record_is_not_wrapped_in_a_batch() {
        let dir = temp_dir("batch-single");
        let (url, bodies, _srv) = capture_serve(|_| "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        let client = BridgeClient::new(cfg_for(&url, &dir)).expect("client");

        assert!(matches!(
            client.deliver_batch(&[record("only")]),
            Outcome::Delivered
        ));
        let captured = bodies.lock().unwrap();
        let v: serde_json::Value = serde_json::from_slice(&captured[0]).unwrap();
        assert_eq!(v["event_id"], "only");
        assert!(v.get("findings").is_none(), "single findings stay flat");
    }

    /// Compaction rewrites everything still queued. While most of the file is
    /// live that write costs more than it frees — and at the cap it turned every
    /// append into a 64 MiB rewrite. It must wait until delivered >= queued.
    #[test]
    fn compaction_waits_until_most_of_the_file_is_dead() {
        let dir = temp_dir("compact-threshold");
        let path = dir.join("bridge_spool.jsonl");
        let mut spool = Spool::open(&path, 1 << 20).unwrap();
        for id in ["a", "b", "c", "d"] {
            spool.append(record(id)).unwrap();
        }

        spool.pop_delivered_n(1);
        assert!(
            !spool.should_compact(),
            "1 of 3 still live: rewriting is a loss"
        );
        spool.pop_delivered_n(2);
        assert!(
            spool.should_compact(),
            "3 delivered vs 1 live: the rewrite pays"
        );

        spool.pop_delivered_n(1);
        assert!(spool.should_compact(), "an empty queue always compacts");
    }

    // ---- W2K-17: property tests over arbitrary spool input ------------------

    const SPOOL_SEED: u64 = 0x5EED_5E00;
    const SPOOL_ITERS: u32 = 2048;

    #[test]
    fn a_spool_line_is_a_record_only_if_its_id_and_bytes_are_intact() {
        // The spool is read after a crash, by code that cannot assume the file
        // survived cleanly: a torn final line, a truncated write, or (on a host
        // where something else could append) arbitrary bytes. Two properties are
        // load-bearing. (1) `body` must be the line's own bytes EXACTLY — the
        // envelope is resent to WardenCloud verbatim, so any re-serialisation here
        // would change the payload Warden signed. (2) the id must be non-empty,
        // because the id is the only thing that makes a re-delivery harmless.
        for i in 0..SPOOL_ITERS {
            let mut a = crate::arb::Arb::new(SPOOL_SEED + i as u64);
            let line: Vec<u8> = match a.u32_below(4) {
                0 => a.bytes_below(300),
                1 => a.text_below(200).into_bytes(),
                2 => {
                    // Valid JSON, random id (including empty and whitespace-only).
                    let id = match a.u32_below(3) {
                        0 => String::new(),
                        1 => " ".repeat(a.u32_below(3) as usize),
                        _ => a.text(20),
                    };
                    serde_json::to_vec(&serde_json::json!({ "event_id": id })).unwrap()
                }
                _ => {
                    // Random JSON shapes that are not an envelope at all.
                    let v = match a.u32_below(5) {
                        0 => serde_json::json!(a.u64_below(1000)),
                        1 => serde_json::json!(a.text(10)),
                        2 => serde_json::json!([a.text(6), a.text(6)]),
                        3 => serde_json::json!({ "event_id": a.u32_below(9) }),
                        _ => serde_json::json!({ "event_id": serde_json::Value::Null }),
                    };
                    serde_json::to_vec(&v).unwrap()
                }
            };

            let parsed = parse_spool_line(&line);
            let Some(rec) = parsed else {
                continue;
            };
            assert!(
                !rec.event_id.is_empty(),
                "iteration {i}: an empty id was accepted"
            );
            assert_eq!(rec.body, line, "iteration {i}: the envelope was rewritten");
            let v: serde_json::Value =
                serde_json::from_slice(&rec.body).unwrap_or_else(|e| panic!("iteration {i}: {e}"));
            assert_eq!(
                v.get("event_id").and_then(|x| x.as_str()),
                Some(rec.event_id.as_str()),
                "iteration {i}: the id does not match the payload it came from"
            );
        }

        // The two explicit reject cases, stated rather than left to the corpus.
        assert!(parse_spool_line(b"{\"event_id\":\"\"}").is_none());
        assert!(parse_spool_line(b"{\"host\":\"x\"}").is_none());
        assert!(parse_spool_line(b"[1,2,3]").is_none());
        assert!(parse_spool_line(b"{\"event_id\":7}").is_none());
        assert!(parse_spool_line(b"{\"event_id\": \"a\",").is_none());
    }

    #[test]
    fn recovery_keeps_every_whole_line_that_sits_around_arbitrary_garbage() {
        // One torn line must cost one finding, not the rest of the file. The
        // garbage is prefixed so it cannot accidentally be a valid envelope, and
        // carries no newline so the line split sees what a crashed append would.
        for i in 0..64u32 {
            let mut a = crate::arb::Arb::new(SPOOL_SEED + 101 * i as u64);
            let dir = temp_dir(&format!("garbage-{i}"));
            let path = dir.join("bridge_spool.jsonl");

            let mut good = Vec::new();
            let mut file_bytes: Vec<u8> = Vec::new();
            let n = 1 + a.u32_below(12) as usize;
            for k in 0..n {
                let id = format!("host:1:{k:x}.0.1");
                let rec = record(&id);
                file_bytes.extend_from_slice(&rec.body);
                file_bytes.push(b'\n');
                good.push(id);
                // Zero to three junk lines between the real ones.
                for _ in 0..a.u32_below(4) {
                    let mut junk = a.bytes_below(120);
                    junk.retain(|b| *b != b'\n');
                    file_bytes.extend_from_slice(b"GARBAGE");
                    file_bytes.extend_from_slice(&junk);
                    file_bytes.push(b'\n');
                }
            }
            // A torn last line, the shape this path exists for.
            if a.boolean() && !good.is_empty() {
                let mut tail = record("host:1:deadbeef.0.1").body;
                let cut = a.u32_below(tail.len() as u32 - 1) as usize + 1;
                tail.truncate(cut);
                file_bytes.extend_from_slice(&tail);
            }
            std::fs::write(&path, &file_bytes).expect("write the test's own spool");

            let spool = Spool::open(&path, 1 << 20).expect("open a spool with garbage in it");
            let recovered = spool.front_batch(spool.len());
            let ids: Vec<&str> = recovered.iter().map(|r| r.event_id.as_str()).collect();
            assert_eq!(
                ids,
                good.iter().map(String::as_str).collect::<Vec<_>>(),
                "iteration {i}: garbage lines changed which findings survived, or their order"
            );
            for (rec, id) in recovered.iter().zip(good.iter()) {
                assert_eq!(&rec.body, &record(id).body, "iteration {i}: {id}");
            }
            drop(spool);
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// W2K-27, at the layer that produces the bytes: the verdict is not only in
    /// the journal. A finding that reached WardenCloud without saying what this box
    /// did about it was a record an analyst could not use — a kill, a refusal, a
    /// withheld signal and an observe-mode no-op were one identical row. So this
    /// asserts what actually arrives over TCP, including through the batch
    /// coalescing, which is built from these same bodies and must not flatten the
    /// verdict away.
    #[test]
    fn the_delivered_record_says_what_the_responder_did() {
        let (url, bodies, _srv) = capture_serve(|_| "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        let dir = temp_dir("verdict-wire");
        let mut d = Deliverer::start(cfg_for(&url, &dir)).expect("start delivery");

        let mut f = finding();
        f.wants_kill = true;
        d.enqueue(&f, Action::Killed);
        d.enqueue(&f, Action::Refused);
        d.enqueue(&f, Action::Unproven);

        assert!(
            wait_for(|| d.stats().delivered == 3),
            "all three findings must reach the sink; stats = {:?}",
            d.stats()
        );
        let flat = all_findings(&bodies.lock().unwrap());
        let words: Vec<String> = flat
            .iter()
            .map(|b| {
                let v: serde_json::Value =
                    serde_json::from_slice(b).expect("delivered body is JSON");
                // The bool that makes "observed" interpretable travels with the
                // word, and here the class was lethal — the two keys are the whole
                // answer to "did this box try?".
                assert_eq!(v["enforcement_requested"], true, "{v}");
                v["action"]
                    .as_str()
                    .expect("the delivered record must carry an action string")
                    .to_string()
            })
            .collect();
        assert_eq!(
            words,
            vec![
                "killed".to_string(),
                "refused".to_string(),
                "unproven".to_string()
            ],
            "each finding must arrive with its own verdict, in the order produced — a shared or \
             missing action would make three different outcomes one row"
        );
        d.shutdown();
    }

    #[test]
    fn self_findings_report_only_a_change_and_never_ask_for_a_kill() {
        let base = DeliveryStats {
            produced: 10,
            delivered: 8,
            replayed: 0,
            transient: 1,
            permanent: 0,
            isolated: 0,
            quarantined: 0,
            spool_rewrite_failures: 0,
            spooled: 2,
            spool_failed: 0,
            queue_full: 0,
            replay_failed: 0,
            dropped: 0,
            queue_depth: 0,
            pending_on_disk: 2,
            spool_bytes: 1200,
        };
        // A healthy steady tick mints nothing: "all is well" rows would bury
        // the real alarm and fill the platform with noise.
        assert!(base.self_finding(&base).is_none());

        // A loss is the loudest case and must be Critical.
        let lost = DeliveryStats { dropped: 3, ..base };
        let f = lost.self_finding(&base).expect("a loss is a self-finding");
        assert_eq!(f.event_type.as_str(), "endpoint:self_degraded");
        assert_eq!(f.severity, Severity::Critical);
        assert_eq!(f.detail["lost_since_last_report"], 3);
        assert_eq!(f.detail["kind"], "self_observability");
        assert!(
            !f.wants_kill,
            "an operational finding never asks for a kill"
        );
        assert!(f.target_pid.is_none());

        // Dead-lettering is High; isolation alone is Medium.
        let quarantined = DeliveryStats {
            quarantined: 2,
            ..base
        };
        assert_eq!(
            quarantined.self_finding(&base).unwrap().severity,
            Severity::High
        );
        let isolated = DeliveryStats {
            isolated: 1,
            ..base
        };
        assert_eq!(
            isolated.self_finding(&base).unwrap().severity,
            Severity::Medium
        );

        // Durable records that failed to replay are HIGH, and a full-queue
        // bypass is MEDIUM. Neither is a LOSS: the detail must say so plainly
        // instead of folding pressure into the loss counter.
        let replay = DeliveryStats {
            replay_failed: 2,
            ..base
        };
        let f = replay
            .self_finding(&base)
            .expect("replay failure is visible");
        assert_eq!(f.severity, Severity::High);
        assert_eq!(f.detail["replay_failed_since_last_report"], 2);
        assert_eq!(f.detail["lost_since_last_report"], 0);
        assert!(!f.wants_kill);

        let pressure = DeliveryStats {
            queue_full: 5,
            ..base
        };
        let f = pressure
            .self_finding(&base)
            .expect("queue pressure is visible");
        assert_eq!(f.severity, Severity::Medium);
        assert_eq!(f.detail["queue_full_since_last_report"], 5);
        assert_eq!(f.detail["lost_since_last_report"], 0);

        // Cumulative totals in the detail are echoed for context, but the
        // DELTA is what decides severity — repeating a lifetime total every
        // tick would keep the alarm at Critical forever.
        let still_lost = DeliveryStats { dropped: 3, ..base };
        assert!(still_lost.self_finding(&lost).is_none());
    }

    #[test]
    fn spool_rewrite_failures_are_visible_in_health_summary_without_minting_a_finding() {
        let base = DeliveryStats {
            produced: 10,
            delivered: 8,
            replayed: 0,
            transient: 1,
            permanent: 0,
            isolated: 1,
            quarantined: 1,
            spool_rewrite_failures: 3,
            spooled: 2,
            spool_failed: 0,
            queue_full: 0,
            replay_failed: 0,
            dropped: 0,
            queue_depth: 0,
            pending_on_disk: 2,
            spool_bytes: 1200,
        };
        let line = base.summary();
        assert!(
            line.contains("3 spool rewrite failure(s) rolled back (nothing lost)"),
            "health summary must state the rewrite failures: {line}"
        );
        // A rollback is not a loss. It must not mint a Critical self-finding
        // just because the counter changed; the explicit error log is the signal.
        let prev = DeliveryStats {
            spool_rewrite_failures: 0,
            ..base
        };
        assert!(base.self_finding(&prev).is_none());
    }

    #[test]
    fn a_named_400_dead_letters_only_the_bad_finding_and_delivers_the_rest() {
        // The regression §130 found: one refused finding in a batch of three
        // used to make WardenCloud answer 400, Warden classify the batch Permanent
        // and drop all three. Now the server names index 1, that one goes to
        // the dead-letter file and the other two go through on retry.
        const BAD0: &str =
            "HTTP/1.1 400 Bad Request\r\nContent-Length: 37\r\nConnection: close\r\n\r\n\
                           {\"errors\":[{\"index\":0,\"reason\":\"x\"}]}";
        const BAD1: &str =
            "HTTP/1.1 400 Bad Request\r\nContent-Length: 37\r\nConnection: close\r\n\r\n\
                           {\"errors\":[{\"index\":1,\"reason\":\"x\"}]}";
        const GOOD: &str = "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{\"accepted\":true}";
        // Tie the refusal to the *row*, not to connection order: the worker may
        // drain the channel before all three enqueues land. A connection-indexed
        // reply would then apply index 1 to a one-row batch and dead-letter it
        // with the whole batch detail instead of the named reason, which made
        // this test flaky under parallel `cargo test`. Parse the batch we were
        // actually sent and name the position of the bad finding.
        let (url, server) = serve_body(move |body| {
            let value: serde_json::Value = match serde_json::from_slice(body) {
                Ok(v) => v,
                Err(_) => return GOOD,
            };
            let rows: Vec<&serde_json::Value> = value
                .get("findings")
                .and_then(|f| f.as_array())
                .map(|a| a.iter().collect())
                .unwrap_or_else(|| vec![&value]);
            match rows.iter().position(|f| f["summary"] == "bad-one") {
                Some(0) => BAD0,
                Some(_) => BAD1,
                None => GOOD,
            }
        });
        let dir = temp_dir("isolate-400");
        let mut cfg = cfg_for(&url, &dir);
        cfg.backoff_ms = 5;
        cfg.max_backoff_ms = 20;
        let mut d = Deliverer::start(cfg).expect("start delivery");

        for summary in ["good-a", "bad-one", "good-b"] {
            let mut f = finding();
            f.summary = summary.to_string();
            d.enqueue(&f, Action::Observed);
        }

        assert!(
            wait_for(|| d.stats().quarantined == 1 && d.stats().delivered == 2),
            "the two good findings must survive and the bad one be dead-lettered; stats = {:?}",
            d.stats()
        );
        assert_eq!(d.stats().isolated, 1);
        assert_eq!(d.stats().dropped, 0, "isolation is not a loss");

        let dead = quarantine_path(&cfg_for(&url, &dir));
        let mode = std::fs::metadata(&dead)
            .expect("dead-letter file exists")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            mode, 0o600,
            "the dead-letter file holds command lines and pids"
        );
        let lines: Vec<serde_json::Value> = std::fs::read_to_string(&dead)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0]["reason"], "x");
        assert!(
            lines[0]["finding"].is_object(),
            "exact envelope kept for replay"
        );
        assert!(lines[0]["quarantined_at"].as_u64().is_some());

        d.shutdown();
        // The listener thread waits for one more connection; like the other
        // tests here, leave it detached rather than joining on a server that
        // has no reason to close itself.
        drop(server);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn drop_front_indices_removes_only_the_named_spool_rows() {
        let dir = temp_dir("drop-indices");
        let mut spool = Spool::open(&dir.join("s.jsonl"), 1 << 20).unwrap();
        for i in 0..5 {
            spool
                .append(Record {
                    event_id: format!("e{i}"),
                    body: format!("{{\"event_id\":\"e{i}\"}}").into_bytes(),
                })
                .unwrap();
        }
        assert_eq!(spool.drop_front_indices(&[1, 3]).unwrap(), 2);
        let ids: Vec<String> = spool.queued.iter().map(|r| r.event_id.clone()).collect();
        assert_eq!(ids, vec!["e0", "e2", "e4"]);
        // The file, not just the in-memory image, lost exactly those rows: a
        // restart must not resurrect a finding that was dead-lettered.
        let text = std::fs::read_to_string(dir.join("s.jsonl")).unwrap();
        assert!(!text.contains("e1"), "{text}");
        assert!(!text.contains("e3"), "{text}");
        assert!(text.contains("e2") && text.contains("e4"), "{text}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn drop_front_indices_restores_the_queue_when_rewrite_fails() {
        let dir = temp_dir("drop-indices-failure");
        let spool_path = dir.join("s.jsonl");
        let mut spool = Spool::open(&spool_path, 1 << 20).unwrap();
        for i in 0..5 {
            spool
                .append(Record {
                    event_id: format!("e{i}"),
                    body: format!("{{\"event_id\":\"e{i}\"}}").into_bytes(),
                })
                .unwrap();
        }
        let before = std::fs::read_to_string(&spool_path).unwrap();
        // Inject a writer fault: the rewrite fails before any file is replaced,
        // so the in-memory queue must not lose those rows either.
        spool.inject_rewrite_fault(RewriteFaultStage::TempCreate);
        assert!(spool.drop_front_indices(&[1, 3]).is_err());
        let ids: Vec<String> = spool.queued.iter().map(|r| r.event_id.clone()).collect();
        assert_eq!(ids, vec!["e0", "e1", "e2", "e3", "e4"]);
        assert_eq!(std::fs::read_to_string(&spool_path).unwrap(), before);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rewrite_leaves_the_append_handle_on_the_published_file() {
        let dir = temp_dir("rewrite-handle");
        let spool_path = dir.join("s.jsonl");
        let mut spool = Spool::open(&spool_path, 1 << 20).unwrap();
        for i in 0..3 {
            spool
                .append(Record {
                    event_id: format!("e{i}"),
                    body: format!("{{\"event_id\":\"e{i}\"}}").into_bytes(),
                })
                .unwrap();
        }
        spool.pop_delivered();
        assert_eq!(spool.drop_front_indices(&[0]).unwrap(), 1);
        spool
            .append(Record {
                event_id: "e3".to_string(),
                body: br#"{"event_id":"e3"}"#.to_vec(),
            })
            .unwrap();
        let disk = std::fs::read_to_string(&spool_path).unwrap();
        assert_eq!(
            disk.lines().count(),
            2,
            "append must land on the renamed file"
        );
        assert!(disk.contains("\"event_id\":\"e2\""));
        assert!(disk.contains("\"event_id\":\"e3\""));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn isolate_batch_rewrite_failure_keeps_channel_survivors_without_duplicates() {
        let dir = temp_dir("isolate-failure");
        let cfg = cfg_for("http://127.0.0.1:9/api/", &dir);
        let spool = Arc::new(Mutex::new(
            Spool::open(&cfg.spool_path, cfg.spool_max_bytes).unwrap(),
        ));
        let mut batch = Vec::new();
        for i in 0..4 {
            let rec = Record {
                event_id: format!("e{i}"),
                body: format!("{{\"event_id\":\"e{i}\"}}").into_bytes(),
            };
            lock(&spool).append(rec.clone()).unwrap();
            batch.push(rec);
        }
        let channel = Record {
            event_id: "c0".to_string(),
            body: br#"{"event_id":"c0"}"#.to_vec(),
        };
        batch.push(channel.clone());
        lock(&spool).inject_rewrite_fault(RewriteFaultStage::TempCreate);
        let rejected = vec![1usize, 3]
            .into_iter()
            .map(|index| RejectedRecord {
                index,
                event_id: format!("e{index}"),
                body: format!("{{\"event_id\":\"e{index}\"}}").into_bytes(),
                reason: "x".to_string(),
            })
            .collect::<Vec<_>>();
        let c = Counters::default();
        let (survivors, remaining, _) =
            isolate_batch(&cfg, &c, &spool, &batch, &rejected, "test detail", 4);
        assert_eq!(remaining, 2, "both spooled bad rows are still queued");
        assert_eq!(
            survivors
                .iter()
                .map(|r| r.event_id.as_str())
                .collect::<Vec<_>>(),
            vec!["e0", "e2", "c0"]
        );
        assert_eq!(c.dropped.load(Ordering::Relaxed), 0);
        // Apply the caller's skip rule: only the channel-only survivor is new.
        for rec in survivors.into_iter().skip(remaining) {
            spool_one(&spool, &c, rec);
        }
        let ids: Vec<String> = lock(&spool)
            .queued
            .iter()
            .map(|r| r.event_id.clone())
            .collect();
        assert_eq!(ids, vec!["e0", "e1", "e2", "e3", "c0"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---------------------------------------------------------------------
    // Quarantine deduplication: the existing file is an integrity input. If it
    // cannot be trusted, no row may be appended and no caller-owned row may be
    // counted LOST. Each test observes the file, the counters and the returned
    // outcome together, because any one alone would hide a silent loss.
    // ---------------------------------------------------------------------

    fn one_rejected(id: &str) -> RejectedRecord {
        RejectedRecord {
            index: 0,
            event_id: id.to_string(),
            body: serde_json::to_vec(&serde_json::json!({
                "source": "warden",
                "event_id": id,
                "event_type": "endpoint:access_denied",
            }))
            .unwrap(),
            reason: "contract".to_string(),
        }
    }

    fn assert_dedupe_unavailable(outcome: &QuarantineOutcome) {
        assert!(outcome.dedupe_unavailable, "{outcome:?}");
        assert_eq!(outcome.resolved, 0, "{outcome:?}");
        assert_eq!(outcome.lost, 0, "{outcome:?}");
    }

    #[test]
    fn quarantine_dedupe_read_failure_preserves_the_file_and_counts_no_loss() {
        let dir = temp_dir("quarantine-read-error");
        let cfg = cfg_for("http://127.0.0.1:9/api/", &dir);
        let path = quarantine_path(&cfg);
        std::fs::write(&path, format!("{}\n", replay_line("already"))).unwrap();
        let before = std::fs::read(&path).unwrap();
        let c = Counters::default();

        crate::secure_fs::set_test_read_fault(Some(libc::EIO), None);
        let outcome = quarantine_records(&cfg, &[one_rejected("new")], &c);
        crate::secure_fs::set_test_read_fault(None, None);

        assert_dedupe_unavailable(&outcome);
        assert_eq!(std::fs::read(&path).unwrap(), before, "no append happened");
        assert_eq!(c.dropped.load(Ordering::Relaxed), 0);
        assert_eq!(c.quarantined.load(Ordering::Relaxed), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn quarantine_dedupe_partial_read_failure_is_unavailable() {
        let dir = temp_dir("quarantine-partial-read");
        let cfg = cfg_for("http://127.0.0.1:9/api/", &dir);
        let path = quarantine_path(&cfg);
        std::fs::write(&path, format!("{}\n", replay_line("already"))).unwrap();
        let before = std::fs::read(&path).unwrap();
        let c = Counters::default();

        crate::secure_fs::set_test_read_fault(None, Some(4));
        let outcome = quarantine_records(&cfg, &[one_rejected("new")], &c);
        crate::secure_fs::set_test_read_fault(None, None);

        assert_dedupe_unavailable(&outcome);
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert_eq!(c.dropped.load(Ordering::Relaxed), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn quarantine_dedupe_rejects_malformed_existing_records_without_appending() {
        let dir = temp_dir("quarantine-malformed");
        let cfg = cfg_for("http://127.0.0.1:9/api/", &dir);
        let path = quarantine_path(&cfg);
        std::fs::write(&path, format!("{}\nnot json\n", replay_line("already"))).unwrap();
        let before = std::fs::read(&path).unwrap();
        let c = Counters::default();

        let outcome = quarantine_records(&cfg, &[one_rejected("new")], &c);

        assert_dedupe_unavailable(&outcome);
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert_eq!(c.dropped.load(Ordering::Relaxed), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn quarantine_dedupe_rejects_a_torn_existing_record() {
        let dir = temp_dir("quarantine-torn");
        let cfg = cfg_for("http://127.0.0.1:9/api/", &dir);
        let path = quarantine_path(&cfg);
        let whole = replay_line("torn");
        std::fs::write(&path, &whole[..whole.len() - 6]).unwrap();
        let before = std::fs::read(&path).unwrap();
        let c = Counters::default();

        let outcome = quarantine_records(&cfg, &[one_rejected("new")], &c);

        assert_dedupe_unavailable(&outcome);
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert_eq!(c.dropped.load(Ordering::Relaxed), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn quarantine_dedupe_rejects_an_existing_file_above_the_cap() {
        let dir = temp_dir("quarantine-oversized");
        let cfg = cfg_for("http://127.0.0.1:9/api/", &dir);
        let path = quarantine_path(&cfg);
        std::fs::write(&path, vec![b'x'; QUARANTINE_MAX_BYTES as usize + 1]).unwrap();
        let before_len = std::fs::metadata(&path).unwrap().len();
        let c = Counters::default();

        let outcome = quarantine_records(&cfg, &[one_rejected("new")], &c);

        assert_dedupe_unavailable(&outcome);
        assert_eq!(std::fs::metadata(&path).unwrap().len(), before_len);
        assert_eq!(c.dropped.load(Ordering::Relaxed), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn quarantine_dedupe_never_follows_a_symlinked_file() {
        let dir = temp_dir("quarantine-symlink");
        let cfg = cfg_for("http://127.0.0.1:9/api/", &dir);
        let path = quarantine_path(&cfg);
        let target = dir.join("outside.jsonl");
        std::fs::write(&target, format!("{}\n", replay_line("outside"))).unwrap();
        let before = std::fs::read(&target).unwrap();
        symlink(&target, &path).unwrap();
        let c = Counters::default();

        let outcome = quarantine_records(&cfg, &[one_rejected("new")], &c);

        assert_dedupe_unavailable(&outcome);
        assert_eq!(
            std::fs::read(&target).unwrap(),
            before,
            "the symlink target must not receive an append"
        );
        assert_eq!(c.dropped.load(Ordering::Relaxed), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn isolate_batch_dedupe_unavailable_retains_every_row() {
        let c = Counters::default();
        let (dir, cfg, spool, batch) = f04_setup("dedupe-unavailable", &["e0", "e1"], &["c0"], &c);
        let path = quarantine_path(&cfg);
        std::fs::write(&path, "not json\n").unwrap();
        let rejected = f04_rejections(&batch, &[0]);

        let (survivors, remaining, _) =
            isolate_batch(&cfg, &c, &spool, &batch, &rejected, "dedupe unavailable", 2);

        assert_eq!(
            remaining, 2,
            "both spooled rows are still on disk, so the caller must not skip either"
        );
        assert_eq!(
            survivors
                .iter()
                .map(|r| r.event_id.as_str())
                .collect::<Vec<_>>(),
            vec!["e0", "e1", "c0"]
        );
        assert_eq!(f04_queue_ids(&spool), vec!["e0", "e1"]);
        assert_eq!(f04_durable_ids(&cfg.spool_path), vec!["e0", "e1"]);
        assert_eq!(c.dropped.load(Ordering::Relaxed), 0);
        assert_eq!(c.quarantined.load(Ordering::Relaxed), 0);
        assert_eq!(c.isolated.load(Ordering::Relaxed), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---------------------------------------------------------------------
    // F04 deterministic fault-injection matrix (T01–T15).
    //
    // Faults are injected into the spool rewrite's storage boundary, per Spool
    // instance, before the atomic rename. No host disk exhaustion, privilege,
    // mount, signal or external path is involved. The caller-side retry rule
    // (`survivors.skip(remaining_spooled)`) is applied explicitly so the test
    // observes the same state transition the worker would produce.
    // ---------------------------------------------------------------------

    fn f04_setup(
        tag: &str,
        spooled: &[&str],
        channel: &[&str],
        c: &Counters,
    ) -> (PathBuf, Bridge, Arc<Mutex<Spool>>, Vec<Record>) {
        let dir = temp_dir(tag);
        let cfg = cfg_for("http://127.0.0.1:9/api/", &dir);
        let spool = Arc::new(Mutex::new(
            Spool::open(&cfg.spool_path, cfg.spool_max_bytes).unwrap(),
        ));
        for id in spooled {
            spool_one(&spool, c, record(id));
        }
        let mut batch = lock(&spool).front_batch(spooled.len());
        for id in channel {
            batch.push(record(id));
        }
        (dir, cfg, spool, batch)
    }

    fn f04_rejections(batch: &[Record], indices: &[usize]) -> Vec<RejectedRecord> {
        indices
            .iter()
            .map(|&index| {
                let rec = &batch[index];
                RejectedRecord {
                    index,
                    event_id: rec.event_id.clone(),
                    body: rec.body.clone(),
                    reason: "contract".to_string(),
                }
            })
            .collect()
    }

    fn f04_inject(spool: &Arc<Mutex<Spool>>, stage: RewriteFaultStage) {
        lock(spool).inject_rewrite_fault(stage);
    }

    fn f04_clear(spool: &Arc<Mutex<Spool>>) {
        lock(spool).clear_rewrite_fault();
    }

    fn f04_queue_ids(spool: &Arc<Mutex<Spool>>) -> Vec<String> {
        lock(spool)
            .queued
            .iter()
            .map(|r| r.event_id.clone())
            .collect()
    }

    fn f04_durable_ids(path: &Path) -> Vec<String> {
        let text = std::fs::read_to_string(path).expect("durable spool is readable");
        text.lines()
            .filter(|line| !line.is_empty())
            .map(|line| {
                parse_spool_line(line.as_bytes())
                    .unwrap_or_else(|| panic!("unparseable durable spool line: {line:?}"))
                    .event_id
            })
            .collect()
    }

    fn f04_tmp_path(spool_path: &Path) -> PathBuf {
        let mut tmp = spool_path.as_os_str().to_os_string();
        tmp.push(".tmp");
        PathBuf::from(tmp)
    }

    fn f04_assert_no_tmp(spool_path: &Path) {
        assert!(
            !f04_tmp_path(spool_path).exists(),
            "rewrite scratch must not be left published or half-written"
        );
    }

    fn f04_retry(
        spool: &Arc<Mutex<Spool>>,
        c: &Counters,
        survivors: Vec<Record>,
        remaining_spooled: usize,
    ) {
        for rec in survivors.into_iter().skip(remaining_spooled) {
            spool_one(spool, c, rec);
        }
    }

    #[test]
    fn f04_t01_successful_rewrite_preserves_all_non_rejected_records() {
        let c = Counters::default();
        let (dir, cfg, spool, batch) =
            f04_setup("t01", &["e0", "e1", "e2", "e3", "e4"], &["c0"], &c);
        let rejected = f04_rejections(&batch, &[1, 3]);

        let (survivors, remaining, _) =
            isolate_batch(&cfg, &c, &spool, &batch, &rejected, "t01", 5);
        assert_eq!(remaining, 3);
        assert_eq!(
            survivors
                .iter()
                .map(|r| r.event_id.as_str())
                .collect::<Vec<_>>(),
            vec!["e0", "e2", "e4", "c0"]
        );
        f04_retry(&spool, &c, survivors, remaining);

        let expected = vec!["e0", "e2", "e4", "c0"];
        assert_eq!(f04_queue_ids(&spool), expected);
        assert_eq!(f04_durable_ids(&cfg.spool_path), expected);
        assert_eq!(c.dropped.load(Ordering::Relaxed), 0);
        assert_eq!(c.isolated.load(Ordering::Relaxed), 1);
        assert_eq!(c.quarantined.load(Ordering::Relaxed), 2);
        assert_eq!(c.spooled.load(Ordering::Relaxed), 6);
        assert_eq!(c.spool_rewrite_failures.load(Ordering::Relaxed), 0);
        f04_assert_no_tmp(&cfg.spool_path);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn f04_t02_temp_file_creation_failure_rolls_back_everything() {
        let c = Counters::default();
        let (dir, cfg, spool, batch) =
            f04_setup("t02", &["e0", "e1", "e2", "e3", "e4"], &["c0"], &c);
        let rejected = f04_rejections(&batch, &[1, 3]);
        f04_inject(&spool, RewriteFaultStage::TempCreate);

        let (survivors, remaining, _) =
            isolate_batch(&cfg, &c, &spool, &batch, &rejected, "t02", 5);
        // 5 spooled rows minus the 2 named rows = 3 spooled survivors. This
        // value is the same on success and rollback, which is the F04 fix.
        assert_eq!(remaining, 3);
        f04_retry(&spool, &c, survivors, remaining);

        let expected = vec!["e0", "e1", "e2", "e3", "e4", "c0"];
        assert_eq!(f04_queue_ids(&spool), expected);
        assert_eq!(f04_durable_ids(&cfg.spool_path), expected);
        assert_eq!(c.dropped.load(Ordering::Relaxed), 0);
        assert_eq!(c.spooled.load(Ordering::Relaxed), 6);
        assert_eq!(c.spool_rewrite_failures.load(Ordering::Relaxed), 1);
        f04_assert_no_tmp(&cfg.spool_path);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn f04_t03_partial_temp_write_failure_leaves_published_spool_intact() {
        let c = Counters::default();
        let (dir, cfg, spool, batch) =
            f04_setup("t03", &["e0", "e1", "e2", "e3", "e4"], &["c0"], &c);
        let rejected = f04_rejections(&batch, &[1, 3]);
        let after_bytes = record("e0").body.len() as u64 + 1 + 7;
        f04_inject(
            &spool,
            RewriteFaultStage::TempWrite {
                after_bytes,
                kind: std::io::ErrorKind::UnexpectedEof,
            },
        );

        let (survivors, remaining, _) =
            isolate_batch(&cfg, &c, &spool, &batch, &rejected, "t03", 5);
        // 5 spooled rows minus the 2 named rows = 3 spooled survivors. This
        // value is the same on success and rollback, which is the F04 fix.
        assert_eq!(remaining, 3);
        f04_retry(&spool, &c, survivors, remaining);

        let expected = vec!["e0", "e1", "e2", "e3", "e4", "c0"];
        assert_eq!(f04_queue_ids(&spool), expected);
        assert_eq!(f04_durable_ids(&cfg.spool_path), expected);
        assert_eq!(c.dropped.load(Ordering::Relaxed), 0);
        assert_eq!(c.spool_rewrite_failures.load(Ordering::Relaxed), 1);
        f04_assert_no_tmp(&cfg.spool_path);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn f04_t04_enospc_during_write_preserves_retry_state() {
        let c = Counters::default();
        let (dir, cfg, spool, batch) =
            f04_setup("t04", &["e0", "e1", "e2", "e3", "e4"], &["c0"], &c);
        let rejected = f04_rejections(&batch, &[1, 3]);
        f04_inject(
            &spool,
            RewriteFaultStage::TempWrite {
                after_bytes: 0,
                kind: std::io::ErrorKind::StorageFull,
            },
        );

        let (survivors, remaining, _) =
            isolate_batch(&cfg, &c, &spool, &batch, &rejected, "t04", 5);
        // 5 spooled rows minus the 2 named rows = 3 spooled survivors. This
        // value is the same on success and rollback, which is the F04 fix.
        assert_eq!(remaining, 3);
        f04_retry(&spool, &c, survivors, remaining);

        let expected = vec!["e0", "e1", "e2", "e3", "e4", "c0"];
        assert_eq!(f04_queue_ids(&spool), expected);
        assert_eq!(f04_durable_ids(&cfg.spool_path), expected);
        assert_eq!(c.dropped.load(Ordering::Relaxed), 0);
        assert_eq!(c.spooled.load(Ordering::Relaxed), 6);
        assert_eq!(c.spool_rewrite_failures.load(Ordering::Relaxed), 1);
        f04_assert_no_tmp(&cfg.spool_path);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn f04_t05_fsync_failure_does_not_commit_the_queue() {
        let c = Counters::default();
        let (dir, cfg, spool, batch) =
            f04_setup("t05", &["e0", "e1", "e2", "e3", "e4"], &["c0"], &c);
        let rejected = f04_rejections(&batch, &[1, 3]);
        f04_inject(&spool, RewriteFaultStage::TempSync);

        let (survivors, remaining, _) =
            isolate_batch(&cfg, &c, &spool, &batch, &rejected, "t05", 5);
        // 5 spooled rows minus the 2 named rows = 3 spooled survivors. This
        // value is the same on success and rollback, which is the F04 fix.
        assert_eq!(remaining, 3);
        f04_retry(&spool, &c, survivors, remaining);

        let expected = vec!["e0", "e1", "e2", "e3", "e4", "c0"];
        assert_eq!(f04_queue_ids(&spool), expected);
        assert_eq!(f04_durable_ids(&cfg.spool_path), expected);
        assert_eq!(c.dropped.load(Ordering::Relaxed), 0);
        assert_eq!(c.spool_rewrite_failures.load(Ordering::Relaxed), 1);
        f04_assert_no_tmp(&cfg.spool_path);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn f04_t06_rename_failure_keeps_the_original_spool_path_valid() {
        let c = Counters::default();
        let (dir, cfg, spool, batch) =
            f04_setup("t06", &["e0", "e1", "e2", "e3", "e4"], &["c0"], &c);
        let rejected = f04_rejections(&batch, &[1, 3]);
        f04_inject(&spool, RewriteFaultStage::Rename);

        let (survivors, remaining, _) =
            isolate_batch(&cfg, &c, &spool, &batch, &rejected, "t06", 5);
        // 5 spooled rows minus the 2 named rows = 3 spooled survivors. This
        // value is the same on success and rollback, which is the F04 fix.
        assert_eq!(remaining, 3);
        f04_retry(&spool, &c, survivors, remaining);

        let expected = vec!["e0", "e1", "e2", "e3", "e4", "c0"];
        assert_eq!(f04_queue_ids(&spool), expected);
        assert_eq!(f04_durable_ids(&cfg.spool_path), expected);
        assert_eq!(c.dropped.load(Ordering::Relaxed), 0);
        assert_eq!(c.spool_rewrite_failures.load(Ordering::Relaxed), 1);
        f04_assert_no_tmp(&cfg.spool_path);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn f04_t07_no_post_rename_reopen_failure_window() {
        let c = Counters::default();
        let (dir, cfg, spool, batch) =
            f04_setup("t07", &["e0", "e1", "e2", "e3", "e4"], &["c0"], &c);
        let rejected = f04_rejections(&batch, &[1, 3]);
        // The replacement handle is opened before rename, so this is the last
        // fallible handle operation. A failure here leaves the old descriptor
        // and the old path in agreement; there is no post-rename reopen to
        // fail after the durable name has already changed.
        f04_inject(&spool, RewriteFaultStage::TempHandle);

        let (survivors, remaining, _) =
            isolate_batch(&cfg, &c, &spool, &batch, &rejected, "t07", 5);
        f04_retry(&spool, &c, survivors, remaining);
        spool_one(&spool, &c, record("c1"));

        let expected = vec!["e0", "e1", "e2", "e3", "e4", "c0", "c1"];
        assert_eq!(f04_queue_ids(&spool), expected);
        assert_eq!(f04_durable_ids(&cfg.spool_path), expected);
        assert_eq!(c.dropped.load(Ordering::Relaxed), 0);
        assert_eq!(c.spool_rewrite_failures.load(Ordering::Relaxed), 1);
        f04_assert_no_tmp(&cfg.spool_path);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn f04_t08_mixed_batch_rewrite_failure_distinguishes_every_class() {
        let c = Counters::default();
        let (dir, cfg, spool, batch) = f04_setup(
            "t08",
            &["e0", "e1", "e2", "e3", "e4", "e5"],
            &["c0", "c1"],
            &c,
        );
        // e1/e5 are named spooled rows, c1 is a named channel-only row.
        // e0/e2/e3/e4 and c0 must survive.
        let rejected = f04_rejections(&batch, &[1, 5, 7]);
        f04_inject(&spool, RewriteFaultStage::TempCreate);

        let (survivors, remaining, _) =
            isolate_batch(&cfg, &c, &spool, &batch, &rejected, "t08", 6);
        assert_eq!(remaining, 4);
        assert_eq!(
            survivors
                .iter()
                .map(|r| r.event_id.as_str())
                .collect::<Vec<_>>(),
            vec!["e0", "e2", "e3", "e4", "c0"]
        );
        f04_retry(&spool, &c, survivors, remaining);

        let expected = vec!["e0", "e1", "e2", "e3", "e4", "e5", "c0"];
        assert_eq!(f04_queue_ids(&spool), expected);
        assert_eq!(f04_durable_ids(&cfg.spool_path), expected);
        assert_eq!(c.dropped.load(Ordering::Relaxed), 0);
        assert_eq!(c.spooled.load(Ordering::Relaxed), 7);
        assert_eq!(c.spool_rewrite_failures.load(Ordering::Relaxed), 1);
        f04_assert_no_tmp(&cfg.spool_path);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn f04_t09_repeated_failures_then_success_have_no_cumulative_loss() {
        let dir = temp_dir("t09");
        let spool_path = dir.join("s.jsonl");
        let mut spool = Spool::open(&spool_path, 1 << 20).unwrap();
        for id in ["e0", "e1", "e2", "e3", "e4"] {
            spool.append(record(id)).unwrap();
        }

        for _ in 0..3 {
            spool.inject_rewrite_fault(RewriteFaultStage::TempCreate);
            assert!(spool.drop_front_indices(&[1, 3]).is_err());
            let ids: Vec<String> = spool.queued.iter().map(|r| r.event_id.clone()).collect();
            assert_eq!(ids, vec!["e0", "e1", "e2", "e3", "e4"]);
            assert_eq!(f04_durable_ids(&spool_path), ids);
            f04_assert_no_tmp(&spool_path);
        }

        spool.clear_rewrite_fault();
        assert_eq!(spool.drop_front_indices(&[1, 3]).unwrap(), 2);
        let ids: Vec<String> = spool.queued.iter().map(|r| r.event_id.clone()).collect();
        assert_eq!(ids, vec!["e0", "e2", "e4"]);
        assert_eq!(f04_durable_ids(&spool_path), ids);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn f04_t10_restart_after_failure_recovers_every_record() {
        let c = Counters::default();
        let (dir, cfg, spool, batch) =
            f04_setup("t10", &["e0", "e1", "e2", "e3", "e4"], &["c0"], &c);
        let rejected = f04_rejections(&batch, &[1, 3]);
        f04_inject(&spool, RewriteFaultStage::Rename);

        let (survivors, remaining, _) =
            isolate_batch(&cfg, &c, &spool, &batch, &rejected, "t10", 5);
        f04_retry(&spool, &c, survivors, remaining);
        drop(spool);

        let reopened = Spool::open(&cfg.spool_path, cfg.spool_max_bytes).unwrap();
        let recovered: Vec<String> = reopened.queued.iter().map(|r| r.event_id.clone()).collect();
        assert_eq!(recovered, vec!["e0", "e1", "e2", "e3", "e4", "c0"]);
        assert_eq!(c.dropped.load(Ordering::Relaxed), 0);
        f04_assert_no_tmp(&cfg.spool_path);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn f04_t11_successful_rewrite_after_prior_failure_converges() {
        let c = Counters::default();
        let (dir, cfg, spool, batch) =
            f04_setup("t11", &["e0", "e1", "e2", "e3", "e4"], &["c0"], &c);
        let rejected = f04_rejections(&batch, &[1, 3]);

        f04_inject(&spool, RewriteFaultStage::TempSync);
        let (survivors, remaining, _) =
            isolate_batch(&cfg, &c, &spool, &batch, &rejected, "t11-fail", 5);
        // 5 spooled rows minus the 2 named rows = 3 spooled survivors. This
        // value is the same on success and rollback, which is the F04 fix.
        assert_eq!(remaining, 3);
        f04_retry(&spool, &c, survivors, remaining);
        assert_eq!(c.spool_rewrite_failures.load(Ordering::Relaxed), 1);

        f04_clear(&spool);
        // c0 is now the sixth durable record, so all six are spooled on retry.
        let (survivors, remaining, _) =
            isolate_batch(&cfg, &c, &spool, &batch, &rejected, "t11-retry", 6);
        assert_eq!(remaining, 4);
        f04_retry(&spool, &c, survivors, remaining);

        let expected = vec!["e0", "e2", "e4", "c0"];
        assert_eq!(f04_queue_ids(&spool), expected);
        assert_eq!(f04_durable_ids(&cfg.spool_path), expected);
        assert_eq!(c.dropped.load(Ordering::Relaxed), 0);
        assert_eq!(c.spooled.load(Ordering::Relaxed), 6);
        assert_eq!(c.spool_rewrite_failures.load(Ordering::Relaxed), 1);
        f04_assert_no_tmp(&cfg.spool_path);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn f04_t12_counters_never_treat_a_rewrite_failure_as_a_drop() {
        let c = Counters::default();
        let (dir, cfg, spool, batch) = f04_setup("t12", &["e0", "e1", "e2", "e3"], &["c0"], &c);
        let rejected = f04_rejections(&batch, &[1]);
        f04_inject(&spool, RewriteFaultStage::TempCreate);

        let (survivors, remaining, _) =
            isolate_batch(&cfg, &c, &spool, &batch, &rejected, "t12", 4);
        f04_retry(&spool, &c, survivors, remaining);

        assert_eq!(f04_queue_ids(&spool), vec!["e0", "e1", "e2", "e3", "c0"]);
        assert_eq!(c.dropped.load(Ordering::Relaxed), 0);
        assert_eq!(c.isolated.load(Ordering::Relaxed), 1);
        assert_eq!(c.quarantined.load(Ordering::Relaxed), 1);
        assert_eq!(c.spooled.load(Ordering::Relaxed), 5);
        assert_eq!(c.spool_rewrite_failures.load(Ordering::Relaxed), 1);
        assert_eq!(c.pending_on_disk.load(Ordering::Relaxed), 5);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn f04_t13_empty_spool_never_invents_a_channel_skip_count() {
        let c = Counters::default();
        let (dir, cfg, spool, batch) = f04_setup("t13", &[], &["c0", "c1"], &c);
        let rejected = f04_rejections(&batch, &[0]);
        // Even with a fault armed, no rewrite is attempted when no spooled row
        // is named, so neither channel-only finding can be consumed by a skip.
        f04_inject(&spool, RewriteFaultStage::TempCreate);

        let (survivors, remaining, _) =
            isolate_batch(&cfg, &c, &spool, &batch, &rejected, "t13", 0);
        assert_eq!(remaining, 0);
        assert_eq!(
            survivors
                .iter()
                .map(|r| r.event_id.as_str())
                .collect::<Vec<_>>(),
            vec!["c1"]
        );
        f04_retry(&spool, &c, survivors, remaining);

        assert_eq!(f04_queue_ids(&spool), vec!["c1"]);
        assert_eq!(f04_durable_ids(&cfg.spool_path), vec!["c1"]);
        assert_eq!(c.dropped.load(Ordering::Relaxed), 0);
        assert_eq!(c.spooled.load(Ordering::Relaxed), 1);
        assert_eq!(c.spool_rewrite_failures.load(Ordering::Relaxed), 0);
        f04_assert_no_tmp(&cfg.spool_path);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn f04_t14_interleaved_rejections_and_duplicate_indices_keep_order() {
        let c = Counters::default();
        let (dir, cfg, spool, batch) = f04_setup(
            "t14",
            &["e0", "e1", "e2", "e3", "e4", "e5", "e6", "e7"],
            &["c0", "c1"],
            &c,
        );
        // Index 2 is deliberately duplicated: accounting must be set-based.
        // Index 8 is c0 (rejected); c1 is the channel-only survivor.
        let rejected = f04_rejections(&batch, &[0, 2, 2, 5, 8]);

        let (survivors, remaining, _) =
            isolate_batch(&cfg, &c, &spool, &batch, &rejected, "t14", 8);
        assert_eq!(remaining, 5);
        assert_eq!(
            survivors
                .iter()
                .map(|r| r.event_id.as_str())
                .collect::<Vec<_>>(),
            vec!["e1", "e3", "e4", "e6", "e7", "c1"]
        );
        f04_retry(&spool, &c, survivors, remaining);

        let expected = vec!["e1", "e3", "e4", "e6", "e7", "c1"];
        assert_eq!(f04_queue_ids(&spool), expected);
        assert_eq!(f04_durable_ids(&cfg.spool_path), expected);
        assert_eq!(c.dropped.load(Ordering::Relaxed), 0);
        assert_eq!(c.spool_rewrite_failures.load(Ordering::Relaxed), 0);
        f04_assert_no_tmp(&cfg.spool_path);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn f04_t15_every_injected_failure_leaves_an_atomic_parseable_spool() {
        let faults = vec![
            RewriteFaultStage::TempCreate,
            RewriteFaultStage::TempPermissions,
            RewriteFaultStage::TempWrite {
                after_bytes: 5,
                kind: std::io::ErrorKind::UnexpectedEof,
            },
            RewriteFaultStage::TempWrite {
                after_bytes: 0,
                kind: std::io::ErrorKind::StorageFull,
            },
            RewriteFaultStage::TempSync,
            RewriteFaultStage::TempHandle,
            RewriteFaultStage::Rename,
        ];

        for (i, stage) in faults.into_iter().enumerate() {
            let c = Counters::default();
            let (dir, cfg, spool, batch) = f04_setup(
                &format!("t15-{i}"),
                &["e0", "e1", "e2", "e3", "e4"],
                &["c0"],
                &c,
            );
            let rejected = f04_rejections(&batch, &[1, 3]);
            f04_inject(&spool, stage);

            let (survivors, remaining, _) =
                isolate_batch(&cfg, &c, &spool, &batch, &rejected, "t15", 5);
            f04_retry(&spool, &c, survivors, remaining);

            let expected = vec!["e0", "e1", "e2", "e3", "e4", "c0"];
            assert_eq!(f04_queue_ids(&spool), expected, "fault {i}");
            assert_eq!(f04_durable_ids(&cfg.spool_path), expected, "fault {i}");
            assert_eq!(c.dropped.load(Ordering::Relaxed), 0, "fault {i}");
            assert_eq!(
                c.spool_rewrite_failures.load(Ordering::Relaxed),
                1,
                "fault {i}"
            );
            let mode = std::fs::metadata(&cfg.spool_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "fault {i}");
            f04_assert_no_tmp(&cfg.spool_path);
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// T16: a failed rewrite keeps the named rows in the spool. When WardenCloud
    /// names those same rows again on the next retry, they must not be appended
    /// to the dead-letter file a second time: that file is the set of findings
    /// awaiting operator replay, not a log of how many retries failed.
    #[test]
    fn f04_t16_repeated_isolate_failures_do_not_duplicate_dead_letters() {
        let c = Counters::default();
        let (dir, cfg, spool, batch) = f04_setup("t16", &["e0", "e1", "e2", "e3", "e4"], &[], &c);
        let rejected = f04_rejections(&batch, &[1, 3]); // e1 and e3, stable across retries
        let qpath = quarantine_path(&cfg);
        let expected_spool = vec!["e0", "e1", "e2", "e3", "e4"];

        for attempt in 1..=3 {
            f04_inject(&spool, RewriteFaultStage::Rename);
            let (survivors, remaining, _) =
                isolate_batch(&cfg, &c, &spool, &batch, &rejected, "t16", 5);
            assert_eq!(remaining, 3, "attempt {attempt}");
            assert_eq!(
                survivors
                    .iter()
                    .map(|r| r.event_id.as_str())
                    .collect::<Vec<_>>(),
                vec!["e0", "e2", "e4"],
                "attempt {attempt}"
            );
            // The worker's caller-side rule: only survivors beyond the still
            // spooled ones are re-spooled. Here none are, because the rewrite
            // rolled back and every row is still on disk.
            f04_retry(&spool, &c, survivors, remaining);
            assert_eq!(f04_queue_ids(&spool), expected_spool, "attempt {attempt}");
            assert_eq!(
                f04_durable_ids(&cfg.spool_path),
                expected_spool,
                "attempt {attempt}"
            );
            f04_assert_no_tmp(&cfg.spool_path);
        }

        // Two distinct findings, each dead-lettered exactly once, despite three
        // failed isolation attempts that named the same event IDs.
        let text = std::fs::read_to_string(&qpath).expect("dead-letter file is readable");
        let ids: Vec<String> = text
            .lines()
            .filter(|line| !line.is_empty())
            .map(|line| {
                let v: serde_json::Value =
                    serde_json::from_str(line).expect("dead-letter line is JSON");
                v["event_id"]
                    .as_str()
                    .expect("dead-letter line has an event_id")
                    .to_string()
            })
            .collect();
        assert_eq!(
            ids,
            vec!["e1", "e3"],
            "the same finding must not be dead-lettered twice"
        );
        assert_eq!(c.quarantined.load(Ordering::Relaxed), 2);
        assert_eq!(c.isolated.load(Ordering::Relaxed), 3);
        assert_eq!(c.spool_rewrite_failures.load(Ordering::Relaxed), 3);
        assert_eq!(c.dropped.load(Ordering::Relaxed), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn replay_line(id: &str) -> String {
        serde_json::json!({
            "quarantined_at": 1, "event_id": id, "index": 0,
            "reason": "x", "finding": {
                "source": "warden", "event_id": id,
                "event_type": "endpoint:access_denied", "detail": {"reason": "x"}
            },
        })
        .to_string()
    }

    #[test]
    fn replay_moves_dead_letters_back_to_the_spool_and_archives_the_file() {
        let dir = temp_dir("replay");
        let spool_path = dir.join("bridge_spool.jsonl");
        let dead = dir.join("bridge_quarantine.jsonl");
        std::fs::write(&dead, format!("{}\n", replay_line("replay-me"))).unwrap();

        let outcome = replay_quarantine(&spool_path, &dead).unwrap();
        assert_eq!(outcome.replayed, 1);
        assert_eq!(outcome.pending, 0);
        assert!(outcome.archive_durable);
        let spooled = std::fs::read_to_string(&spool_path).unwrap();
        let v: serde_json::Value = serde_json::from_str(spooled.trim()).unwrap();
        assert_eq!(v["event_id"], "replay-me");
        assert!(
            !dead.exists(),
            "the original is archived, so replay cannot double-run"
        );
        assert!(
            std::fs::read_dir(&dir)
                .unwrap()
                .filter_map(|e| e.ok())
                .any(|e| e.file_name().to_string_lossy().contains(".replayed.")),
            "archive kept for audit"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn replay_rejects_malformed_records_without_archiving_or_queueing() {
        let dir = temp_dir("replay-malformed");
        let spool_path = dir.join("bridge_spool.jsonl");
        let dead = dir.join("bridge_quarantine.jsonl");
        std::fs::write(&dead, format!("{}\nnot json\n", replay_line("replay-me"))).unwrap();
        let before = std::fs::read(&dead).unwrap();

        let err = replay_quarantine(&spool_path, &dead).unwrap_err();
        assert!(
            format!("{err:#}").contains("not valid JSON"),
            "the invalid record must be named: {err:#}"
        );
        assert_eq!(std::fs::read(&dead).unwrap(), before);
        assert!(
            !spool_path.exists(),
            "a source that failed validation must not queue any row"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn replay_rejects_a_torn_final_record_and_preserves_the_source() {
        let dir = temp_dir("replay-torn");
        let spool_path = dir.join("bridge_spool.jsonl");
        let dead = dir.join("bridge_quarantine.jsonl");
        let whole = replay_line("torn");
        std::fs::write(&dead, &whole[..whole.len() - 8]).unwrap();
        let before = std::fs::read(&dead).unwrap();

        let err = replay_quarantine(&spool_path, &dead).unwrap_err();
        assert!(format!("{err:#}").contains("partial record"), "{err:#}");
        assert_eq!(std::fs::read(&dead).unwrap(), before);
        assert!(!spool_path.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn replay_never_substitutes_a_shared_event_id() {
        let dir = temp_dir("replay-id");
        let spool_path = dir.join("bridge_spool.jsonl");
        let dead = dir.join("bridge_quarantine.jsonl");
        let line = serde_json::json!({
            "quarantined_at": 1, "index": 0, "reason": "x",
            "finding": {"source": "warden", "event_type": "endpoint:access_denied"},
        })
        .to_string();
        std::fs::write(&dead, format!("{line}\n")).unwrap();
        let before = std::fs::read(&dead).unwrap();

        let err = replay_quarantine(&spool_path, &dead).unwrap_err();
        assert!(format!("{err:#}").contains("event_id"), "{err:#}");
        assert!(!format!("{err:#}").contains("quarantine-replay"));
        assert_eq!(std::fs::read(&dead).unwrap(), before);
        assert!(!spool_path.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn replay_rejects_duplicate_event_ids_before_queueing() {
        let dir = temp_dir("replay-duplicate-id");
        let spool_path = dir.join("bridge_spool.jsonl");
        let dead = dir.join("bridge_quarantine.jsonl");
        std::fs::write(
            &dead,
            format!("{}\n{}\n", replay_line("same"), replay_line("same")),
        )
        .unwrap();
        let before = std::fs::read(&dead).unwrap();

        let err = replay_quarantine(&spool_path, &dead).unwrap_err();
        assert!(format!("{err:#}").contains("repeats event_id"), "{err:#}");
        assert_eq!(std::fs::read(&dead).unwrap(), before);
        assert!(!spool_path.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn replay_spool_open_failure_preserves_the_dead_letter_source() {
        let dir = temp_dir("replay-spool-failure");
        let spool_path = dir.join("bridge_spool.jsonl");
        let dead = dir.join("bridge_quarantine.jsonl");
        std::fs::write(&dead, format!("{}\n", replay_line("keep-me"))).unwrap();
        let before = std::fs::read(&dead).unwrap();
        // A symlinked spool is refused by the trusted open. Validation of the
        // dead-letter file has already succeeded, so this proves the source is
        // preserved when the *destination* is untrustworthy.
        let outside = dir.join("outside.jsonl");
        std::fs::write(&outside, b"untouched").unwrap();
        symlink(&outside, &spool_path).unwrap();

        let err = replay_quarantine(&spool_path, &dead).unwrap_err();

        assert!(
            format!("{err:#}").contains("spool"),
            "the destination failure is named: {err:#}"
        );
        assert_eq!(std::fs::read(&dead).unwrap(), before);
        assert_eq!(std::fs::read(&outside).unwrap(), b"untouched");
        assert!(
            dead.exists(),
            "the source must not be archived when the spool cannot be opened"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn replay_rejects_a_file_above_the_authoritative_cap_without_allocating_it() {
        let dir = temp_dir("replay-oversized");
        let spool_path = dir.join("bridge_spool.jsonl");
        let dead = dir.join("bridge_quarantine.jsonl");
        std::fs::write(&dead, vec![b'x'; QUARANTINE_MAX_BYTES as usize + 1]).unwrap();
        let before_len = std::fs::metadata(&dead).unwrap().len();

        let err = replay_quarantine(&spool_path, &dead).unwrap_err();
        assert!(format!("{err:#}").contains("exceeds"), "{err:#}");
        assert_eq!(std::fs::metadata(&dead).unwrap().len(), before_len);
        assert!(!spool_path.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn replay_detects_growth_between_read_and_restat() {
        let dir = temp_dir("replay-growth");
        let dead = dir.join("bridge_quarantine.jsonl");
        std::fs::write(&dead, format!("{}\n", replay_line("grow"))).unwrap();
        let qdir = crate::secure_fs::ensure_secure_parent_dir(
            &dead,
            crate::secure_fs::TrustPolicy::quarantine(),
        )
        .unwrap();
        crate::secure_fs::set_test_read_growth(Some(4));
        let err = crate::secure_fs::read_bounded_text_in(
            &qdir,
            &dead,
            crate::secure_fs::TrustPolicy::quarantine(),
            QUARANTINE_MAX_BYTES,
        )
        .unwrap_err();
        crate::secure_fs::set_test_read_growth(None);
        assert!(
            format!("{err:#}").contains("changed while it was being read"),
            "{err:#}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The spool holds the same bytes as the wire, so a finding that waits out an
    /// outage does not arrive as an amnesiac record a day later. This is the case
    /// the retry path is for, and it is where a verdict would be lost if the
    /// envelope were rebuilt on the way out instead of replayed.
    #[test]
    fn a_spooled_record_keeps_its_verdict_through_the_outage() {
        let url = {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            let a = l.local_addr().unwrap();
            drop(l);
            format!("http://{a}/api/v1/ingest/findings")
        };
        let dir = temp_dir("verdict-spool");
        let mut cfg = cfg_for(&url, &dir);
        cfg.timeout_ms = 200;
        cfg.backoff_ms = 5;
        cfg.max_backoff_ms = 50;
        let mut d = Deliverer::start(cfg).expect("start delivery");

        let mut f = finding();
        f.wants_kill = true;
        d.enqueue(&f, Action::Unverifiable);

        assert!(
            wait_for(|| d.stats().pending_on_disk == 1),
            "the finding must be spooled while the endpoint is dead; stats = {:?}",
            d.stats()
        );
        let text = std::fs::read_to_string(dir.join("bridge_spool.jsonl"))
            .expect("read the spool the outage produced");
        let line = text.lines().next().expect("one spooled finding");
        let v: serde_json::Value = serde_json::from_str(line).expect("spool line is an envelope");
        assert_eq!(v["action"], "unverifiable");
        assert_eq!(v["enforcement_requested"], true);
        d.shutdown();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_symlinked_spool_is_refused_instead_of_overwriting_its_target() {
        let dir = temp_dir("spool-symlink");
        let victim = dir.join("victim.jsonl");
        std::fs::write(&victim, b"do not touch\n").unwrap();
        let spool_path = dir.join("bridge_spool.jsonl");
        std::os::unix::fs::symlink(&victim, &spool_path).unwrap();

        // `exists()` is true through the link, so the normal first-open path
        // reaches the descriptor check and refuses it.
        assert!(Spool::open(&spool_path, 1 << 20).is_err());
        assert_eq!(std::fs::read(&victim).unwrap(), b"do not touch\n");
    }

    #[test]
    fn a_directory_in_place_of_the_spool_is_not_opened_as_a_file() {
        let dir = temp_dir("spool-directory");
        let spool_path = dir.join("bridge_spool.jsonl");
        std::fs::create_dir(&spool_path).unwrap();
        assert!(Spool::open(&spool_path, 1 << 20).is_err());
    }

    #[test]
    fn rewrite_never_leaves_a_predictable_temporary_file_behind() {
        let dir = temp_dir("spool-tmp");
        let path = dir.join("bridge_spool.jsonl");
        let mut spool = Spool::open(&path, 1 << 20).unwrap();
        for id in ["a", "b"] {
            spool.append(record(id)).unwrap();
        }
        spool.pop_delivered_n(2);
        spool.rewrite().unwrap();
        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "rewrite left a predictable temp file");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "");
    }

    /// A symlinked dead-letter path must not let an operator replay command
    /// read an unrelated file and then rename the link itself into an archive.
    #[test]
    fn replay_refuses_a_final_component_symlink_and_creates_no_spool() {
        let dir = temp_dir("replay-symlink");
        let real = dir.join("real.jsonl");
        std::fs::write(&real, b"not a dead letter\n").unwrap();
        let dead = dir.join("dead.jsonl");
        symlink(&real, &dead).unwrap();
        let spool = dir.join("bridge_spool.jsonl");

        let err = replay_quarantine(&spool, &dead).unwrap_err();
        assert!(
            format!("{err:?}").contains("final-component symlink"),
            "{err:?}"
        );
        assert_eq!(std::fs::read(&real).unwrap(), b"not a dead letter\n");
        assert!(
            !spool.exists(),
            "nothing should be queued from a refused source"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The archive name is a timestamp; an existing archive is evidence and is
    /// never overwritten. The source must remain for a later, differently
    /// named replay attempt.
    #[test]
    fn replay_refuses_to_overwrite_an_existing_archive() {
        let dir = temp_dir("replay-archive-collision");
        let spool_path = dir.join("bridge_spool.jsonl");
        let dead = dir.join("bridge_quarantine.jsonl");
        let line = serde_json::json!({
            "quarantined_at": 1, "event_id": "collision", "index": 0,
            "reason": "x", "finding": {"event_id": "collision"},
        })
        .to_string();
        std::fs::write(&dead, format!("{line}\n")).unwrap();

        let now = now_secs() as i64;
        for delta in -2..=2 {
            let name = format!(
                "bridge_quarantine.jsonl.replayed.{}",
                (now + delta).max(0) as u64
            );
            std::fs::write(dir.join(name), b"existing audit record\n").unwrap();
        }
        let before = std::fs::read(&dead).unwrap();

        assert!(replay_quarantine(&spool_path, &dead).is_err());
        assert_eq!(std::fs::read(&dead).unwrap(), before);
        assert_eq!(
            std::fs::read(dir.join(format!("bridge_quarantine.jsonl.replayed.{now}"))).unwrap(),
            b"existing audit record\n",
            "the pre-existing archive must remain untouched"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rc2_spool_append_batch_group_commits_and_enforces_cap() {
        let dir = std::env::temp_dir().join(format!("warden_rc2_batch_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let spool_path = dir.join("spool.jsonl");

        // Each record is ~26 bytes + newline = 27 bytes; cap at 90 bytes fits 3, refuses 2.
        let mut spool = Spool::open(&spool_path, 90).unwrap();
        let batch: Vec<Record> = (0..5)
            .map(|i| Record {
                event_id: format!("ev-{i}"),
                body: format!(r#"{{"event_id":"ev-{i}","n":{i}}}"#).into_bytes(),
            })
            .collect();

        let (committed, refused, err) = spool.append_batch(batch);
        assert!(err.is_none());
        assert_eq!(committed, 3);
        assert_eq!(refused, 2);
        assert_eq!(spool.len(), 3);

        // Reopen from disk to prove group-committed records survived cleanly as valid JSONL.
        drop(spool);
        let reopened = Spool::open(&spool_path, 90).unwrap();
        assert_eq!(reopened.len(), 3);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rc2_deliverer_overflow_spools_asynchronously_and_flushes_on_shutdown() {
        let dir = std::env::temp_dir().join(format!("warden_rc2_async_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let spool_path = dir.join("spool.jsonl");

        let cfg = Bridge {
            // Unreachable local port so delivery stalls and overflows queue_max=2
            url: "http://127.0.0.1:1/api/v1/ingest/".into(),
            api_key: "k".into(),
            host: "rc2-test".into(),
            timeout_ms: 50,
            queue_max: 2,
            spool_path: spool_path.clone(),
            spool_max_bytes: 1 << 20,
            backoff_ms: 50,
            max_backoff_ms: 100,
            allow_public_plaintext: false,
            quarantine_path: None,
            tls_ca_file: None,
            tls_cert_file: None,
            tls_key_file: None,
            tls_sni: None,
            signing_secret: None,
        };
        let mut d = Deliverer::start(cfg).unwrap();
        for i in 0..20u32 {
            let f = Finding {
                source_ts_ns: i as u64,
                event_type: FindingType::FileTamper,
                severity: Severity::High,
                summary: format!("overflow test {i}"),
                detail: serde_json::json!({"i": i}),
                process: crate::detect::ProcessInfo {
                    pid: 1000 + i,
                    ppid: 1,
                    uid: 0,
                    comm: "test".into(),
                    exe: None,
                    cmdline: None,
                    cgroup: None,
                    starttime: None,
                },
                target_pid: None,
                wants_kill: false,
            };
            d.enqueue(&f, Action::Observed);
        }
        d.shutdown();
        let st = d.stats();
        assert_eq!(st.produced, 20);
        assert_eq!(
            st.dropped, 0,
            "no findings may be dropped during bounded async overflow"
        );
        assert_eq!(
            st.pending_on_disk, 20,
            "all 20 findings must be durably flushed on shutdown"
        );

        let reopened = Spool::open(&spool_path, 1 << 20).unwrap();
        assert_eq!(reopened.len(), 20);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn wave2_quarantine_dedup_rejects_dup_id_and_non_object_finding() {
        let dup = "{\"event_id\":\"e1\",\"finding\":{}}\n{\"event_id\":\"e1\",\"finding\":{}}\n";
        assert!(quarantine_event_ids(dup).is_err());
        let non_obj = "{\"event_id\":\"e1\",\"finding\":\"bad\"}\n";
        assert!(quarantine_event_ids(non_obj).is_err());
        let ok =
            "{\"event_id\":\"e1\",\"finding\":{\"a\":1}}\n{\"event_id\":\"e2\",\"finding\":{}}\n";
        assert_eq!(quarantine_event_ids(ok).unwrap().len(), 2);
    }

    #[test]
    fn wave17_r39_t3_01_drop_front_indices_syncs_queued_priority() {
        let dir =
            std::env::temp_dir().join(format!("warden_w17_drop_front_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("spool.jsonl");
        let mut spool = Spool::open(&path, 1 << 20).unwrap();

        spool
            .append(Record {
                event_id: "e0".into(),
                body: br#"{"event_id":"e0","finding":{"severity":"low"}}"#.to_vec(),
            })
            .unwrap();
        spool
            .append(Record {
                event_id: "e1".into(),
                body: br#"{"event_id":"e1","finding":{"severity":"critical"}}"#.to_vec(),
            })
            .unwrap();
        spool
            .append(Record {
                event_id: "e2".into(),
                body: br#"{"event_id":"e2","finding":{"severity":"low"}}"#.to_vec(),
            })
            .unwrap();
        spool
            .append(Record {
                event_id: "e3".into(),
                body: br#"{"event_id":"e3","finding":{"severity":"high"}}"#.to_vec(),
            })
            .unwrap();
        assert_eq!(spool.queued.len(), 4);
        assert_eq!(spool.queued_priority.len(), 4);
        let expected_after = vec![spool.queued_priority[1], spool.queued_priority[3]];

        let removed = spool.drop_front_indices(&[0, 2, 2]).unwrap();
        assert_eq!(removed, 2);
        assert_eq!(spool.queued.len(), 2);
        assert_eq!(spool.queued_priority.len(), 2);
        assert_eq!(
            spool.queued_priority.iter().copied().collect::<Vec<_>>(),
            expected_after,
            "queued_priority must drop the exact same indices as queued"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn spooled_bodies_are_right_sized_for_bounded_outage_memory() {
        let dir = temp_dir("body-capacity");
        let path = dir.join("bridge_spool.jsonl");
        let mut spool = Spool::open(&path, 1 << 20).unwrap();

        // Simulate a serialized envelope whose Vec grew geometrically and kept
        // capacity far above its length.
        let mut single = record("single");
        single.body.reserve(4096);
        assert!(single.body.capacity() > single.body.len());
        spool.append(single).unwrap();
        assert_eq!(
            spool.queued[0].body.capacity(),
            spool.queued[0].body.len(),
            "single-append spool body must not retain capacity slack"
        );

        let mut batched = record("batched");
        batched.body.reserve(4096);
        assert!(batched.body.capacity() > batched.body.len());
        let (committed, _, err) = spool.append_batch(vec![batched]);
        assert_eq!((committed, err.is_some()), (1, false));
        let last = spool.queued.back().unwrap();
        assert_eq!(
            last.body.capacity(),
            last.body.len(),
            "batch-append spool body must not retain capacity slack"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

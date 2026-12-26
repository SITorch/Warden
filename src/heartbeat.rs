//! heartbeat.rs — the dead-man's-switch. Warden can't guarantee it survives a
//! determined attacker on the box; what it *can* do is make its own death
//! loud. A background thread pings an off-box collector every `interval_secs`.
//! A gap in that beat is the alarm — evaluated on the far side, where the
//! attacker on this host has no reach.
//!
//! Same cleartext-HTTP-at-the-edge stance as bridge.rs, and the same "never
//! block anything important" contract: the beat runs on its own thread and a
//! failed ping is logged, not fatal.
//!
//! AUTHENTICATION: an unauthenticated beat is forgeable — an attacker who reads
//! the collector URL out of warden.toml could POST fake "alive" beats to mask a
//! takedown. So when `secret` is set, each beat carries `seq`, `ts`, and an
//! HMAC-SHA256 over `host|seq|ts`; the collector verifies the MAC (origin) and
//! that `seq` strictly climbs (anti-replay). The seq is persisted 0600 so it
//! keeps climbing across restarts. The secret authenticates liveness; it is not
//! confidentiality — the beat body is not sensitive.

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, OnceLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::config::Heartbeat;
use crate::hmac::{hex, hmac_sha256};
use crate::tls::{TlsContext, TlsStream};

#[allow(clippy::large_enum_variant)]
enum HbStream {
    Plain(TcpStream),
    Tls(TlsStream),
}

impl Read for HbStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(s) => s.read(buf),
            Self::Tls(s) => s.read(buf),
        }
    }
}

impl Write for HbStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(s) => s.write(buf),
            Self::Tls(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Self::Plain(s) => s.flush(),
            Self::Tls(s) => s.flush(),
        }
    }
}

/// Spawn the heartbeat thread. Returns a handle whose `stop()` (or drop) ends
/// the loop cleanly. Ok(None) when no heartbeat is configured.
/// W8-M35: Process-local monotonic timestamp in nanoseconds (always >= 1) used
/// to couple heartbeat liveness to actual main event-loop progress.
pub fn monotonic_now_ns() -> u64 {
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    let epoch = EPOCH.get_or_init(Instant::now);
    (Instant::now().saturating_duration_since(*epoch).as_nanos() as u64).saturating_add(1)
}

/// W8-M35: Returns true if the main event loop has not recorded a tick for
/// more than `max(2 * interval, 2s)`, indicating a stalled/deadlocked main loop.
pub fn is_main_loop_stalled(last_tick_ns: u64, now_ns: u64, interval: Duration) -> bool {
    let threshold_ns = (interval.as_nanos() as u64)
        .saturating_mul(2)
        .max(2_000_000_000);
    now_ns.saturating_sub(last_tick_ns) > threshold_ns
}

#[allow(dead_code)]
pub fn spawn(cfg: Option<Heartbeat>, host: String) -> anyhow::Result<Option<HeartbeatHandle>> {
    spawn_with_liveness(cfg, host, None)
}

pub fn spawn_with_liveness(
    cfg: Option<Heartbeat>,
    host: String,
    main_loop_tick_ns: Option<Arc<AtomicU64>>,
) -> anyhow::Result<Option<HeartbeatHandle>> {
    let cfg = match cfg {
        Some(c) => c,
        None => return Ok(None),
    };
    // Validate URL, host, and API key at startup so typos/injections fail fast.
    let target = Target::parse(&cfg.url)?;
    if target.path.bytes().any(|b| b <= 0x20 || b == 0x7f) || !target.path.starts_with('/') {
        anyhow::bail!("heartbeat.url path contains unsafe control or whitespace bytes");
    }
    if target.host.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        anyhow::bail!("heartbeat.url host contains unsafe control or whitespace bytes");
    }
    if host.is_empty()
        || host
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'&' | b'#' | b'?' | b'/' | b'%' | b'|'))
    {
        anyhow::bail!("heartbeat host label contains unsafe control, pipe, or query characters");
    }
    if let Some(ref k) = cfg.api_key {
        if k.bytes().any(|b| b <= 0x20 || b == 0x7f) {
            anyhow::bail!("heartbeat.api_key contains control or whitespace bytes");
        }
    }
    let tls_ctx = match (
        cfg.tls_ca_file.as_deref(),
        cfg.tls_cert_file.as_deref(),
        cfg.tls_key_file.as_deref(),
    ) {
        (Some(ca), Some(cert), Some(key)) => Some(TlsContext::new(ca, cert, key)?),
        _ => None,
    };
    if cfg.url.to_ascii_lowercase().starts_with("https://") && tls_ctx.is_none() {
        anyhow::bail!(
            "heartbeat.url is https:// but mTLS material is missing: set tls_ca_file, tls_cert_file and tls_key_file"
        );
    }
    let has_secret = cfg.secret.as_deref().is_some_and(|s| !s.is_empty());
    if !has_secret {
        log::warn!(
            "heartbeat has no non-empty `secret` — beats are UNAUTHENTICATED and forgeable; \
             set heartbeat.secret and verify the MAC off-box"
        );
    }
    // Seed the monotonic sequence from the persisted value so a restart does not
    // replay low numbers the collector has already seen.
    let mut seq = match read_seq(&cfg.seq_file) {
        Ok(v) => v,
        Err(why) => {
            anyhow::bail!(
                "heartbeat: seq_file '{}' could not be read/parsed ({why}); refusing silent reset to 0 — \
                 operator must inspect/repair seq_file before beats are guaranteed monotonic",
                cfg.seq_file
            );
        }
    };
    let running = Arc::new(AtomicBool::new(true));
    let flag = running.clone();
    let broker_healthy = Arc::new(AtomicBool::new(true));
    let broker_healthy_thread = broker_healthy.clone();

    let handle = thread::Builder::new()
        .name("warden-heartbeat".into())
        .spawn(move || {
            let interval = Duration::from_secs(cfg.interval_secs.max(1));
            // W-03: report a persistence failure once, then only at debug — an
            // unwritable seq file would otherwise warn every interval for the
            // life of the process. Reset on success so a later break warns again.
            let mut persist_reported = false;
            let mut stall_reported = false;
            let mut broker_loss_reported = false;
            while flag.load(Ordering::Relaxed) {
                // R10-H-01: Never report healthy after privilege broker loss or disconnect.
                if !broker_healthy_thread.load(Ordering::Acquire) {
                    if !broker_loss_reported {
                        log::error!(
                            "heartbeat: broker_healthy=false — suppressing dead-man's-switch beat so off-box collector detects loss immediately"
                        );
                        broker_loss_reported = true;
                    }
                    let mut slept = Duration::ZERO;
                    let slice = Duration::from_millis(250);
                    while slept < interval && flag.load(Ordering::Relaxed) {
                        thread::sleep(slice);
                        slept += slice;
                    }
                    continue;
                }
                // W8-M35: Suppress dead-man's-switch beats if the main eBPF event
                // loop has stopped making forward progress (> 2x interval).
                if let Some(ref tick_atom) = main_loop_tick_ns {
                    let last = tick_atom.load(Ordering::Relaxed);
                    let now = monotonic_now_ns();
                    if is_main_loop_stalled(last, now, interval) {
                        if !stall_reported {
                            log::error!(
                                "heartbeat: main eBPF event loop stalled (no tick for >{}s) —                                  suppressing dead-man's-switch beat so off-box collector detects outage",
                                interval.as_secs().saturating_mul(2).max(2)
                            );
                            stall_reported = true;
                        }
                        let mut slept = Duration::ZERO;
                        let slice = Duration::from_millis(250);
                        while slept < interval && flag.load(Ordering::Relaxed) {
                            thread::sleep(slice);
                            slept += slice;
                        }
                        continue;
                    } else if stall_reported {
                        log::info!(
                            "heartbeat: main eBPF event loop resumed — restoring dead-man's-switch beats"
                        );
                        stall_reported = false;
                    }
                }
                seq = match seq.checked_add(1) {
                    Some(next) => next,
                    None => {
                        log::error!("heartbeat: sequence counter reached u64::MAX; wrapping to 1");
                        1
                    }
                };
                match persist_seq(&cfg.seq_file, seq) {
                    Ok(()) => persist_reported = false,
                    Err(why) if !persist_reported => {
                        log::warn!(
                            "heartbeat: the beat sequence is NOT being persisted — {why}. \
                             Beats keep being sent, but after a restart seq begins from the \
                             last value on disk and the collector's anti-replay may reject \
                             them until it climbs past what it already accepted (a false \
                             outage off-box). The default path sits under StateDirectory=warden."
                        );
                        persist_reported = true;
                    }
                    Err(why) => log::debug!("heartbeat: beat sequence still not persisted: {why}"),
                }
                // IP literals never get a configured domain name as SNI (matches bridge::tls_identity).
                let bare_host = target.host.split('%').next().unwrap_or(&target.host);
                let sni = if bare_host.parse::<std::net::IpAddr>().is_ok() {
                    target.host.as_str()
                } else {
                    cfg.tls_sni
                        .as_deref()
                        .filter(|s| !s.is_empty())
                        .unwrap_or(&target.host)
                };
                let tls_pair = tls_ctx.as_ref().map(|ctx| (ctx, sni));
                match beat_with_auth(
                    &target,
                    &host,
                    interval,
                    cfg.secret.as_deref().filter(|s| !s.is_empty()),
                    cfg.api_key.as_deref(),
                    tls_pair,
                    cfg.allow_public_plaintext,
                    seq,
                ) {
                    Ok(()) => log::debug!("heartbeat ok → {} (seq={seq})", crate::safe_log::redact_url_for_display(&cfg.url)),
                    Err(e) => log::warn!("heartbeat failed → {}: {e}", crate::safe_log::redact_url_for_display(&cfg.url)),
                }
                // Sleep in short slices so stop() is responsive, not blocked for
                // a whole interval.
                let mut slept = Duration::ZERO;
                let slice = Duration::from_millis(250);
                while slept < interval && flag.load(Ordering::Relaxed) {
                    thread::sleep(slice);
                    slept += slice;
                }
            }
            log::info!("heartbeat thread stopping");
        })?;

    Ok(Some(HeartbeatHandle {
        running,
        broker_healthy,
        join: Some(handle),
    }))
}

pub struct HeartbeatHandle {
    running: Arc<AtomicBool>,
    broker_healthy: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl HeartbeatHandle {
    /// R10-H-01: Mark broker health degraded immediately so the heartbeat
    /// thread stops sending healthy dead-man's-switch beats.
    pub fn set_broker_healthy(&self, healthy: bool) {
        self.broker_healthy.store(healthy, Ordering::Release);
    }

    pub fn broker_healthy(&self) -> bool {
        self.broker_healthy.load(Ordering::Acquire)
    }

    pub fn stop(&mut self) {
        self.running.store(false, Ordering::Relaxed);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

impl Drop for HeartbeatHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

struct Target {
    host: String,
    port: u16,
    path: String,
}

impl Target {
    fn parse(url: &str) -> anyhow::Result<Self> {
        let (rest, default_port) = if let Some(r) = url.strip_prefix("https://") {
            (r, 443u16)
        } else if let Some(r) = url.strip_prefix("http://") {
            (r, 80u16)
        } else {
            anyhow::bail!(
                "heartbeat.url must start with http:// or https:// (got {})",
                crate::safe_log::redact_url_for_display(url)
            );
        };
        let rest = rest.split('#').next().unwrap_or(rest);
        let (authority, path_raw) = match rest.find(['/', '?']) {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/"),
        };
        let path = if path_raw.starts_with('?') {
            format!("/{path_raw}")
        } else {
            path_raw.to_string()
        };
        let (host, port) = if let Some(after_open) = authority.strip_prefix('[') {
            let close = after_open.find(']').ok_or_else(|| {
                anyhow::anyhow!(
                    "unclosed IPv6 bracket in heartbeat.url: {}",
                    crate::safe_log::redact_url_for_display(url)
                )
            })?;
            let h = &after_open[..close];
            let tail = &after_open[close + 1..];
            let p = if tail.is_empty() {
                default_port
            } else if let Some(ps) = tail.strip_prefix(':') {
                ps.parse::<u16>()
                    .map_err(|_| anyhow::anyhow!("bad port in heartbeat.url: {ps}"))?
            } else {
                anyhow::bail!(
                    "unexpected trailing text after IPv6 literal in heartbeat.url: {}",
                    crate::safe_log::redact_url_for_display(url)
                );
            };
            (h.to_string(), p)
        } else if authority.matches(':').count() > 1 {
            anyhow::bail!(
                "unbracketed IPv6 literal in heartbeat.url: {} — write it as [addr]:port",
                crate::safe_log::redact_url_for_display(url)
            );
        } else {
            match authority.rsplit_once(':') {
                Some((h, p)) => (
                    h.to_string(),
                    p.parse::<u16>()
                        .map_err(|_| anyhow::anyhow!("bad port in heartbeat.url: {p}"))?,
                ),
                None => (authority.to_string(), default_port),
            }
        };
        if host.is_empty() {
            anyhow::bail!(
                "empty host in heartbeat.url: {}",
                crate::safe_log::redact_url_for_display(url)
            );
        }
        Ok(Target { host, port, path })
    }
}

fn pct_encode_query(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            use std::fmt::Write;
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}
/// this bounds a hostile or broken collector that streams without a CRLF.
const MAX_STATUS_BYTES: usize = 512;

/// The status code from an HTTP/1.x response's status line, if there is one.
///
/// Deliberately narrow: only `HTTP/<version> <code>` at the very start of the
/// line is accepted, with a code of exactly three ASCII digits (RFC 9112).
/// Anything else — an empty response, a non-HTTP banner, a truncated line, a
/// code with a sign or a pad — is `None`, which the caller treats as a failed
/// beat rather than a success. The strictness is the point: this value decides
/// whether a beat counts as alive, and a liveness signal that can be satisfied
/// by a proxy's stray text is worse than no signal.
fn parse_status(head: &[u8]) -> Option<u16> {
    let line_end = head
        .windows(2)
        .position(|w| w == b"\r\n")
        .unwrap_or(head.len());
    let line = std::str::from_utf8(&head[..line_end]).ok()?;
    let rest = line.strip_prefix("HTTP/")?;
    let mut parts = rest.split_whitespace();
    parts.next()?;
    let code = parts.next()?;
    if code.len() != 3 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    code.parse::<u16>().ok()
}

/// Resolution budget: the smaller of the caller's window and this cap. DNS
/// normally answers in milliseconds; a stalled resolver must not eat the whole
/// beat interval, and the cap keeps the failure mode at "one late beat".
const DNS_BUDGET_CAP: Duration = Duration::from_secs(5);

/// Ceiling on resolver threads stuck inside libc at once. `getaddrinfo` has no
/// timeout of its own (resolv.conf's options timeout/attempts are the only
/// bound) and a `std::thread` cannot be cancelled, so without this cap a
/// black-holed DNS server makes every beat detach another blocked thread.
const MAX_INFLIGHT_RESOLVERS: usize = 2;

static INFLIGHT_RESOLVERS: AtomicUsize = AtomicUsize::new(0);

/// One slot in the bounded resolver pool. The lookup thread holds it until libc
/// returns — however long that takes — so a wedged lookup costs a slot, never an
/// unbounded thread; a new beat that finds the pool full fails fast instead.
struct ResolverSlot;

impl ResolverSlot {
    fn try_acquire() -> Option<Self> {
        let mut current = INFLIGHT_RESOLVERS.load(Ordering::Acquire);
        loop {
            if current >= MAX_INFLIGHT_RESOLVERS {
                return None;
            }
            match INFLIGHT_RESOLVERS.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(ResolverSlot),
                Err(actual) => current = actual,
            }
        }
    }
}

impl Drop for ResolverSlot {
    fn drop(&mut self) {
        INFLIGHT_RESOLVERS.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Resolve `host:port` with a hard deadline. An IP literal — the common
/// production shape of `heartbeat.url` — short-circuits and never touches the
/// resolver. A hostname lookup runs on a helper thread so the beat can give up at
/// the deadline; the resolver slot stays with that thread until libc returns.
fn resolve_bounded(host: &str, port: u16, budget: Duration) -> anyhow::Result<Vec<SocketAddr>> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let slot = ResolverSlot::try_acquire().ok_or_else(|| {
        anyhow::anyhow!(
            "heartbeat: {MAX_INFLIGHT_RESOLVERS} DNS lookups are already stalled; \
             skipping this beat rather than stacking threads"
        )
    })?;
    let (tx, rx) = mpsc::sync_channel(1);
    let lookup_host = host.to_string();
    thread::Builder::new()
        .name("warden-hb-resolve".into())
        .spawn(move || {
            let _slot = slot;
            let found = (lookup_host.as_str(), port)
                .to_socket_addrs()
                .map(|addrs| addrs.take(8).collect::<Vec<SocketAddr>>());
            // Capacity 1: this send never blocks, even if the beat gave up.
            let _ = tx.send(found);
        })?;
    match rx.recv_timeout(budget) {
        Ok(Ok(addrs)) if !addrs.is_empty() => Ok(addrs),
        Ok(Ok(_)) => anyhow::bail!("heartbeat host resolved to no addresses"),
        Ok(Err(e)) => anyhow::bail!("heartbeat: DNS resolution failed: {e}"),
        Err(mpsc::RecvTimeoutError::Timeout) => {
            anyhow::bail!("heartbeat: DNS resolution did not finish within {budget:?}")
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            anyhow::bail!("heartbeat: DNS helper thread failed")
        }
    }
}

/// One ping. A GET with the host + seq + ts stamped in query params, and (when a
/// secret is configured) an HMAC-SHA256 over `host|seq|ts` so the collector can
/// authenticate origin and freshness. Time-boxed to the interval so a stalled
/// ping can't pile threads up.
///
/// W-01: the response's status line is read and checked, and only a 2xx counts
/// as a beat. The original drained into a sink, ignored both the byte count and
/// the status, and returned `Ok(())` whenever there was no I/O error — so a
/// `401`, `403`, `429` or `500` from the collector was logged as `heartbeat ok`.
/// That inverts the meaning of a dead-man's switch: "we got bytes back" is not
/// "the collector accepted the beat". A peer that accepts and then says nothing,
/// or that closes without responding, is now a failed beat too — silence is not
/// acceptance.
///
/// W2K-11: name resolution is bounded (see [`resolve_bounded`]) and whatever it
/// spends comes out of the same interval budget, so a hung DNS server costs one
/// late beat, not a silent dead-man's switch.
#[cfg(test)]
fn beat(
    t: &Target,
    host: &str,
    timeout: Duration,
    secret: Option<&str>,
    seq: u64,
) -> anyhow::Result<()> {
    beat_with_auth(t, host, timeout, secret, None, None, false, seq)
}

#[allow(clippy::too_many_arguments)]
fn beat_with_auth(
    t: &Target,
    host: &str,
    timeout: Duration,
    secret: Option<&str>,
    api_key: Option<&str>,
    tls: Option<(&TlsContext, &str)>,
    allow_public_plaintext: bool,
    seq: u64,
) -> anyhow::Result<()> {
    // Reject control/whitespace/query-delimiter injection BEFORE any network I/O.
    if t.path.bytes().any(|b| b <= 0x20 || b == 0x7f) || !t.path.starts_with('/') {
        anyhow::bail!("heartbeat.url path contains unsafe control or whitespace bytes");
    }
    if t.host.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        anyhow::bail!("heartbeat.url host contains unsafe control or whitespace bytes");
    }
    if host.is_empty()
        || host
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'&' | b'#' | b'?' | b'/' | b'%' | b'|'))
    {
        anyhow::bail!("heartbeat host label contains unsafe control, pipe, or query characters");
    }
    let api_key_hdr = match api_key {
        Some(k) if !k.is_empty() => {
            if k.bytes().any(|b| b <= 0x20 || b == 0x7f) {
                anyhow::bail!("heartbeat.api_key contains control or whitespace bytes");
            }
            format!("X-API-Key: {k}\r\n")
        }
        _ => String::new(),
    };

    let started = Instant::now();
    let addrs = resolve_bounded(&t.host, t.port, timeout.min(DNS_BUDGET_CAP))?;
    // W2K-28 runtime gate: block DNS-rebinding downgrade to public cleartext HTTP.
    let mut allowed = Vec::with_capacity(addrs.len());
    let mut refused_addr = None;
    for addr in addrs {
        if tls.is_none()
            && crate::config::classify_ip(addr.ip()) == crate::config::UplinkTarget::Public
            && !allow_public_plaintext
        {
            refused_addr.get_or_insert(addr);
            continue;
        }
        allowed.push(addr);
    }
    if allowed.is_empty() {
        let bad_ip = refused_addr
            .map(|a| a.ip().to_string())
            .unwrap_or_else(|| "unknown".to_string());
        anyhow::bail!(
            "heartbeat host {} resolved to public address {} over cleartext HTTP; refusing to send",
            t.host,
            bad_ip
        );
    }
    // Connect + write + read share what the lookup left, with a small floor so a
    // lookup that used the whole budget still yields a diagnosable connect error.
    // R25-T1-05: Enforce a single cumulative wall-clock deadline across connect,
    // TLS handshake, write, and response read.
    let deadline = started + timeout.max(Duration::from_millis(200));
    let remaining_now = || deadline.saturating_duration_since(Instant::now());
    let mut tcp_res = None;
    let addr_count = allowed.len().max(1) as u32;
    for (idx, addr) in allowed.into_iter().enumerate() {
        let rem = remaining_now();
        if rem.is_zero() {
            tcp_res = Some(Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "heartbeat wall-clock budget exhausted during connect",
            )));
            break;
        }
        let left = addr_count.saturating_sub(idx as u32).max(1);
        let step = (rem / left).max(Duration::from_millis(25)).min(rem);
        match TcpStream::connect_timeout(&addr, step) {
            Ok(s) => {
                tcp_res = Some(Ok(s));
                break;
            }
            Err(e) => tcp_res = Some(Err(e)),
        }
    }
    let tcp = tcp_res
        .transpose()?
        .ok_or_else(|| anyhow::anyhow!("heartbeat: no connectable address"))?;
    let rem_io = remaining_now();
    if rem_io.is_zero() {
        anyhow::bail!("heartbeat wall-clock budget exhausted before TLS handshake");
    }
    tcp.set_read_timeout(Some(rem_io))?;
    tcp.set_write_timeout(Some(rem_io))?;
    // W8-L21: Retain a handle to tighten SO_RCVTIMEO before each read chunk.
    let timeout_sock = tcp.try_clone()?;
    let mut stream = match tls {
        Some((ctx, sni)) => HbStream::Tls(ctx.connect(tcp, sni)?),
        None => HbStream::Plain(tcp),
    };

    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|e| anyhow::anyhow!("heartbeat: system clock precedes UNIX_EPOCH ({e}); refusing ts=0"))?;
    // The MAC covers exactly the fields the collector re-derives: host|seq|ts.
    let mac = secret
        .map(|s| {
            hex(&hmac_sha256(
                s.as_bytes(),
                format!("{host}|{seq}|{ts}").as_bytes(),
            ))
        })
        .unwrap_or_default();

    let sep = if t.path.contains('?') { '&' } else { '?' };
    let macq = if mac.is_empty() {
        String::new()
    } else {
        format!("&mac={mac}")
    };
    let host_q = pct_encode_query(host);
    let host_hdr = if t.host.contains(':') {
        format!("[{}]", t.host)
    } else {
        t.host.clone()
    };
    let req = format!(
        "GET {path}{sep}host={host_q}&seq={seq}&ts={ts}{macq} HTTP/1.1\r\n\
         Host: {host_hdr}\r\n\
         User-Agent: warden/{ver}\r\n\
         {api_key_hdr}\
         Connection: close\r\n\
         \r\n",
        path = t.path,
        ver = env!("CARGO_PKG_VERSION"),
    );
    stream.write_all(req.as_bytes())?;
    stream.flush()?;

    // Accumulate until the first line is complete. A single `read` is not
    // guaranteed to return a whole line, so parsing the first chunk directly
    // would misread a split status line as a failure.
    let mut head = Vec::with_capacity(128);
    let mut chunk = [0u8; 128];
    // WRD-23: Enforce overall wall-clock deadline so a slow-trickle peer cannot stall heartbeat.
    let read_deadline = started + timeout.max(Duration::from_millis(200));
    loop {
        let now = Instant::now();
        if now >= read_deadline {
            anyhow::bail!("heartbeat: response exceeded overall wall-clock deadline");
        }
        // W8-L21: Tighten SO_RCVTIMEO to remaining overall deadline on every read.
        let remaining = read_deadline
            .saturating_duration_since(now)
            .max(Duration::from_millis(1));
        let _ = timeout_sock.set_read_timeout(Some(remaining));
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            break; // peer closed: parse whatever arrived
        }
        head.extend_from_slice(&chunk[..n]);
        if head.windows(2).any(|w| w == b"\r\n") || head.len() >= MAX_STATUS_BYTES {
            break;
        }
    }

    let status = parse_status(&head)
        .ok_or_else(|| anyhow::anyhow!("heartbeat: no HTTP status line in response"))?;
    if !(200..300).contains(&status) {
        anyhow::bail!("heartbeat: collector rejected the beat with HTTP {status}");
    }
    Ok(())
}

/// Read the persisted monotonic beat sequence (`Ok(0)` only when absent on first
/// run; `Err` on open, read, or parse failure so callers never silently reset `seq`).
fn read_seq(path: &str) -> Result<u64, String> {
    // R41-T3-01: Use secure_fs::open_trusted_read (TrustPolicy::spool) so
    // group-writable, hardlinked, and symlinked/untrusted parent directory checks
    // match persist_seq symmetrically.
    let f = match crate::secure_fs::open_trusted_read(
        std::path::Path::new(path),
        crate::secure_fs::TrustPolicy::spool(),
    ) {
        Ok(f) => f,
        Err(e) => {
            if let Some(io_err) = e.downcast_ref::<std::io::Error>() {
                if io_err.kind() == std::io::ErrorKind::NotFound {
                    return Ok(0);
                }
            }
            return Err(format!("failed to open seq_file {path}: {e}"));
        }
    };
    let mut buf = String::new();
    if let Err(e) = f.take(64).read_to_string(&mut buf) {
        return Err(format!("failed to read seq_file {path}: {e}"));
    }
    buf.trim()
        .parse::<u64>()
        .map_err(|e| format!("failed to parse seq_file {path}: {e}"))
}

/// Persist the beat sequence 0600 (atomic rename) so it keeps climbing across
/// restarts and the collector's anti-replay never sees it reset.
///
/// W-03: best-effort in the sense that a failure must never stop a beat — but
/// *not* in the sense of being silent. This is the one piece of heartbeat state
/// that lives on disk, and a failure here is invisible until a restart replays a
/// stale seq and the collector (correctly) rejects it, at which point the
/// off-box dead-man monitor sees an outage that is not happening. The old code
/// logged both failures at `debug` and swallowed the rename outright, so on a
/// default `log::Level` the operator saw nothing at all. The reason is returned
/// so the caller can report it once, at a level that is actually visible.
///
/// The default path sits under `/var/lib/warden`, which the unit's
/// `StateDirectory=warden` makes writable under `ProtectSystem=strict`.
fn persist_seq(path: &str, seq: u64) -> Result<(), String> {
    use std::os::unix::fs::DirBuilderExt;
    let p = std::path::Path::new(path);
    let target = if p.parent().is_none_or(|d| d.as_os_str().is_empty()) {
        std::path::PathBuf::from(".").join(p)
    } else {
        p.to_path_buf()
    };
    let dir = target
        .parent()
        .unwrap_or_else(|| std::path::Path::new("."));
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    // R17-T2-02: Route persistence through `secure_fs::atomic_write` for dirfd-anchored
    // CSPRNG temp naming, O_NOFOLLOW/O_EXCL, fchmod 0600, renameat, and parent dir fsync.
    match crate::secure_fs::atomic_write(
        &target,
        seq.to_string().as_bytes(),
        0o600,
        crate::secure_fs::TrustPolicy::spool(),
    ) {
        Ok(crate::secure_fs::WriteOutcome::PublishedDurable) => Ok(()),
        Ok(crate::secure_fs::WriteOutcome::PublishedUnconfirmed) => Err(format!(
            "renamed seq_file {} into place but parent directory fsync failed",
            target.display()
        )),
        Ok(crate::secure_fs::WriteOutcome::NotPublished) => {
            Err(format!("cannot publish seq_file {}", target.display()))
        }
        Err(e) => Err(format!("cannot persist seq_file {}: {e:#}", target.display())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_heartbeat_url() {
        let t = Target::parse("http://collector.example:9000/beat").unwrap();
        assert_eq!(t.host, "collector.example");
        assert_eq!(t.port, 9000);
        assert_eq!(t.path, "/beat");
    }

    #[test]
    fn an_ip_literal_is_resolved_without_the_resolver() {
        // The production shape of heartbeat.url — a collector address — must not
        // depend on (or consume a slot in) the bounded resolver pool.
        let before = INFLIGHT_RESOLVERS.load(Ordering::Acquire);
        let addrs = resolve_bounded("127.0.0.1", 8443, Duration::from_secs(1)).unwrap();
        assert_eq!(addrs, vec!["127.0.0.1:8443".parse::<SocketAddr>().unwrap()]);
        assert_eq!(INFLIGHT_RESOLVERS.load(Ordering::Acquire), before);
    }

    #[test]
    fn the_resolver_pool_refuses_to_stack_stalled_lookups() {
        // A black-holed DNS server must cost slots, not one thread per interval.
        // When every slot is held by a lookup that has not returned, a beat fails
        // fast instead of spawning another blocked thread.
        let first = ResolverSlot::try_acquire().expect("first slot");
        let second = ResolverSlot::try_acquire().expect("second slot");
        assert!(ResolverSlot::try_acquire().is_none());
        drop(first);
        let third = ResolverSlot::try_acquire().expect("a freed slot is reusable");
        drop(second);
        drop(third);
    }

    #[test]
    fn none_config_spawns_nothing() {
        let h = spawn(None, "host".into()).unwrap();
        assert!(h.is_none());
    }

    /// A one-shot TCP server that reads the request, replies with `response`,
    /// then closes. `bind` happens before the port is returned, so the listener
    /// is already accepting when the caller connects — no startup race.
    fn one_shot_server(response: &'static str) -> u16 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                let mut req = [0u8; 512];
                let _ = s.read(&mut req);
                let _ = s.write_all(response.as_bytes());
            }
        });
        port
    }

    /// A server that accepts and then says nothing — the wedged-collector case.
    fn silent_server(hold: Duration) -> u16 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        thread::spawn(move || {
            if let Ok((_s, _)) = listener.accept() {
                thread::sleep(hold);
            }
        });
        port
    }

    fn target(port: u16) -> Target {
        Target {
            host: "127.0.0.1".into(),
            port,
            path: "/beat".into(),
        }
    }

    #[test]
    fn a_2xx_status_is_an_accepted_beat() {
        let port = one_shot_server("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        assert!(beat(&target(port), "host", Duration::from_secs(5), None, 1).is_ok());
    }

    #[test]
    fn a_rejecting_collector_is_not_a_beat() {
        // The whole point of W-01: every one of these was logged as
        // `heartbeat ok`, because only an I/O error counted as failure.
        for response in [
            "HTTP/1.1 401 Unauthorized\r\n\r\n",
            "HTTP/1.1 403 Forbidden\r\n\r\n",
            "HTTP/1.1 429 Too Many Requests\r\n\r\n",
            "HTTP/1.1 500 Internal Server Error\r\n\r\n",
        ] {
            let port = one_shot_server(response);
            let err = beat(&target(port), "host", Duration::from_secs(5), None, 1)
                .expect_err("a non-2xx response must not count as a beat");
            assert!(
                err.to_string().contains("rejected"),
                "unexpected error for {response:?}: {err}"
            );
        }
    }

    #[test]
    fn an_empty_or_non_http_response_is_not_a_beat() {
        // An empty body, a non-HTTP banner, and a status line with the code
        // missing are all "no valid acknowledgement", not success.
        for response in ["", "not http at all\r\n", "HTTP/1.1\r\n"] {
            let port = one_shot_server(response);
            assert!(
                beat(&target(port), "host", Duration::from_secs(5), None, 1).is_err(),
                "{response:?} must not count as a beat"
            );
        }
    }

    #[test]
    fn a_silent_collector_is_not_a_beat() {
        // Accepts the connection and never answers. The old code read into a
        // sink and ignored the result, so this was indistinguishable from a
        // healthy 200.
        let port = silent_server(Duration::from_secs(2));
        assert!(beat(&target(port), "host", Duration::from_millis(300), None, 1).is_err());
    }

    #[test]
    fn parses_status_lines() {
        assert_eq!(parse_status(b"HTTP/1.1 200 OK\r\n"), Some(200));
        assert_eq!(
            parse_status(b"HTTP/1.0 429 Too Many Requests\r\n"),
            Some(429)
        );
        // Unterminated: still parseable, which is what lets a status line split
        // across two reads be handled rather than misread as a failure.
        assert_eq!(parse_status(b"HTTP/1.1 503"), Some(503));
        assert_eq!(parse_status(b""), None);
        assert_eq!(parse_status(b"garbage"), None);
        assert_eq!(parse_status(b"HTTP/1.1\r\n"), None);
    }

    // ---- W2K-17: property test over arbitrary peer replies --------------------

    #[test]
    fn only_an_http_status_line_can_ever_count_as_a_beat() {
        // The beat is the liveness signal: a collector outage that reads as
        // healthy is how a dead guardian stays dead for a week. So the property
        // that matters is not "parse never panics" (though it holds here) but
        // that a 2xx verdict is impossible unless the peer literally spelled an
        // HTTP status line. Nothing that does not contain `HTTP/` may produce
        // one, and every Some must be reconstructible from the bytes.
        const HB_SEED: u64 = 0x5EED_BE47;
        for i in 0..4096u32 {
            let mut a = crate::arb::Arb::new(HB_SEED + i as u64);
            let head: Vec<u8> = match a.u32_below(4) {
                0 => a.bytes_below(260),
                1 => a.text_below(200).into_bytes(),
                2 => {
                    let body = a.text(40);
                    format!("HTTP/1.1 {body}\r\n{}", a.text(60)).into_bytes()
                }
                _ => {
                    let word = a.text(8);
                    format!("{word} {}\r\n", a.u32_below(1000)).into_bytes()
                }
            };
            let Some(status) = parse_status(&head) else {
                continue;
            };
            let line = std::str::from_utf8(&head)
                .map(|s| s.lines().next().unwrap_or_default().to_string())
                .unwrap_or_else(|_| {
                    String::from_utf8_lossy(
                        head.windows(2)
                            .position(|w| w == b"\r\n")
                            .map_or(&head[..], |n| &head[..n]),
                    )
                    .into_owned()
                });
            let mut parts = line.split_whitespace();
            let proto = parts.next().unwrap_or_default();
            assert!(
                proto.starts_with("HTTP/"),
                "iteration {i}: {head:?} yielded {status} without an HTTP version token"
            );
            if (200..300).contains(&status) {
                assert!(
                    head.starts_with(b"HTTP/") || line.starts_with("HTTP/"),
                    "iteration {i}: a 2xx beat verdict came from bytes that never said HTTP: \
                     {head:?}"
                );
                let token = parts.next().unwrap_or_default();
                assert!(
                    token.parse::<u16>().ok() == Some(status),
                    "iteration {i}: reported {status} but the token was {token:?}"
                );
            }
        }

        // The shapes the strictness exists for: no banner, no split version, no
        // code without a version, and never a success inferred from a peer that
        // is not speaking HTTP.
        for not_a_status_line in [
            b"".as_slice(),
            b"200 OK\r\n".as_slice(),
            b"proxy 200 OK\r\n".as_slice(),
            b"Redis 200\r\n".as_slice(),
            b"HTTP/1.1\r\n".as_slice(),
            b"HTTP/ 200 OK\r\n".as_slice(),
            b"  HTTP/1.1 200 OK\r\n".as_slice(),
            b"HTTP/1.1\r".as_slice(),
            b"\xff\xfe\xfd 200\r\n".as_slice(),
        ] {
            assert!(
                parse_status(not_a_status_line).is_none()
                    || !matches!(parse_status(not_a_status_line), Some(s) if (200..300).contains(&s)),
                "{not_a_status_line:?} must not read as a successful beat"
            );
        }
    }

    /// A one-shot server that hands back the request bytes it read, so a test can
    /// assert what actually went on the wire. The response is written only after
    /// the request is captured, so a `beat` that returned has already been seen.
    fn capturing_server(response: &'static str) -> (u16, Arc<std::sync::Mutex<Vec<u8>>>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = Arc::clone(&seen);
        thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                let mut req = [0u8; 1024];
                if let Ok(n) = s.read(&mut req) {
                    sink.lock().unwrap().extend_from_slice(&req[..n]);
                }
                let _ = s.write_all(response.as_bytes());
            }
        });
        (port, seen)
    }

    #[test]
    fn a_signed_beat_puts_seq_ts_and_mac_on_the_wire() {
        // The off-box collector re-derives HMAC-SHA256(secret, "host|seq|ts") from
        // what arrives, so all three fields have to travel. A beat carrying only
        // the MAC would be unverifiable; one carrying no MAC would be forgeable.
        // This is the contract between Warden and the collector, so it is pinned
        // at the wire rather than at the helper that builds the string.
        let (port, seen) = capturing_server("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        let secret = "collector-shared-secret";
        assert!(beat(
            &target(port),
            "prod-web-01",
            Duration::from_secs(5),
            Some(secret),
            7
        )
        .is_ok());

        let req = String::from_utf8_lossy(&seen.lock().unwrap()).into_owned();
        assert!(
            req.starts_with("GET /beat?"),
            "unexpected request line: {req}"
        );
        assert!(req.contains("host=prod-web-01"), "no host in: {req}");
        assert!(req.contains("seq=7"), "no seq in: {req}");
        assert!(req.contains("ts="), "no ts in: {req}");
        assert!(req.contains("mac="), "no mac in: {req}");
    }

    #[test]
    fn an_unsigned_beat_carries_no_mac() {
        // No secret configured is a legitimate deployment (the collector then has
        // nothing to verify against), and the request must stay exactly what it
        // always was — not an empty `mac=` the collector would reject.
        let (port, seen) = capturing_server("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        assert!(beat(
            &target(port),
            "prod-web-01",
            Duration::from_secs(5),
            None,
            7
        )
        .is_ok());

        let req = String::from_utf8_lossy(&seen.lock().unwrap()).into_owned();
        assert!(req.contains("seq=7"), "no seq in: {req}");
        assert!(!req.contains("mac="), "unexpected mac in: {req}");
    }

    #[test]
    fn signed_beat_mac_is_stable_and_verifiable() {
        // The collector re-derives HMAC-SHA256(secret, "host|seq|ts") and compares.
        // Pin that the MAC is exactly that, so an off-box verifier written to the
        // same spec accepts a genuine beat and rejects a wrong-key/forged one.
        let secret = b"collector-shared-secret";
        let (host, seq, ts) = ("prod-web-01", 42u64, 1_790_000_000u64);
        let signed = format!("{host}|{seq}|{ts}");
        let want = hex(&hmac_sha256(secret, signed.as_bytes()));
        // Same inputs → same MAC (deterministic, verifiable off-box).
        assert_eq!(want, hex(&hmac_sha256(secret, signed.as_bytes())));
        // A wrong key does NOT verify — the forgery-resistance the beat relies on.
        assert_ne!(want, hex(&hmac_sha256(b"wrong-key", signed.as_bytes())));
        // A bumped seq (replay attempt with a stale MAC) does not match.
        let replayed = format!("{host}|{}|{ts}", seq + 1);
        assert_ne!(want, hex(&hmac_sha256(secret, replayed.as_bytes())));
    }

    #[test]
    fn seq_persist_round_trips_and_climbs() {
        use std::os::unix::fs::PermissionsExt;
        // R17-T2-02: World-writable /tmp itself must be rejected by secure_fs.
        let unsafe_path = std::env::temp_dir()
            .join(format!("warden-hb-seq-unsafe-{}", std::process::id()))
            .to_string_lossy()
            .into_owned();
        assert!(persist_seq(&unsafe_path, 1).is_err());

        let dir = std::env::temp_dir().join(format!("warden-hb-seq-dir-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = dir.join("hb_seq").to_string_lossy().into_owned();
        // Absent file reads as Ok(0); after persisting, it reads back the written value.
        assert_eq!(read_seq(&path), Ok(0));
        assert!(persist_seq(&path, 7).is_ok());
        assert_eq!(read_seq(&path), Ok(7));
        assert!(persist_seq(&path, 8).is_ok());
        assert_eq!(read_seq(&path), Ok(8));
        // 0600 so the secret-adjacent seq isn't world-readable.
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_unpersistable_seq_file_reports_why_instead_of_going_silent() {
        // W-03: a persistence failure used to be indistinguishable from success
        // on a default log level. It has to come back as a reason the caller can
        // surface, because the symptom appears a restart later, off-box, as an
        // outage that never happened.
        let dir = std::env::temp_dir().join(format!("warden-hb-seq-ro-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // A regular file standing where the parent directory should be, so
        // create_dir_all fails the way a read-only sandbox path does.
        let blocker = dir.join("blocker");
        std::fs::write(&blocker, b"not a directory").unwrap();
        let path = blocker.join("hb_seq").to_string_lossy().into_owned();
        let why = persist_seq(&path, 1).expect_err("must not claim to have persisted");
        assert!(why.contains("cannot create"), "unexpected reason: {why}");
        // R11-M-02: read_seq surfaces open/read/parse errors instead of resetting to 0.
        assert!(read_seq(&path).is_err());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn wave4_broker_healthy_flag_defaults_true_and_latches_false() {
        use std::os::unix::fs::PermissionsExt;
        let dir = format!("/tmp/warden-wave4-hb-dir-{}", std::process::id());
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp hb dir");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
            .expect("chmod 0700 temp hb dir");
        let seq_path = format!("{dir}/seq");
        let cfg = Heartbeat {
            url: "http://127.0.0.1:1/hb".into(),
            interval_secs: 60,
            api_key: None,
            secret: None,
            seq_file: seq_path,
            tls_ca_file: None,
            tls_cert_file: None,
            tls_key_file: None,
            tls_sni: None,
            allow_public_plaintext: false,
        };
        let mut h = spawn(Some(cfg), "test-host".into())
            .expect("spawn succeeds")
            .expect("handle created");
        assert!(h.broker_healthy(), "broker_healthy must default to true");
        h.set_broker_healthy(false);
        assert!(
            !h.broker_healthy(),
            "R10-H-01: broker_healthy must immediately latch false"
        );
        h.stop();
        let _ = std::fs::remove_dir_all(&dir);
    }
}

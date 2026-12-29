//! HTTP/2 client connection: a dedicated driver thread multiplexes
//! streams over one TCP connection. Requests are submitted over a
//! channel; responses stream back through per-stream channels.

use crate::courierust_body::credit::{Credit, Feedback};
use crate::courierust_body::{Body, ChannelStream};
use crate::courierust_bytes::Bytes;
use crate::courierust_client::ClientConfig;
use crate::courierust_error::{Error, Result};
use crate::courierust_h2::connection::{Config as H2Config, Connection, Event};
use crate::courierust_h2::driver::{watch_body, Readiness};
use crate::courierust_h2::error::ErrorCode;
use crate::courierust_h2::priority::Priority;
use crate::courierust_hpack::HeaderField;
use crate::courierust_http::header::HeaderMap;
use crate::courierust_http::response::ResponseHead;
use crate::courierust_http::status::StatusCode;
use crate::courierust_http::version::Version;
use crate::courierust_net::stats::{ActiveH2Streams, Counting, Stats};
use crate::courierust_net::wake::wake_nudge;
use crate::courierust_net::ConnStream;
use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

/// An h2 driver connection wrapped in transport call counters (read /
/// write syscall evidence), used whenever `ClientConfig::stats` is set.
type DriverConn<'a> = Connection<Counting<&'a ConnStream>, Counting<&'a ConnStream>>;

/// A response as delivered by the h2 driver, including trailers.
pub struct H2Response {
    /// Response head.
    pub head: ResponseHead,
    /// Streaming body.
    pub body: Body,
    /// Trailers (populated once the body ends).
    pub trailers: Arc<std::sync::Mutex<Option<HeaderMap>>>,
}

/// A command submitted to the h2 driver.
pub enum H2Cmd {
    /// Open a stream and send headers (and an optional body).
    Request {
        /// HPACK header block.
        fields: Vec<HeaderField>,
        /// Optional request body (fully materialized).
        body: Option<Bytes>,
        /// Whether the stream ends after the headers/body.
        end_stream: bool,
        /// RFC 9218 priority to signal.
        priority: Priority,
        /// Per-request deadline override; `None` uses the driver's
        /// configured `read_timeout`.
        timeout: Option<std::time::Duration>,
        /// Reply carrying the response head + streaming body.
        reply: Sender<Result<H2Response>>,
    },
    /// Open a stream with a streaming request body (client-streaming /
    /// bidi gRPC). Body chunks are drained from the channel until it
    /// closes; the final chunk ends the stream.
    RequestStream {
        /// HPACK header block.
        fields: Vec<HeaderField>,
        /// Request-body chunks (or an error to abort the stream).
        body: ChannelStream,
        /// RFC 9218 priority to signal.
        priority: Priority,
        /// Per-request deadline override; `None` uses the driver's
        /// configured `read_timeout`.
        timeout: Option<std::time::Duration>,
        /// Reply carrying the response head + streaming body.
        reply: Sender<Result<H2Response>>,
    },
    /// Stop the driver.
    Shutdown,
}

/// A handle to a live h2 connection driver.
#[derive(Clone)]
pub struct H2Conn {
    /// Command channel to the driver thread.
    pub tx: Sender<H2Cmd>,
    wake: Arc<std::net::TcpStream>,
    /// Remote address.
    pub peer: SocketAddr,
    /// Whether the connection still accepts new streams (flipped by the
    /// driver on GOAWAY / close).
    pub accepting: Arc<std::sync::atomic::AtomicBool>,
    load: Arc<DriverLoad>,
}

#[derive(Default)]
struct DriverLoad {
    /// Dispatch reservations that have not yet reached the driver.
    reservations: AtomicUsize,
    /// Streams still on the wire plus requests deferred by SETTINGS.
    assigned: AtomicUsize,
    /// Zero also covers the interval before the first SETTINGS.
    peer_limit: AtomicUsize,
    body_load: AtomicUsize,
    ewma_service_us: AtomicU64,
}

impl DriverLoad {
    fn streams(&self) -> usize {
        self.reservations
            .load(Ordering::Acquire)
            .saturating_add(self.assigned.load(Ordering::Acquire))
    }

    fn publish(&self, conn: &DriverConn<'_>, waiting: usize, admitted: usize) {
        self.assigned
            .store(conn.open_stream_count() + waiting, Ordering::Release);
        if conn.peer_settings_received() {
            self.peer_limit.store(
                conn.peer_settings().max_concurrent_streams as usize,
                Ordering::Release,
            );
        }
        // Publish the stream before retiring its dispatch reservation. A
        // concurrent selection can overestimate load but cannot lose a slot.
        if admitted != 0 {
            crate::atomic::saturating_sub(&self.reservations, admitted, Ordering::AcqRel);
        }
    }
}

/// One body-load unit per 64 KiB of in-flight request body: the unit at
/// which a body starts to dominate a connection's wire usage.
const H2_BODY_UNIT: usize = 64 * 1024;
/// Clamp for a single request's body weight, so a multi-GiB body cannot
/// saturate the load counter (its wire cost is bounded by the stream in
/// any case).
const H2_BODY_WEIGHT_CAP: usize = 256;
/// Divisor (µs → load units) for the EWMA service-time term: 1 ms of
/// observed service time adds one unit, comparable to one active stream.
const H2_EWMA_DIVISOR: u64 = 1000;
/// Upper bound for the EWMA service-time term, so one pathological sample
/// cannot pin a connection as permanently slow.
const H2_EWMA_CAP_US: u64 = 10_000;

/// Body weight of `bytes` in [`H2_BODY_UNIT`] units, clamped.
fn body_weight(bytes: usize) -> usize {
    bytes.div_ceil(H2_BODY_UNIT).min(H2_BODY_WEIGHT_CAP)
}

impl H2Conn {
    pub(crate) fn reserve(&self, body_bytes: usize) {
        self.load.reservations.fetch_add(1, Ordering::AcqRel);
        if body_bytes != 0 {
            self.load
                .body_load
                .fetch_add(body_weight(body_bytes), Ordering::AcqRel);
        }
    }

    pub(crate) fn release(&self, body_bytes: usize) {
        crate::atomic::saturating_sub(&self.load.reservations, 1, Ordering::AcqRel);
        self.release_body(body_bytes);
    }

    pub(crate) fn release_body(&self, body_bytes: usize) {
        if body_bytes != 0 {
            crate::atomic::saturating_sub(
                &self.load.body_load,
                body_weight(body_bytes),
                Ordering::AcqRel,
            );
        }
    }

    /// Use the same stream count for the capacity, idle and weight tests.
    pub(super) fn selection_rank(&self) -> (bool, bool, usize) {
        let streams = self.load.streams();
        let full = streams >= self.load.peer_limit.load(Ordering::Acquire);
        let body = self.load.body_load.load(Ordering::Acquire);
        let ewma = self
            .load
            .ewma_service_us
            .load(Ordering::Acquire)
            .min(H2_EWMA_CAP_US);
        let weight = streams
            .saturating_add(body)
            .saturating_add((ewma / H2_EWMA_DIVISOR) as usize);
        (full, streams != 0, weight)
    }

    /// Fold one completed request's service time into the EWMA. The
    /// sample is the wall time from command dispatch to response delivery
    /// (channel wait + wire + peer), so a genuinely slow peer raises the
    /// term and the connection is de-weighted at the selection cap.
    pub(crate) fn note_service_us(&self, sample_us: u64) {
        let mut current = self.load.ewma_service_us.load(Ordering::Relaxed);
        loop {
            let next = if current == 0 {
                sample_us.min(H2_EWMA_CAP_US)
            } else {
                ((current * 7).saturating_add(sample_us) / 8).min(H2_EWMA_CAP_US)
            };
            match self.load.ewma_service_us.compare_exchange_weak(
                current,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(observed) => current = observed,
            }
        }
    }
}

/// A stream awaiting its response.
struct Pending {
    /// Where the final response goes (sent when headers arrive).
    reply: Option<Sender<Result<H2Response>>>,
    /// Where body chunks go.
    body_tx: Option<(Sender<Result<Bytes>>, Arc<Credit>)>,
    /// Trailers accumulator shared with the caller.
    trailers: Arc<std::sync::Mutex<Option<HeaderMap>>>,
    /// Bytes of response body received so far (enforces `max_body`).
    body_len: usize,
    /// Queue time counts towards the first deadline only. Each subsequent
    /// nonempty read gets the original per-request interval.
    timeout: Option<Duration>,
    deadline: Option<Instant>,
}

impl Pending {
    fn new(
        reply: Sender<Result<H2Response>>,
        timeout: Option<Duration>,
        deadline: Option<Instant>,
    ) -> Self {
        Self {
            reply: Some(reply),
            body_tx: None,
            trailers: Arc::new(std::sync::Mutex::new(None)),
            body_len: 0,
            timeout,
            deadline,
        }
    }

    fn fail(&mut self, error: Error) {
        if let Some(reply) = self.reply.take() {
            let _ = reply.send(Err(error));
        } else if let Some((tx, _)) = self.body_tx.take() {
            let _ = tx.send(Err(error));
        }
    }
}

/// Map a configured read timeout to an absolute per-request deadline.
fn deadline_from(timeout: Option<Duration>) -> Option<std::time::Instant> {
    timeout.and_then(|t| Instant::now().checked_add(t))
}

/// An in-flight streaming request body being fed to the connection.
struct StreamBody {
    /// The channel the caller feeds body chunks into.
    rx: ChannelStream,
    /// A chunk that could not be queued yet (flow control) and must be
    /// retried on the next poll.
    pending_chunk: Option<Bytes>,
}

struct DeferredCommand {
    command: H2Cmd,
    deadline: Option<std::time::Instant>,
    queued_at: Option<Instant>,
}

impl DeferredCommand {
    fn reject(&self, error: Error) {
        let reply = match &self.command {
            H2Cmd::Request { reply, .. } => reply,
            H2Cmd::RequestStream { body, reply, .. } => {
                body.clear_wake();
                reply
            }
            H2Cmd::Shutdown => return,
        };
        let _ = reply.send(Err(error));
    }
}

#[derive(Default)]
struct DeferredQueue {
    entries: VecDeque<DeferredCommand>,
    earliest: Option<Instant>,
}

impl DeferredQueue {
    fn push(&mut self, mut entry: DeferredCommand, stats: Option<&Stats>) {
        if self.entries.len() >= MAX_DEFERRED {
            entry.reject(Error::h2(
                ErrorCode::RefusedStream.as_u32(),
                "peer SETTINGS_MAX_CONCURRENT_STREAMS exhausted",
            ));
            return;
        }
        if let Some(deadline) = entry.deadline {
            self.earliest = Some(self.earliest.map_or(deadline, |d| d.min(deadline)));
        }
        entry.queued_at = stats.map(|_| Instant::now());
        self.entries.push_back(entry);
        if let Some(stats) = stats {
            Stats::bump_peak(&stats.h2_deferred_peak, self.entries.len());
        }
    }

    fn expire(&mut self, now: Instant) {
        // A popped head may leave an early wakeup. Rescan only when that
        // time arrives, never on every packet while the peer is full.
        if !self.earliest.is_some_and(|d| now >= d) {
            return;
        }
        self.earliest = None;
        self.entries.retain(|entry| {
            if let Some(deadline) = entry.deadline {
                if now >= deadline {
                    entry.reject(Error::timeout(
                        "h2 peer did not make a stream slot available in time",
                    ));
                    return false;
                }
                self.earliest = Some(self.earliest.map_or(deadline, |d| d.min(deadline)));
            }
            true
        });
    }

    fn fail_all(&mut self, error: Error) {
        for entry in self.entries.drain(..) {
            entry.reject(error.clone());
        }
        self.earliest = None;
    }
}

impl Drop for StreamBody {
    fn drop(&mut self) {
        self.rx.clear_wake();
    }
}

impl H2Conn {
    pub(crate) fn send(
        &self,
        command: H2Cmd,
    ) -> std::result::Result<(), std::sync::mpsc::SendError<H2Cmd>> {
        if let H2Cmd::RequestStream { body, .. } = &command {
            watch_body(body, &self.wake);
        }
        self.tx.send(command)?;
        wake_nudge(&self.wake);
        Ok(())
    }
}

/// Maximum number of commands waiting for a free stream slot on one
/// connection. Bounds memory when the peer's
/// `SETTINGS_MAX_CONCURRENT_STREAMS` budget stays exhausted for a long
/// time (e.g. many long-lived streams); beyond this the request fails
/// with `REFUSED_STREAM` instead of queueing without bound.
const MAX_DEFERRED: usize = 1024;

/// Whether the peer's `SETTINGS_MAX_CONCURRENT_STREAMS` budget is
/// exhausted. Half-closed streams still count, including ongoing uploads.
fn stream_limit_reached(conn: &DriverConn<'_>) -> bool {
    let limit = conn.peer_settings().max_concurrent_streams as usize;
    !conn.peer_settings_received() || conn.open_stream_count() >= limit
}

/// Start an h2 connection driver over `stream` (plain TCP or TLS).
pub(crate) fn start(stream: ConnStream, cfg: &ClientConfig) -> Result<H2Conn> {
    start_inner(stream, cfg, Vec::new(), None)
}

/// Start an h2 driver for a connection established via the RFC 7540
/// §3.2 `h2c` Upgrade handshake. `seed` holds bytes already read past
/// the `101` response (the server's SETTINGS frame); the upgraded
/// HTTP/1.1 request occupies stream 1 and its response is delivered to `reply`.
pub(crate) fn start_upgraded(
    stream: ConnStream,
    cfg: &ClientConfig,
    seed: Vec<u8>,
    reply: Sender<Result<H2Response>>,
    timeout: Option<Duration>,
) -> Result<H2Conn> {
    start_inner(
        stream,
        cfg,
        seed,
        Some((reply, timeout.or(cfg.read_timeout))),
    )
}

type UpgradeReply = (Sender<Result<H2Response>>, Option<Duration>);

/// Keep only connection-lifetime settings on the driver. The original
/// client may own a large trust store, default headers and proxy settings.
struct DriverConfig {
    stats: Option<Arc<Stats>>,
    read_timeout: Option<Duration>,
    h2_idle_timeout: Option<Duration>,
    h2_settings_timeout: Option<Duration>,
    h2_ping_interval: Option<Duration>,
    h2_ping_timeout: Option<Duration>,
}

fn start_inner(
    stream: ConnStream,
    cfg: &ClientConfig,
    seed: Vec<u8>,
    upgrade_reply: Option<UpgradeReply>,
) -> Result<H2Conn> {
    stream.configure_h2(DRIVER_READ_TIMEOUT)?;
    let peer = stream.peer_addr();
    let (tx, rx) = channel::<H2Cmd>();
    let readiness = Readiness::new(&stream)?;
    let wake = readiness.notifier();
    let protocol = h2_config(cfg);
    let cfg = DriverConfig {
        stats: cfg.stats.clone(),
        read_timeout: cfg.read_timeout,
        h2_idle_timeout: cfg.h2_idle_timeout,
        h2_settings_timeout: cfg.h2_settings_timeout,
        h2_ping_interval: cfg.h2_ping_interval,
        h2_ping_timeout: cfg.h2_ping_timeout,
    };
    let accepting = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let accepting2 = accepting.clone();
    let load = Arc::new(DriverLoad {
        assigned: AtomicUsize::new(usize::from(upgrade_reply.is_some())),
        ..Default::default()
    });
    let driver_load = load.clone();
    thread::Builder::new()
        .name("courierust-h2-driver".into())
        .spawn(move || {
            driver(
                stream,
                rx,
                cfg,
                protocol,
                accepting2,
                seed,
                upgrade_reply,
                driver_load,
                readiness,
            );
        })?;
    Ok(H2Conn {
        tx,
        wake,
        peer,
        accepting,
        load,
    })
}

/// Driver socket read timeout: short enough that commands queued while
/// the driver waits for response data are served promptly (a long read
/// would cause a multi-hundred-ms P99 spike under multiplexing). 5 ms
/// bounds that stall; responses are still read the instant they arrive.
const DRIVER_READ_TIMEOUT: Duration = Duration::from_millis(5);

/// Decrements an h2 live-connection counter when the driver exits, on
/// every path (RAII).
struct ActiveGuard(Arc<AtomicUsize>);

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        Stats::decrement(&self.0, 1);
    }
}

#[allow(clippy::too_many_arguments)]
fn driver(
    stream: ConnStream,
    rx: Receiver<H2Cmd>,
    cfg: DriverConfig,
    protocol: H2Config,
    accepting: Arc<AtomicBool>,
    seed: Vec<u8>,
    upgrade_reply: Option<UpgradeReply>,
    load: Arc<DriverLoad>,
    mut readiness: Readiness,
) {
    let stats = cfg.stats.as_deref();
    if let Some(s) = stats {
        s.h2_connections.fetch_add(1, Ordering::Relaxed);
        s.h2_connections_active.fetch_add(1, Ordering::Relaxed);
    }
    let _active_guard = stats.map(|s| ActiveGuard(s.h2_connections_active.clone()));
    let max_body = protocol.max_send_buffer;
    let feedback = Feedback::new(
        &readiness.notifier(),
        protocol.local_settings.initial_window_size as usize,
    );
    let mut conn = Connection::new_with_seed(
        Counting::h2(&stream, stats),
        Counting::h2(&stream, stats),
        protocol,
        &seed,
    );
    drop(seed);
    // Reserve room for several independent streams. A single unread body
    // cannot exhaust the connection window and block unrelated requests.
    conn.set_receive_budget(1024 * 1024)
        .expect("valid initial receive budget");
    let mut pending: HashMap<u32, Pending> = HashMap::new();
    let mut stream_bodies: HashMap<u32, StreamBody> = HashMap::new();
    let mut goaway = false;
    let mut deferred = DeferredQueue::default();
    let mut stream_stats = ActiveH2Streams::new(stats);

    if let Some((reply, timeout)) = upgrade_reply {
        if conn.register_upgrade_stream().is_ok() {
            pending.insert(1, Pending::new(reply, timeout, deadline_from(timeout)));
            if let Some(s) = stats {
                s.h2_streams_total.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    let started = std::time::Instant::now();
    let mut last_rx = started;
    let mut last_ping: Option<std::time::Instant> = None;

    const COMMAND_BATCH: usize = 64;
    'driver: loop {
        if let Some(released) = feedback.take(conn.receive_blocked()) {
            conn.release_buffered(released);
            pending.retain(|&sid, p| {
                if let Some((_, credit)) = &p.body_tx {
                    match credit.queued() {
                        Some(queued) => conn.retain_data(sid, queued),
                        None => {
                            conn.send_rst(sid, ErrorCode::Cancel);
                            stream_bodies.remove(&sid);
                            return false;
                        }
                    }
                }
                true
            });
        }
        if goaway {
            deferred.fail_all(Error::canceled("connection received GOAWAY"));
        }
        deferred.expire(Instant::now());
        while !deferred.entries.is_empty() && !stream_limit_reached(&conn) {
            let entry = deferred.entries.pop_front().expect("nonempty queue");
            open_command(&mut conn, &mut pending, &mut stream_bodies, entry, stats);
        }
        let mut admitted = 0;
        let mut disconnected = false;
        for _ in 0..COMMAND_BATCH {
            let mut command = match rx.try_recv() {
                Ok(cmd) => cmd,
                Err(std::sync::mpsc::TryRecvError::Empty) => break,
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    disconnected = true;
                    break;
                }
            };
            let timeout = match &mut command {
                H2Cmd::Request { timeout, .. } | H2Cmd::RequestStream { timeout, .. } => {
                    *timeout = timeout.or(cfg.read_timeout);
                    *timeout
                }
                H2Cmd::Shutdown => {
                    conn.send_goaway(ErrorCode::NoError, b"client shutdown");
                    let _ = conn.flush();
                    break 'driver;
                }
            };
            admitted += 1;
            let entry = DeferredCommand {
                command,
                deadline: deadline_from(timeout),
                queued_at: None,
            };
            if goaway {
                entry.reject(Error::canceled("connection received GOAWAY"));
            } else if stream_limit_reached(&conn) {
                deferred.push(entry, stats);
            } else {
                open_command(&mut conn, &mut pending, &mut stream_bodies, entry, stats);
            }
        }
        if deferred.entries.is_empty() {
            deferred.earliest = None;
        }
        let has_work =
            !deferred.entries.is_empty() || !pending.is_empty() || conn.open_stream_count() != 0;
        if (disconnected || goaway) && !has_work {
            break;
        }
        stream_stats.set(conn.open_stream_count());
        load.publish(&conn, deferred.entries.len(), admitted);
        let more_uploads = drain_stream_bodies(&mut conn, &mut stream_bodies, &mut pending);
        let mut wait = if admitted == COMMAND_BATCH || more_uploads || conn.has_events() {
            Duration::ZERO
        } else if stream_bodies.values().any(|body| !body.rx.has_wake()) {
            DRIVER_READ_TIMEOUT
        } else {
            Duration::from_millis(200)
        };
        let now = std::time::Instant::now();
        for deadline in pending.values().filter_map(|request| request.deadline) {
            wait = wait.min(deadline.saturating_duration_since(now));
        }
        if let Some(deadline) = deferred.earliest {
            wait = wait.min(deadline.saturating_duration_since(now));
        }
        for (base, interval) in [
            (last_rx, cfg.h2_idle_timeout.filter(|_| !has_work)),
            (
                started,
                cfg.h2_settings_timeout
                    .filter(|_| conn.settings_ack_pending() || !conn.peer_settings_received()),
            ),
            (
                last_rx,
                cfg.h2_ping_interval.filter(|_| last_ping.is_none()),
            ),
            (
                last_ping.unwrap_or(now),
                cfg.h2_ping_timeout.filter(|_| last_ping.is_some()),
            ),
        ] {
            if let Some(deadline) = interval.and_then(|interval| base.checked_add(interval)) {
                wait = wait.min(deadline.saturating_duration_since(now));
            }
        }
        match readiness.poll(&mut conn, &stream, wait) {
            Ok(true) => last_rx = std::time::Instant::now(),
            Ok(false) => {}
            Err(e) => {
                accepting.store(false, std::sync::atomic::Ordering::Release);
                deferred.fail_all(e.clone());
                fail_all(&mut pending, e);
                break;
            }
        };
        load.publish(&conn, deferred.entries.len(), 0);
        stream_stats.set(conn.open_stream_count());
        drain_events(
            &mut conn,
            &mut pending,
            &mut goaway,
            &accepting,
            max_body,
            &feedback,
        );
        check_timeouts(&mut conn, &mut pending, stats);
        stream_bodies.retain(|sid, _| conn.stream_open(*sid));
        if conn.is_closed() {
            accepting.store(false, std::sync::atomic::Ordering::Release);
            fail_all(&mut pending, Error::eof());
            break;
        }
        if !apply_liveness(
            &mut conn,
            &mut pending,
            &accepting,
            &cfg,
            started,
            &mut last_rx,
            &mut last_ping,
            has_work,
        ) {
            break;
        }
    }
    accepting.store(false, Ordering::Release);
    deferred.fail_all(Error::canceled("connection closed"));
    fail_all(&mut pending, Error::canceled("connection closed"));
}

/// Apply connection liveness policies between polls:
///
/// 1. **SETTINGS_TIMEOUT** — if the peer never ACKs our SETTINGS within
///    [`ClientConfig::h2_settings_timeout`], the connection is dropped
///    with a `SETTINGS_TIMEOUT` GOAWAY (RFC 9113 §6.5.3).
/// 2. **Idle reaping** — a connection with no in-flight streams that has
///    seen no inbound traffic for [`ClientConfig::h2_idle_timeout`] is
///    closed so idle driver threads do not accumulate.
/// 3. **Keepalive PING** — after [`ClientConfig::h2_ping_interval`] of
///    inbound silence a PING is sent; if no frame at all arrives within
///    [`ClientConfig::h2_ping_timeout`] the peer is presumed dead and the
///    connection is dropped.
///
/// Returns `false` when the driver should shut down.
#[allow(clippy::too_many_arguments)]
fn apply_liveness(
    conn: &mut DriverConn<'_>,
    pending: &mut HashMap<u32, Pending>,
    accepting: &Arc<AtomicBool>,
    cfg: &DriverConfig,
    started: std::time::Instant,
    last_rx: &mut std::time::Instant,
    last_ping: &mut Option<std::time::Instant>,
    has_work: bool,
) -> bool {
    use std::sync::atomic::Ordering;
    let now = std::time::Instant::now();

    if let Some(t) = cfg.h2_settings_timeout {
        if (conn.settings_ack_pending() || !conn.peer_settings_received())
            && now.duration_since(started) >= t
        {
            conn.send_goaway(ErrorCode::SettingsTimeout, b"peer did not ACK SETTINGS");
            accepting.store(false, Ordering::Release);
            fail_all(
                pending,
                Error::h2(
                    ErrorCode::SettingsTimeout.as_u32(),
                    "peer did not ACK our SETTINGS",
                ),
            );
            return false;
        }
    }

    if !has_work {
        if let Some(t) = cfg.h2_idle_timeout {
            if now.duration_since(*last_rx) >= t {
                conn.send_goaway(ErrorCode::NoError, b"idle timeout");
                accepting.store(false, Ordering::Release);
                return false;
            }
        }
    }

    if let Some(interval) = cfg.h2_ping_interval {
        if now.duration_since(*last_rx) >= interval {
            match *last_ping {
                None => {
                    let nanos = now.duration_since(started).as_nanos() as u64;
                    conn.send_ping(nanos.to_be_bytes());
                    *last_ping = Some(now);
                }
                Some(sent) => {
                    if *last_rx < sent {
                        if let Some(pt) = cfg.h2_ping_timeout {
                            if now.duration_since(sent) >= pt {
                                accepting.store(false, Ordering::Release);
                                fail_all(pending, Error::eof());
                                return false;
                            }
                        }
                    } else {
                        *last_ping = None;
                    }
                }
            }
        } else {
            *last_ping = None;
        }
    }
    true
}

/// Start an admitted request with its original head deadline.
fn open_command(
    conn: &mut DriverConn<'_>,
    pending: &mut HashMap<u32, Pending>,
    stream_bodies: &mut HashMap<u32, StreamBody>,
    entry: DeferredCommand,
    stats: Option<&Stats>,
) {
    let (fields, priority, timeout, end_headers) = match &entry.command {
        H2Cmd::Request {
            fields,
            priority,
            timeout,
            body,
            end_stream,
            ..
        } => (fields, *priority, *timeout, body.is_none() && *end_stream),
        H2Cmd::RequestStream {
            fields,
            priority,
            timeout,
            ..
        } => (fields, *priority, *timeout, false),
        H2Cmd::Shutdown => return,
    };
    let sid = match conn.open_request(priority) {
        Ok(sid) => sid,
        Err(error) => {
            entry.reject(error);
            return;
        }
    };
    if let Err(error) = conn.send_headers(sid, fields, end_headers) {
        conn.discard_idle_stream(sid);
        entry.reject(error);
        return;
    }
    if let Some(s) = stats {
        s.h2_streams_total.fetch_add(1, Ordering::Relaxed);
        if let Some(queued_at) = entry.queued_at {
            s.h2_deferred_admitted.fetch_add(1, Ordering::Relaxed);
            Stats::add_duration_us(&s.h2_deferred_wait_us, queued_at.elapsed());
        }
    }
    let reply = match entry.command {
        H2Cmd::Request {
            body,
            end_stream,
            reply,
            ..
        } => {
            if let Some(bytes) = body {
                if let Err(error) = conn.send_data(sid, bytes, end_stream) {
                    conn.send_rst(sid, ErrorCode::Cancel);
                    let _ = reply.send(Err(error));
                    return;
                }
            }
            reply
        }
        H2Cmd::RequestStream { body, reply, .. } => {
            stream_bodies.insert(
                sid,
                StreamBody {
                    rx: body,
                    pending_chunk: None,
                },
            );
            reply
        }
        H2Cmd::Shutdown => unreachable!("shutdown handled before stream admission"),
    };
    pending.insert(sid, Pending::new(reply, timeout, entry.deadline));
}

/// Fail every pending stream whose per-request deadline has passed:
/// reset the stream with `CANCEL` and surface a timeout to the caller.
/// The connection itself survives — only the stalled request is dropped.
fn check_timeouts(
    conn: &mut DriverConn<'_>,
    pending: &mut HashMap<u32, Pending>,
    stats: Option<&Stats>,
) {
    use std::sync::atomic::Ordering;
    let now = std::time::Instant::now();
    pending.retain(|&sid, p| {
        if p.deadline.is_some_and(|d| now >= d) {
            conn.send_rst(sid, ErrorCode::Cancel);
            if let Some(s) = stats {
                s.h2_streams_timed_out.fetch_add(1, Ordering::Relaxed);
            }
            p.fail(Error::timeout("h2 response did not complete in time"));
            false
        } else {
            true
        }
    });
}

/// Feed streaming request-body chunks into the connection, respecting
/// flow control. Chunks that cannot be queued yet are held for the next
/// poll; a disconnected channel ends the stream.
fn drain_stream_bodies(
    conn: &mut DriverConn<'_>,
    bodies: &mut HashMap<u32, StreamBody>,
    pending: &mut HashMap<u32, Pending>,
) -> bool {
    let mut more = false;
    bodies.retain(|&sid, b| {
        // A continuously producing channel must not starve other streams,
        // inbound WINDOW_UPDATE frames or deadline processing.
        for _ in 0..64 {
            if let Some(chunk) = b.pending_chunk.as_mut() {
                if let Err(error) = conn.send_body_chunk(sid, chunk) {
                    fail_request_body(conn, pending, sid, error);
                    return false;
                }
                if !chunk.is_empty() {
                    return true;
                }
                b.pending_chunk = None;
            }
            match b.rx.try_recv() {
                Ok(Ok(chunk)) => {
                    if chunk.is_empty() {
                        continue;
                    }
                    b.pending_chunk = Some(chunk);
                }
                Ok(Err(error)) => {
                    fail_request_body(conn, pending, sid, error);
                    return false;
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    if let Err(error) = conn.send_data(sid, Bytes::new(), true) {
                        fail_request_body(conn, pending, sid, error);
                    }
                    return false;
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => return true,
            }
        }
        // The producer may already have sent its last notification.
        more = true;
        true
    });
    more
}

fn fail_request_body(
    conn: &mut DriverConn<'_>,
    pending: &mut HashMap<u32, Pending>,
    stream_id: u32,
    error: Error,
) {
    // END_STREAM would present a truncated prefix as a complete request.
    // Reset only this stream and preserve the producer error for the caller.
    conn.send_rst(stream_id, ErrorCode::Cancel);
    if let Some(mut request) = pending.remove(&stream_id) {
        request.fail(error);
    }
}

/// Drain and dispatch connection events to pending streams.
fn drain_events(
    conn: &mut DriverConn<'_>,
    pending: &mut HashMap<u32, Pending>,
    goaway: &mut bool,
    accepting: &Arc<AtomicBool>,
    max_body: usize,
    feedback: &Arc<Feedback>,
) {
    while let Some(ev) = conn.next_event() {
        match ev {
            Event::Headers {
                stream_id,
                headers,
                end_stream,
                ..
            } => {
                if let Some(p) = pending.get_mut(&stream_id) {
                    match build_response(headers) {
                        Ok(head) => {
                            if end_stream {
                                if let Some(reply) = p.reply.take() {
                                    let _ = reply.send(Ok(H2Response {
                                        head,
                                        body: Body::Empty,
                                        trailers: p.trailers.clone(),
                                    }));
                                }
                                pending.remove(&stream_id);
                            } else {
                                if let Some(reply) = p.reply.take() {
                                    let (tx, rx) = channel();
                                    let credit = Credit::new(feedback);
                                    p.body_tx = Some((tx, credit.clone()));
                                    let body = Body::Stream(ChannelStream::controlled(rx, credit));
                                    let _ = reply.send(Ok(H2Response {
                                        head,
                                        body,
                                        trailers: p.trailers.clone(),
                                    }));
                                }
                                p.deadline = deadline_from(p.timeout);
                            }
                        }
                        Err(e) => {
                            if conn.stream_open(stream_id) {
                                conn.send_rst(stream_id, ErrorCode::ProtocolError);
                            }
                            p.fail(e);
                            pending.remove(&stream_id);
                        }
                    }
                }
            }
            Event::Data {
                stream_id,
                data,
                end_stream,
            } => {
                let Some(p) = pending.get_mut(&stream_id) else {
                    conn.release_buffered(data.len());
                    continue;
                };
                if data.len() > max_body.saturating_sub(p.body_len) {
                    conn.release_buffered(data.len());
                    if conn.stream_open(stream_id) {
                        conn.send_rst(stream_id, ErrorCode::EnhanceYourCalm);
                    }
                    p.fail(Error::overflow("response body exceeds limit"));
                    pending.remove(&stream_id);
                    continue;
                }
                let Some((tx, credit)) = &p.body_tx else {
                    conn.release_buffered(data.len());
                    if conn.stream_open(stream_id) {
                        conn.send_rst(stream_id, ErrorCode::ProtocolError);
                    }
                    p.fail(Error::protocol("DATA before response headers"));
                    pending.remove(&stream_id);
                    continue;
                };
                if !data.is_empty() {
                    p.body_len += data.len();
                    credit.enqueue(data.len());
                    if tx.send(Ok(data)).is_err() {
                        if conn.stream_open(stream_id) {
                            conn.send_rst(stream_id, ErrorCode::Cancel);
                        }
                        pending.remove(&stream_id);
                        continue;
                    }
                    p.deadline = deadline_from(p.timeout);
                }
                if end_stream {
                    // A streaming upload can outlive its response. Retire
                    // stream credit while the queue budget still accounts
                    // for any response bytes the caller has not read.
                    conn.retain_data(stream_id, 0);
                    pending.remove(&stream_id);
                }
            }
            Event::Trailers { stream_id, headers } => {
                if let Some(p) = pending.get_mut(&stream_id) {
                    let mut map = HeaderMap::with_capacity(headers.len());
                    for f in headers {
                        map.append(f.name, f.value);
                    }
                    *crate::lock(&p.trailers) = Some(map);
                    conn.retain_data(stream_id, 0);
                    pending.remove(&stream_id);
                }
            }
            Event::Rst {
                stream_id,
                error_code,
            } => {
                if let Some(mut p) = pending.remove(&stream_id) {
                    let err = Error::h2(error_code.as_u32(), "stream reset by peer");
                    // A mid-stream reset must also reach callers that
                    // already consumed the response head and are reading
                    // the streaming body: silently dropping `body_tx`
                    // would look like a clean end-of-stream and a gRPC
                    // caller would report a truncated response as OK.
                    p.fail(err);
                }
            }
            Event::StreamError {
                stream_id,
                error_code,
                message,
            } => {
                // A locally-detected stream error (e.g. content-length
                // mismatch): surface it to the caller and drop the
                // stream. The connection itself stays usable. If the
                // response head was already delivered (so `reply` was
                // consumed), the error still reaches the caller through
                // the streaming body channel.
                if let Some(mut p) = pending.remove(&stream_id) {
                    let err = Error::h2(error_code.as_u32(), message.as_str());
                    p.fail(err);
                }
            }
            Event::GoAway {
                error_code,
                last_stream_id,
                ..
            } => {
                accepting.store(false, std::sync::atomic::Ordering::Release);
                *goaway = true;
                pending.retain(|&sid, p| {
                    if sid <= last_stream_id {
                        return true;
                    }
                    p.fail(Error::h2(error_code.as_u32(), "peer sent GOAWAY"));
                    false
                });
            }
            _ => {}
        }
    }
}

/// Rebuild a response head from an h2 header block.
fn build_response(headers: Vec<HeaderField>) -> Result<ResponseHead> {
    let mut status = StatusCode::OK;
    let mut map = HeaderMap::with_capacity(headers.len().saturating_sub(1));
    for f in headers {
        if f.name.is_pseudo() {
            if f.name.as_str() == ":status" {
                let code: u16 = std::str::from_utf8(f.value.as_bytes())
                    .ok()
                    .and_then(|s| s.parse().ok())
                    .ok_or_else(|| Error::protocol("missing/invalid :status"))?;
                status = StatusCode::from_u16(code);
            }
            // Other pseudo-headers are ignored in responses.
        } else {
            map.append(f.name, f.value);
        }
    }
    Ok(ResponseHead {
        status,
        version: Version::HTTP_2,
        headers: map,
    })
}

fn h2_config(cfg: &ClientConfig) -> H2Config {
    let mut c = H2Config {
        client: true,
        max_send_buffer: cfg.max_body,
        auto_release_credit: false,
        ..Default::default()
    };
    // This client does not consume server-push streams (RFC 9113 §6.5.2).
    c.local_settings.enable_push = 0;
    if c.local_settings.initial_window_size < 256 * 1024 {
        c.local_settings.initial_window_size = 256 * 1024;
    }
    if let Ok(hl) = cfg.max_header_list.try_into() {
        c.local_settings.max_header_list_size = hl;
    }
    c
}

/// The base64url-encoded `HTTP2-Settings` value the client advertises for
/// an RFC 7540 §3.2 `h2c` Upgrade, derived from the same settings the h2
/// driver will advertise once the connection switches.
pub(crate) fn upgrade_settings_b64(cfg: &ClientConfig) -> String {
    let c = h2_config(cfg);
    crate::courierust_crypto::base64::encode_url_no_pad(&c.local_settings.to_wire())
}

fn fail_all(pending: &mut HashMap<u32, Pending>, err: Error) {
    for (_, mut p) in pending.drain() {
        p.fail(err.clone());
    }
}

/// Convert a header list into the HPACK fields for an h2 request.
///
/// `scheme` is the transport scheme (`http`/`https`); `authority` is the
/// request URI's authority (`host:port`), used as the `:authority`
/// pseudo-header when the request itself carries no `authority`/`host`
/// header (RFC 9113 §8.3.1 — nginx rejects requests without it).
pub fn request_fields(
    req: &crate::courierust_http::request::Request<Body>,
    scheme: &str,
    authority: &str,
) -> Vec<HeaderField> {
    crate::courierust_http::request::h2_fields(
        &req.method,
        &req.uri,
        &req.headers,
        scheme,
        Some(authority),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deferred_deadlines_expire_behind_a_longer_lived_request() {
        let make = |timeout| {
            let (reply, receiver) = channel();
            (
                DeferredCommand {
                    command: H2Cmd::Request {
                        fields: Vec::new(),
                        body: None,
                        end_stream: true,
                        priority: Priority::default(),
                        timeout,
                        reply,
                    },
                    deadline: deadline_from(timeout),
                    queued_at: None,
                },
                receiver,
            )
        };
        let (waiting, waiting_reply) = make(None);
        let (expired, expired_reply) = make(Some(Duration::ZERO));
        let mut deferred = DeferredQueue::default();
        let stats = Stats::default();
        deferred.push(waiting, Some(&stats));
        deferred.push(expired, Some(&stats));
        deferred.expire(Instant::now());
        assert_eq!(stats.snapshot().h2_deferred_peak, 2);
        assert_eq!(stats.snapshot().h2_deferred_admitted, 0);
        assert_eq!(deferred.entries.len(), 1);
        assert!(matches!(
            waiting_reply.try_recv(),
            Err(std::sync::mpsc::TryRecvError::Empty)
        ));
        assert_eq!(
            expired_reply.try_recv().unwrap().err().unwrap().kind,
            crate::courierust_error::ErrorKind::Timeout
        );
    }

    #[test]
    fn requests_wait_for_initial_settings_and_a_nonzero_stream_limit() {
        use crate::courierust_h2::{
            frame::Frame,
            settings::{Setting, SETTINGS_MAX_CONCURRENT_STREAMS},
        };
        let (mut peer, socket) = crate::courierust_net::wake::wakeup_pair().unwrap();
        let stream = ConnStream::plain(socket);
        let mut conn = Connection::new(
            Counting::new(
                &stream,
                Arc::new(AtomicUsize::new(0)),
                Arc::new(AtomicUsize::new(0)),
            ),
            Counting::new(
                &stream,
                Arc::new(AtomicUsize::new(0)),
                Arc::new(AtomicUsize::new(0)),
            ),
            h2_config(&ClientConfig::default()),
        );
        assert!(stream_limit_reached(&conn));
        for limit in [0, 2] {
            let mut bytes = crate::courierust_bytes::BytesMut::new();
            Frame::Settings {
                ack: false,
                entries: vec![Setting {
                    id: SETTINGS_MAX_CONCURRENT_STREAMS,
                    value: limit,
                }],
            }
            .encode(&mut bytes);
            std::io::Write::write_all(&mut peer, &bytes).unwrap();
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            while conn.peer_settings().max_concurrent_streams != limit {
                conn.poll_available(64).unwrap();
                assert!(std::time::Instant::now() < deadline);
                std::thread::yield_now();
            }
            assert_eq!(stream_limit_reached(&conn), limit == 0);
        }
    }

    impl H2Conn {
        fn load(&self) -> usize {
            self.selection_rank().2
        }
        fn is_idle(&self) -> bool {
            !self.selection_rank().1
        }
    }

    /// A bare `H2Conn` with inert shared state, for accounting tests that
    /// never touch the driver thread.
    fn test_conn() -> H2Conn {
        let (tx, _rx) = channel::<H2Cmd>();
        let (_reader, writer) = crate::courierust_net::wake::wakeup_pair().unwrap();
        H2Conn {
            tx,
            wake: Arc::new(writer),
            peer: "127.0.0.1:1".parse().unwrap(),
            accepting: Arc::new(AtomicBool::new(true)),
            load: Arc::new(DriverLoad::default()),
        }
    }

    #[test]
    fn reserve_release_balances_to_idle() {
        let conn = test_conn();
        assert!(conn.is_idle(), "fresh connection must be idle");
        // A header-only request and a 1 MiB body request.
        conn.reserve(0);
        conn.reserve(1 << 20);
        assert!(!conn.is_idle());
        conn.release(0);
        conn.release(1 << 20);
        assert!(
            conn.is_idle(),
            "balanced reserve/release must return to idle"
        );
        assert_eq!(conn.load(), 0);
    }

    #[test]
    fn load_weights_bodies_over_stream_count() {
        let conn = test_conn();
        // One connection: a single 1 MiB upload (1 stream, ~16 body units).
        conn.reserve(1 << 20);
        let big_upload_load = conn.load();
        // Another connection: four header-only requests (4 streams, 0 body).
        conn.release(1 << 20);
        for _ in 0..4 {
            conn.reserve(0);
        }
        let four_small_load = conn.load();
        assert!(
            big_upload_load > four_small_load,
            "one 1 MiB upload must outweigh four header-only RPCs: {big_upload_load} vs {four_small_load}"
        );
        // And a header-only request is cheaper than a 64 KiB body request.
        conn.release(0);
        conn.release(0);
        conn.release(0);
        conn.release(0);
        conn.reserve(64 * 1024);
        assert_eq!(conn.load(), 2, "one stream + one 64 KiB body unit");
    }

    #[test]
    fn ewma_updates_and_caps() {
        let conn = test_conn();
        assert_eq!(conn.load(), 0, "no samples yet -> no latency term");
        conn.note_service_us(1_000); // first sample seeds the EWMA
        conn.note_service_us(1_000);
        conn.note_service_us(1_000);
        assert_eq!(conn.load(), 1, "1 ms of service time adds one unit");
        // A pathological sample is capped, so load stays bounded.
        conn.note_service_us(60_000_000);
        assert!(conn.load() <= 10 + 1, "EWMA term must stay within its cap");
    }

    #[test]
    fn idle_wins_over_stale_ewma() {
        let conn = test_conn();
        // One pathological request leaves a high EWMA term…
        conn.note_service_us(60_000_000);
        // …but once released the connection is idle again. The pool must
        // prefer it on that basis (a free connection is free regardless of
        // latency history); `load` alone would skip it forever because an
        // idle connection's EWMA only decays on new samples.
        assert!(conn.is_idle(), "released connection must be idle");
        assert!(
            conn.load() > 0,
            "the EWMA term still shows in load, which is why idle-first matters"
        );
        conn.reserve(0);
        assert!(!conn.is_idle());
        conn.release(0);
        assert!(conn.is_idle());
    }
}

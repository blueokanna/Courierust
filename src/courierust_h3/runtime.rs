//! A dependency-free HTTP/3 runtime over UDP/QUIC.
//!
//! The runtime intentionally keeps the reactor and protocol state separate:
//! one UDP thread owns connection maps and packet-number spaces, while a
//! bounded set of ordinary Rust threads runs completed application handlers.
//! A partial or slow request therefore retains bounded buffers but never
//! reserves an application worker.

mod buffers;
mod control;
mod message;
mod requests;
mod schedule;

use self::buffers::{Buffered, Buffers};
use self::message::{MessageKind, MessageWire};
use self::requests::{Phase, Requests};
use self::schedule::{Id, Schedule, Ticket};
use crate::courierust_body::Body;
use crate::courierust_error::{Error, ErrorKind, Result};
use crate::courierust_h3::frame as h3frame;
use crate::courierust_h3::qpack::FieldLine;
use crate::courierust_h3::QpackConnection;
use crate::courierust_http::header::{HeaderMap, HeaderName, HeaderValue};
use crate::courierust_http::method::Method;
use crate::courierust_http::request::{Request, RequestHead};
use crate::courierust_http::response::Response;
use crate::courierust_http::status::StatusCode;
use crate::courierust_http::uri::PathAndQuery;
use crate::courierust_http::version::Version;
use crate::courierust_net::poller::{fd_of, udp_fd_of, Poller, WAKE_ID};
use crate::courierust_net::stats::Stats;
use crate::courierust_net::wake::{drain_wake, wake_nudge, wakeup_pair};
use crate::courierust_pool::ThreadPool;
use crate::courierust_quic::frame::Frame as QFrame;
use crate::courierust_quic::packet::{self, LongType};
use crate::courierust_quic::protection::{self, PacketKey};
use crate::courierust_quic::stream as stream_id;
use crate::courierust_quic::varint;
use crate::courierust_server::{worker_count, ConnectionInfo, Handler, ServerConfig, ServerStop};
use crate::courierust_tls::quic::{QuicClient, QuicServer, TransportParameters};
use crate::courierust_tls::RootStore;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::panic::{self, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAX_DATAGRAM: usize = 65_527;
const MIN_INITIAL_DATAGRAM: usize = 1200;
/// Smallest datagram that can be a valid QUIC packet: RFC 9000 §10.3
/// makes a short-header packet below 21 bytes unconditionally invalid,
/// so such a datagram must be discarded rather than answered.
const MIN_SHORT_DATAGRAM: usize = 21;
const MAX_PACKET_FRAMES: usize = 1024;
// Keep protected packets below the smallest practical UDP path MTU. A TLS
// flight is split into multiple CRYPTO frames; QUIC retransmits each packet
// independently, so one oversized flight must never become one datagram.
const MAX_CRYPTO_CHUNK: usize = 1000;
const MAX_CRYPTO_BUFFER: usize = 16 * 1024 * 1024;
const MAX_STREAM_CHUNKS: usize = 4096;
const MAX_H3_STREAMS: usize = 1024;
// Keep the advertised allowance in sync with the receiver. This includes
// control, QPACK and reserved stream types (RFC 9114 §6.2.3).
const MAX_H3_UNI_STREAMS: usize = 16;
const MAX_H3_PENDING_REQUESTS: usize = 256;
const H3_REQUEST_REJECTED: u32 = 0x010b;
const H3_REQUEST_CANCELLED: u32 = 0x010c;
const MAX_H3_CONNECTION_BUFFER: usize = 64 * 1024 * 1024;
/// Upper bound on datagrams drained per poll wake. A peer that floods
/// (or a zero-length datagram burst) must not starve the reactor's
/// ready queue. Timers and response flushing run between drains.
const MAX_DATAGRAMS_PER_POLL: usize = 256;
const ACK_DELAY: Duration = Duration::from_millis(2);
/// Lower bound of the adaptive ACK batch window: enough to coalesce a
/// same-burst cluster on loopback/DC, small enough not to add a visible
/// round to a single-request flow.
const MIN_ACK_DELAY: Duration = Duration::from_micros(250);

/// `COURIERUST_H3_ACK_DELAY_MS` override for the interactive ACK batch
/// window (production default [`ACK_DELAY`]). Read once: the ACK path
/// runs per batch, so the env probe must not repeat per packet.
fn ack_delay() -> Duration {
    static DELAY: std::sync::OnceLock<Duration> = std::sync::OnceLock::new();
    *DELAY.get_or_init(|| {
        std::env::var("COURIERUST_H3_ACK_DELAY_MS")
            .ok()
            .and_then(|value| value.parse::<u64>().ok())
            .map(Duration::from_millis)
            .unwrap_or(ACK_DELAY)
    })
}

/// `COURIERUST_H3_MIN_ACK_DELAY_MS` override (production default
/// [`MIN_ACK_DELAY`]).
fn min_ack_delay() -> Duration {
    static DELAY: std::sync::OnceLock<Duration> = std::sync::OnceLock::new();
    *DELAY.get_or_init(|| {
        std::env::var("COURIERUST_H3_MIN_ACK_DELAY_MS")
            .ok()
            .and_then(|value| value.parse::<u64>().ok())
            .map(Duration::from_millis)
            .unwrap_or(MIN_ACK_DELAY)
    })
}

/// `COURIERUST_H3_CWND` override for the initial congestion window in
/// bytes (production default 12 000). A larger value admits a large
/// request body in fewer ACK-paced rounds; clamped to a sane range so a
/// typo cannot disable flow control.
fn initial_congestion_window() -> usize {
    static CWND: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *CWND.get_or_init(|| {
        std::env::var("COURIERUST_H3_CWND")
            .ok()
            .and_then(|value| value.parse::<usize>().ok())
            .unwrap_or(12_000)
            .clamp(1_200, 1 << 20)
    })
}

/// Cached `COURIERUST_H3_TRACE` presence. The packet-level event trace
/// (send / ACK / credit) runs on the hot path, so the env probe is
/// evaluated once per process instead of once per packet.
fn h3_packet_trace() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| std::env::var_os("COURIERUST_H3_TRACE").is_some())
}

fn h3_debug() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| std::env::var_os("COURIERUST_H3_DEBUG").is_some())
}

/// Role tag used by the packet event trace.
fn h3_role(server: bool) -> &'static str {
    if server {
        "server"
    } else {
        "client"
    }
}

/// `COURIERUST_H3_RETRY=0` disables the server's Retry address
/// validation (benchmark knob; default Retry is on).
///
/// NOTE: with Retry disabled the server sends its Initial+Handshake
/// flight (certificate chain, usually several KB) to a *spoofable*
/// source address with no RFC 9000 §8.1 anti-amplification accounting —
/// a single 1200-byte forged Initial can direct that flight at a victim.
/// Unlike the Retry/token path, no per-connection 3× byte budget is
/// enforced here. Public-facing servers must keep Retry enabled (the
/// default); `COURIERUST_H3_RETRY=0` is for trusted, loopback-only
/// benchmarking.
fn h3_retry_enabled() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| std::env::var("COURIERUST_H3_RETRY").ok().as_deref() != Some("0"))
}
/// RFC 9000 §9.3.3: PATH_CHALLENGE probe timeout — after this long without
/// a matching PATH_RESPONSE the probe is retried once, then the pending
/// path is abandoned (the validated path remains authoritative).
const PATH_VALIDATION_TIMEOUT: Duration = Duration::from_millis(300);
/// Floor for the per-connection loss time threshold once an RTT sample
/// exists. See [`QuicTransport::loss_detection_threshold`] for why a
/// sub-millisecond floor is wrong on loopback / loaded machines.
///
/// 50 ms absorbs the peer's ACK batching (2 ms), both reactors' poll
/// latency (5 ms each) and the scheduling jitter of a loaded CI runner.
/// With the old 25 ms floor a busy peer's ACK could still arrive after
/// the client had already declared the packet lost, which under
/// sustained load turned into a retransmit storm (each "loss" collapsed
/// the congestion window and re-queued a retransmission, adding load and
/// delaying the next ACK further) until the 8-retransmit cap killed a
/// perfectly healthy connection.
const LOSS_TIMEOUT_FLOOR: Duration = Duration::from_millis(50);
/// RFC 9002 §6.1.1 time-threshold loss detection factor (9/8).
const TIME_THRESHOLD_NUM: u32 = 9;
const TIME_THRESHOLD_DEN: u32 = 8;
/// RFC 9002 §6.1.1 packet-threshold loss detection: a packet is declared
/// lost when `largest_acked` is at least this many packet numbers ahead
/// of it (the RFC's default `kPacketThreshold = 3`).
const PACKET_THRESHOLD: u64 = 3;
const MAX_RETRANSMITS: u8 = 8;
/// Automatic key update cadence: packets sent on one application key
/// phase before deriving the next (RFC 9001 §6 — long-lived
/// connections must not reuse a single AEAD key generation forever).
/// Overridable with `COURIERUST_KEY_UPDATE_PACKETS` (tests force a tiny
/// value to exercise the update deterministically).
const KEY_UPDATE_PACKETS: u64 = 4096;

fn key_update_threshold() -> u64 {
    std::env::var("COURIERUST_KEY_UPDATE_PACKETS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(KEY_UPDATE_PACKETS)
}
const RETRY_TOKEN_TTL: u64 = 30;
const RETRY_CLOCK_SKEW: u64 = 5;
const RETRY_TOKEN_VERSION: u8 = 1;
const H3_CONTROL_STREAM: u64 = h3frame::STREAM_TYPE_CONTROL;
const H3_QPACK_ENCODER_STREAM: u64 = h3frame::STREAM_TYPE_QPACK_ENCODER;
const H3_QPACK_DECODER_STREAM: u64 = h3frame::STREAM_TYPE_QPACK_DECODER;

// QPACK dynamic-table settings we advertise (RFC 9204). 4096 is a sane
// default capacity; 100 blocked streams bounds how many field sections we
// will buffer waiting for the peer's encoder stream to catch up.
const QPACK_MAX_TABLE_CAPACITY: u64 = 4096;
const QPACK_BLOCKED_STREAMS: u64 = 100;
// Client-initiated unidirectional stream ids: control 2, encoder 6,
// decoder 10 (RFC 9114 §6.2). Server-initiated: control 3, encoder 7,
// decoder 11.
const CLIENT_QPACK_ENCODER_STREAM: u64 = 6;
const CLIENT_QPACK_DECODER_STREAM: u64 = 10;

/// A field section that was blocked on QPACK encoder-stream progress and
/// can now be decoded: (request/response stream id, decoded fields).
type UnblockedSection = (u64, Vec<FieldLine>);

/// A stream error waiting for the socket. A malformed message aborts that
/// one stream (RFC 9114 §4.1.2), but the frames go out from a context that
/// owns the socket — the decode path only has `&mut self` — so the abort
/// is queued here and flushed on the next tick (see [`send_stream_signals`]).
struct PendingStreamSignal {
    stream_id: u64,
    /// Application error code, e.g. `H3_MESSAGE_ERROR`.
    code: u32,
    stop_sending: bool,
    /// `Some(final_size)` resets the local send direction as well: a client
    /// aborting a response while its request body is still in flight must
    /// not leave the server waiting for bytes that will never arrive
    /// (RFC 9000 §3.5, §19.4). The value is the size already committed to.
    reset_final_size: Option<u64>,
}

/// Server idle receive window: bounds how long the reactor parks on the
/// poller with no datagram pending. Datagrams and the completed-response
/// self-pipe both wake the poller immediately; this only paces idle
/// periodic work (retransmit, response queue).
const SERVER_IDLE_TIMEOUT_MS: i32 = 5;
/// Override for the server/loopback reactor poll timeout, in ms.
/// `COURIERUST_H3_SERVER_POLL_MS` (default `SERVER_IDLE_TIMEOUT_MS`).
/// Smaller values trade a little CPU for tighter wake latency on
/// platforms where the self-pipe does not always interrupt the poll.
fn server_poll_ms() -> i32 {
    std::env::var("COURIERUST_H3_SERVER_POLL_MS")
        .ok()
        .and_then(|v| v.parse::<i32>().ok())
        .filter(|v| *v >= 1)
        .unwrap_or(SERVER_IDLE_TIMEOUT_MS)
}

/// Client driver poll timeout while the connection is busy (outstanding
/// requests or unacknowledged data), in ms.
/// `COURIERUST_H3_CLIENT_POLL_MS` (default 5). Small values bound how
/// long a lost wake defers command dispatch.
fn client_busy_poll_ms() -> i32 {
    std::env::var("COURIERUST_H3_CLIENT_POLL_MS")
        .ok()
        .and_then(|v| v.parse::<i32>().ok())
        .filter(|v| *v >= 1)
        .unwrap_or(5)
}

/// Client driver poll timeout while the connection is idle (no active
/// work), in ms. `COURIERUST_H3_CLIENT_IDLE_POLL_MS` (default 10).
/// Small enough that a lost wake does not park an incoming command for
/// the old 50 ms; large enough to stay cheap for many idle connections.
fn client_idle_poll_ms() -> i32 {
    std::env::var("COURIERUST_H3_CLIENT_IDLE_POLL_MS")
        .ok()
        .and_then(|v| v.parse::<i32>().ok())
        .filter(|v| *v >= 1)
        .unwrap_or(10)
}
/// Poller id for the reactor's UDP socket (see `Poller::register`).
const SOCKET_ID: usize = 1;

type LevelIndex = usize;
const INITIAL: LevelIndex = 0;
const HANDSHAKE: LevelIndex = 1;
const APPLICATION: LevelIndex = 2;

type OpenPacket = (LevelIndex, u64, Vec<QFrame>, usize);

/// Verification inputs and limits needed only while opening a connection.
pub(crate) struct ClientRequestOptions<'a> {
    pub(crate) roots: &'a RootStore,
    pub(crate) verify: bool,
    pub(crate) now: i64,
    pub(crate) max_header_list: usize,
    pub(crate) max_body: usize,
    pub(crate) stats: Option<Arc<Stats>>,
}

#[derive(Clone, Copy)]
struct H3Limits {
    max_header_list: usize,
    max_body: usize,
}

fn protocol(message: impl Into<String>) -> Error {
    Error::with_message(ErrorKind::Protocol, message.into())
}

fn io_error(message: impl Into<String>) -> Error {
    Error::with_message(ErrorKind::Io, message.into())
}

fn tls_error(error: crate::courierust_tls::TlsError) -> Error {
    Error::with_message(ErrorKind::Other, error.to_string())
}

fn random_cid() -> Result<Vec<u8>> {
    let mut cid = [0u8; 8];
    if !crate::courierust_tls::crypto::rng::fill_random(&mut cid) {
        return Err(protocol("OS randomness unavailable for QUIC connection id"));
    }
    Ok(cid.to_vec())
}

fn transport_parameters_for_limits(max_header_list: usize, max_body: usize) -> TransportParameters {
    let stream_limit = (max_body.saturating_add(max_header_list) as u64).min(varint::MAX);
    TransportParameters {
        initial_max_streams_bidi: MAX_H3_STREAMS as u64,
        initial_max_streams_uni: MAX_H3_UNI_STREAMS as u64,
        initial_max_data: (MAX_H3_CONNECTION_BUFFER as u64).max(stream_limit),
        initial_max_stream_data_bidi_local: stream_limit,
        initial_max_stream_data_bidi_remote: stream_limit,
        ..TransportParameters::default()
    }
}

#[derive(Clone)]
struct RetryProtector {
    secret: [u8; 32],
}

struct RetryToken {
    retry_dcid: Vec<u8>,
    original_dcid: Vec<u8>,
}

impl RetryProtector {
    fn new() -> Result<Self> {
        let mut secret = [0u8; 32];
        if !crate::courierust_tls::crypto::rng::fill_random(&mut secret) {
            return Err(protocol("OS randomness unavailable for QUIC Retry secret"));
        }
        Ok(Self { secret })
    }

    fn mint(&self, peer: SocketAddr, original_dcid: &[u8], retry_dcid: &[u8]) -> Result<Vec<u8>> {
        if original_dcid.is_empty()
            || original_dcid.len() > 20
            || retry_dcid.is_empty()
            || retry_dcid.len() > 20
        {
            return Err(protocol("invalid connection ID in QUIC Retry token"));
        }
        let timestamp = unix_seconds();
        let mut token = Vec::with_capacity(1 + 8 + 1 + 18 + 1 + 20 + 1 + 20 + 32);
        token.push(RETRY_TOKEN_VERSION);
        token.extend_from_slice(&timestamp.to_be_bytes());
        encode_peer_address(&mut token, peer);
        token.push(original_dcid.len() as u8);
        token.extend_from_slice(original_dcid);
        token.push(retry_dcid.len() as u8);
        token.extend_from_slice(retry_dcid);
        let mac = retry_mac(&self.secret, &token);
        token.extend_from_slice(&mac);
        Ok(token)
    }

    fn validate(&self, peer: SocketAddr, token: &[u8]) -> Option<RetryToken> {
        if token.len() < 1 + 8 + 1 + 2 + 1 + 1 + 1 + 32 {
            return None;
        }
        let body_len = token.len().checked_sub(32)?;
        let (body, supplied_mac) = token.split_at(body_len);
        let expected_mac = retry_mac(&self.secret, body);
        if !constant_time_equal(&expected_mac, supplied_mac) {
            return None;
        }
        let mut pos = 0usize;
        if body.get(pos).copied()? != RETRY_TOKEN_VERSION {
            return None;
        }
        pos += 1;
        let timestamp = u64::from_be_bytes(body.get(pos..pos + 8)?.try_into().ok()?);
        pos += 8;
        let (encoded_peer, used) = decode_peer_address(&body[pos..])?;
        pos += used;
        if encoded_peer != peer {
            return None;
        }
        let original_len = *body.get(pos)? as usize;
        pos += 1;
        if !(1..=20).contains(&original_len) {
            return None;
        }
        let original_end = pos.checked_add(original_len)?;
        let original_dcid = body.get(pos..original_end)?.to_vec();
        pos = original_end;
        let retry_len = *body.get(pos)? as usize;
        pos += 1;
        if !(1..=20).contains(&retry_len) {
            return None;
        }
        let retry_end = pos.checked_add(retry_len)?;
        let retry_dcid = body.get(pos..retry_end)?.to_vec();
        if retry_end != body.len() {
            return None;
        }
        let now = unix_seconds();
        if timestamp > now.saturating_add(RETRY_CLOCK_SKEW)
            || now.saturating_sub(timestamp) > RETRY_TOKEN_TTL
        {
            return None;
        }
        Some(RetryToken {
            retry_dcid,
            original_dcid,
        })
    }
}

fn unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

fn retry_mac(secret: &[u8; 32], body: &[u8]) -> [u8; 32] {
    use crate::courierust_tls::crypto::hash::Sha256;
    use crate::courierust_tls::crypto::hmac::hmac;

    let mut digest = Sha256::new();
    hmac(&mut digest, secret, body)
        .try_into()
        .expect("SHA-256 HMAC has a fixed 32-byte output")
}

fn constant_time_equal(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0u8;
    for (a, b) in left.iter().zip(right) {
        difference |= a ^ b;
    }
    difference == 0
}

fn encode_peer_address(out: &mut Vec<u8>, peer: SocketAddr) {
    match peer {
        SocketAddr::V4(address) => {
            out.push(4);
            out.extend_from_slice(&address.ip().octets());
            out.extend_from_slice(&address.port().to_be_bytes());
        }
        SocketAddr::V6(address) => {
            out.push(6);
            out.extend_from_slice(&address.ip().octets());
            out.extend_from_slice(&address.port().to_be_bytes());
        }
    }
}

fn decode_peer_address(buf: &[u8]) -> Option<(SocketAddr, usize)> {
    let family = *buf.first()?;
    let address_len = match family {
        4 => 4,
        6 => 16,
        _ => return None,
    };
    let end = 1usize.checked_add(address_len)?.checked_add(2)?;
    let address = buf.get(1..end - 2)?;
    let port = u16::from_be_bytes(buf.get(end - 2..end)?.try_into().ok()?);
    let peer = if family == 4 {
        SocketAddr::from((<[u8; 4]>::try_from(address).ok()?, port))
    } else {
        SocketAddr::from((<[u8; 16]>::try_from(address).ok()?, port))
    };
    Some((peer, end))
}

/// The TCP server owns the UDP reactor. Join it on every exit, including
/// failure to start the TCP event loop after binding the UDP socket.
pub(crate) struct Http3Handle {
    stop: ServerStop,
    join: Option<thread::JoinHandle<Result<()>>>,
}

impl Http3Handle {
    pub(crate) fn shutdown(&mut self) -> std::io::Result<()> {
        let Some(join) = self.join.take() else {
            return Ok(());
        };
        self.stop.request();
        join.join()
            .map_err(|_| std::io::Error::other("HTTP/3 reactor panicked"))?
            .map_err(std::io::Error::other)
    }
}

impl Drop for Http3Handle {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}

/// Start the reactor on an already-bound UDP socket.
///
/// Callers that can choose their own port (tests) use this to sidestep
/// two port-selection hazards that a TCP-derived port can hit on
/// Windows: the probe-then-bind race (the socket stays bound, so no
/// other socket can steal the port between choosing and binding), and
/// the independent TCP/UDP excluded-port ranges (Hyper-V/WinNAT reserve
/// ranges where a port a TCP socket just freed can still be unbindable
/// by UDP — WSAEACCES/10013). Probing with UDP makes the port UDP-valid
/// by construction.
pub(crate) fn spawn_server_with_socket(
    socket: UdpSocket,
    handler: Arc<dyn Handler>,
    mut config: ServerConfig,
    stop: ServerStop,
) -> std::io::Result<Http3Handle> {
    let mut tls = config.tls.take().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "ServerConfig.http3 requires a TLS identity",
        )
    })?;
    if tls.client_auth.is_some() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "ServerConfig.http3 cannot enforce client authentication \
             (mTLS is implemented for TLS 1.3 over TCP)",
        ));
    }
    if tls.max_version < crate::courierust_tls::TlsVersion::Tls13 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "HTTP/3 requires TLS 1.3",
        ));
    }
    tls.alpn.retain(|protocol| protocol == b"h3");
    if tls.alpn.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "HTTP/3 requires ServerConfig TLS ALPN to include h3",
        ));
    }
    socket.set_nonblocking(true)?;
    let mut reset_key = [0u8; 32];
    if !crate::courierust_tls::crypto::rng::fill_random(&mut reset_key) {
        return Err(std::io::Error::other(
            "OS randomness unavailable for stateless reset key",
        ));
    }
    let state = ServerState {
        connections: HashMap::new(),
        routes: HashMap::new(),
        schedule: Schedule::default(),
        handlers: VecDeque::new(),
        retry_protector: RetryProtector::new().map_err(std::io::Error::other)?,
        identity: tls.identity,
        alpn: tls.alpn,
        config,
        reset_key,
    };
    // Complete fallible setup before reporting readiness to the caller.
    let (reader, writer) = wakeup_pair()?;
    let writer = Arc::new(writer);
    stop.install_http3_wake(&writer);
    let pool = ThreadPool::with_size(worker_count(state.config.threads))?;
    let signal = stop.clone();
    let join = thread::Builder::new()
        .name("courierust-h3-reactor".into())
        .spawn(move || {
            let result = panic::catch_unwind(AssertUnwindSafe(|| {
                run_server(socket, state, handler, &pool, &signal, reader, writer)
            }));
            // A failed UDP reactor must not leave a TCP-only server claiming
            // to serve HTTP/3. Outstanding handlers hold no listener sockets.
            signal.request();
            pool.shutdown_detached();
            result.unwrap_or_else(|payload| panic::resume_unwind(payload))
        })?;
    Ok(Http3Handle {
        stop,
        join: Some(join),
    })
}

/// Create a fresh QUIC/TLS client connection and its nonblocking UDP socket.
fn build_client_connection(
    addr: SocketAddr,
    hostname: &str,
    authority: &str,
    options: &ClientRequestOptions<'_>,
) -> Result<(UdpSocket, ClientConnection)> {
    if options.max_body == 0 {
        return Err(protocol("HTTP/3 max_body must be non-zero"));
    }
    let socket = crate::courierust_net::outbound::udp_bind(
        match addr {
            SocketAddr::V4(_) => SocketAddr::from(([0, 0, 0, 0], 0)),
            SocketAddr::V6(_) => SocketAddr::from(([0u16; 8], 0)),
        },
        addr,
    )
    .map_err(|e| io_error(e.to_string()))?;
    socket
        .set_nonblocking(true)
        .map_err(|e| io_error(e.to_string()))?;
    let local_cid = random_cid()?;
    let server_cid = random_cid()?;
    let local_tp = transport_parameters_for_limits(options.max_header_list, options.max_body);
    let mut tls = QuicClient::new(
        hostname,
        vec![b"h3".to_vec()],
        options.verify,
        options.roots.clone(),
        options.now,
        local_tp.clone(),
        server_cid.clone(),
    );
    tls.start(&local_cid).map_err(tls_error)?;
    let mut transport = QuicTransport::client(
        local_cid,
        server_cid.clone(),
        server_cid.clone(),
        options.stats.clone(),
    )?;
    transport.peer = Some(addr);
    transport.set_local_transport(&local_tp);
    let conn = ClientConnection::new(
        transport,
        tls,
        authority.to_string(),
        H3Limits {
            max_header_list: options.max_header_list,
            max_body: options.max_body,
        },
    )?;
    Ok((socket, conn))
}

/// A command submitted to a pooled h3 connection driver.
pub(crate) enum H3Cmd {
    Request {
        request: Request<Body>,
        reply: mpsc::Sender<Result<Response<Body>>>,
        deadline: Instant,
    },
    Shutdown,
}

/// Handle to a live pooled h3 connection driver (mirrors the h2 pool's
/// `H2Conn`): dispatch sends a command through `tx` and nudges the
/// driver's wake pipe so its poller returns immediately.
#[derive(Clone)]
pub(crate) struct H3Conn {
    tx: mpsc::Sender<H3Cmd>,
    wake: Arc<std::net::TcpStream>,
    pub(crate) accepting: Arc<AtomicBool>,
    reservations: Arc<AtomicUsize>,
}

impl H3Conn {
    pub(crate) fn reserve(&self) {
        self.reservations.fetch_add(1, Ordering::AcqRel);
    }

    pub(crate) fn release(&self) {
        crate::atomic::saturating_sub(&self.reservations, 1, Ordering::AcqRel);
    }

    pub(crate) fn reservations(&self) -> usize {
        self.reservations.load(Ordering::Acquire)
    }

    /// Submit a command and wake the driver's poller. The large `Err` is
    /// std's `mpsc::SendError`, which carries the command back so the
    /// caller can retry it on a fresh connection — boxing it would defeat
    /// the retry.
    #[allow(clippy::result_large_err)]
    pub(crate) fn send(&self, cmd: H3Cmd) -> Result<(), mpsc::SendError<H3Cmd>> {
        self.tx.send(cmd)?;
        wake_nudge(&self.wake);
        Ok(())
    }
}

/// Flipped to `false` when the driver exits, so the pool stops dispatching
/// to a connection whose thread is gone.
struct DriverAcceptingGuard(Arc<AtomicBool>);

impl Drop for DriverAcceptingGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// Open a pooled h3 connection to `addr` and spawn its driver thread. The
/// connection performs the QUIC/TLS handshake on first use; requests
/// submitted before the handshake completes are queued and dispatched by
/// the driver once the connection is usable. Subsequent requests reuse the
/// connection (and its TLS session) for the lifetime of the pool entry.
pub(crate) fn start_h3_driver(
    addr: SocketAddr,
    hostname: &str,
    authority: &str,
    options: ClientRequestOptions<'_>,
    idle_timeout: Option<Duration>,
) -> Result<H3Conn> {
    let (socket, conn) = build_client_connection(addr, hostname, authority, &options)?;
    let (tx, rx) = mpsc::channel::<H3Cmd>();
    let accepting = Arc::new(AtomicBool::new(true));
    let reservations = Arc::new(AtomicUsize::new(0));
    let (wake_reader, wake_writer) = wakeup_pair().map_err(|e| io_error(e.to_string()))?;
    let wake_writer = Arc::new(wake_writer);
    let accepting2 = accepting.clone();
    thread::Builder::new()
        .name("courierust-h3-driver".into())
        .spawn(move || {
            let _ = run_client_driver(socket, conn, rx, wake_reader, accepting2, idle_timeout);
        })?;
    Ok(H3Conn {
        tx,
        wake: wake_writer,
        accepting,
        reservations,
    })
}

/// The pooled client connection's reactor: owns the socket and the
/// multiplexing connection state, waits on the poller (socket + wake
/// pipe), and serves every request dispatched to this connection. Runs
/// until every in-flight request is done and the connection has been idle
/// for `idle_timeout`, or until the connection fails.
fn run_client_driver(
    socket: UdpSocket,
    mut conn: ClientConnection,
    commands: mpsc::Receiver<H3Cmd>,
    wake_reader: std::net::TcpStream,
    accepting: Arc<AtomicBool>,
    idle_timeout: Option<Duration>,
) -> Result<()> {
    let _stats_guard = conn.transport.stats.clone().map(|stats| {
        stats.h3_connections.fetch_add(1, Ordering::Relaxed);
        stats.h3_connections_active.fetch_add(1, Ordering::Relaxed);
        H3ActiveGuard { stats }
    });
    let _accepting_guard = DriverAcceptingGuard(accepting);
    let _ = socket.set_nonblocking(true);
    let idle = idle_timeout.unwrap_or(Duration::from_secs(300));
    let mut poller = Poller::new();
    poller.register(SOCKET_ID, udp_fd_of(&socket), false);
    let wake_fd = fd_of(&wake_reader);
    let mut datagram = [0u8; MAX_DATAGRAM];
    let mut last_activity = Instant::now();
    let busy_poll_ms = i64::from(client_busy_poll_ms());
    let idle_poll_ms = i64::from(client_idle_poll_ms());

    loop {
        let mut shutdown = false;
        let mut dispatched = 0;
        const COMMAND_BATCH: usize = 64;
        for cmd in commands.try_iter().take(COMMAND_BATCH) {
            dispatched += 1;
            match cmd {
                H3Cmd::Request {
                    request,
                    reply,
                    deadline,
                } => {
                    if conn.peer_goaway.is_some() {
                        let _ =
                            reply.send(Err(Error::canceled("HTTP/3 connection received GOAWAY")));
                        continue;
                    }
                    if deadline <= Instant::now() {
                        let _ = reply.send(Err(Error::new(ErrorKind::Timeout)));
                        continue;
                    }
                    conn.queue_request(request, reply, deadline);
                    last_activity = Instant::now();
                }
                H3Cmd::Shutdown => {
                    shutdown = true;
                    break;
                }
            }
        }
        if shutdown {
            break;
        }

        conn.check_timeouts(Instant::now());
        if let Err(error) = conn.on_tick(&socket) {
            return finish(conn, &socket, error);
        }
        let now = Instant::now();

        if conn.has_work() {
            last_activity = now;
        } else if now.duration_since(last_activity) >= idle {
            let _ = conn.send_goaway(&socket);
            let _ = conn.transport.send_connection_close(
                &socket,
                0x1,
                None,
                "HTTP/3 client idle timeout",
            );
            return Ok(());
        }
        if conn.peer_goaway.is_some() {
            _accepting_guard.0.store(false, Ordering::Release);
            if conn.is_idle() && conn.pending_stream_signals.is_empty() {
                break;
            }
        }

        let mut wait_ms: i64 = if conn.has_work() || conn.transport.has_unacknowledged() {
            busy_poll_ms
        } else {
            idle_poll_ms
        };
        if conn.is_idle() {
            let remaining = idle.saturating_sub(now.duration_since(last_activity));
            wait_ms = wait_ms.min(remaining.as_millis().min(i64::MAX as u128) as i64);
        }
        if let Some(deadline) = conn.earliest_deadline() {
            let remaining = deadline.saturating_duration_since(now);
            wait_ms = wait_ms.min(remaining.as_millis().min(i64::MAX as u128) as i64);
        }
        if let Some(deadline) = conn.transport.earliest_deadline() {
            let remaining = deadline.saturating_duration_since(now);
            wait_ms = wait_ms.min(remaining.as_millis().min(i64::MAX as u128) as i64);
        }
        let wait_started = Instant::now();
        if h3_packet_trace() {
            eprintln!(
                "H3TRACE|client|poll-enter wait_ms={wait_ms} active={} waiting={} unacked={}",
                conn.active.len(),
                conn.waiting.len(),
                conn.transport.unacknowledged_bytes()
            );
        }
        let wait_ms = if dispatched == COMMAND_BATCH {
            0
        } else {
            wait_ms.max(1) as i32
        };
        let ready = match poller.wait(wait_ms, Some(wake_fd)) {
            Ok(ready) => ready,
            Err(error) => return finish(conn, &socket, io_error(error.to_string())),
        };
        if h3_packet_trace() {
            let wait_us = wait_started.elapsed().as_micros() as u64;
            eprintln!(
                "H3TRACE|client|poll-return wait_us={wait_us} ready={ready:?} active={} waiting={}",
                conn.active.len(),
                conn.waiting.len()
            );
        }
        if ready.contains(&SOCKET_ID) {
            for _ in 0..MAX_DATAGRAMS_PER_POLL {
                match socket.recv_from(&mut datagram) {
                    Ok((n, source)) => {
                        if n == 0 || n > MAX_DATAGRAM {
                            return finish(conn, &socket, protocol("invalid QUIC datagram length"));
                        }
                        last_activity = Instant::now();
                        if let Some(stats) = conn.transport.stats.as_deref() {
                            stats.h3_udp_recv_syscalls.fetch_add(1, Ordering::Relaxed);
                        }
                        if let Err(error) = conn.on_datagram(&socket, source, &mut datagram[..n]) {
                            if h3_debug() {
                                eprintln!("H3CLIENT on_datagram error: {error}");
                            }
                            return finish(conn, &socket, error);
                        }
                        if conn.peer_closed {
                            conn.fail_all(Error::canceled("HTTP/3 connection closed by peer"));
                            return Ok(());
                        }
                    }
                    Err(error)
                        if error.kind() == std::io::ErrorKind::WouldBlock
                            || error.kind() == std::io::ErrorKind::TimedOut
                            || error.kind() == std::io::ErrorKind::ConnectionReset =>
                    {
                        break;
                    }
                    Err(error) => return finish(conn, &socket, io_error(error.to_string())),
                }
            }
            if let Err(error) = conn.flush_acks(&socket) {
                return finish(conn, &socket, error);
            }
        }
        if ready.contains(&WAKE_ID) {
            drain_wake(&wake_reader);
        }
    }
    let _ = conn.send_goaway(&socket);
    let _ = conn
        .transport
        .send_connection_close(&socket, 0x1, None, "client shutdown");
    conn.fail_all(Error::canceled("HTTP/3 connection closed"));
    Ok(())
}

/// Close the connection and report `error` to every outstanding request.
fn finish(mut conn: ClientConnection, socket: &UdpSocket, error: Error) -> Result<()> {
    let _ = conn
        .transport
        .send_connection_close(socket, 0x1, None, &error.to_string());
    conn.fail_all(error);
    Ok(())
}

/// The server issues eight-byte CIDs. A peer's original destination CID
/// can have a different length and is kept only in the routing table.
struct ServerState {
    connections: HashMap<Id, ServerConnection>,
    routes: HashMap<Vec<u8>, Id>,
    schedule: Schedule,
    /// Round-robin admission is independent of packet and timer activity.
    handlers: VecDeque<Id>,
    retry_protector: RetryProtector,
    identity: crate::courierust_tls::Identity,
    alpn: Vec<Vec<u8>>,
    config: ServerConfig,
    reset_key: [u8; 32],
}

impl ServerState {
    fn remove(&mut self, id: Id) {
        if let Some(mut connection) = self.connections.remove(&id) {
            self.schedule
                .cancel(id, core::mem::take(&mut connection.ticket));
            if connection.handler_queued {
                self.handlers.retain(|queued| *queued != id);
            }
            self.routes.remove(id.as_slice());
            self.routes
                .remove(connection.transport.initial_dcid.as_slice());
            if let Some(stats) = self.config.stats.as_deref() {
                Stats::decrement(&stats.connections_active, 1);
                Stats::decrement(&stats.h3_connections_active, 1);
            }
        }
    }
}

impl Drop for ServerState {
    fn drop(&mut self) {
        // The normal removal path accounts for individual connections. On
        // shutdown or a poll error the remaining map is dropped as a unit.
        if let Some(stats) = self.config.stats.as_deref() {
            Stats::decrement(&stats.connections_active, self.connections.len());
            Stats::decrement(&stats.h3_connections_active, self.connections.len());
        }
    }
}

/// Derive the stateless reset token for a connection ID (RFC 9000
/// §10.3.2): HMAC-SHA256(server_reset_key, cid)[0..16]. The server keeps
/// one secret key for the process lifetime, so the token for a dead
/// connection's CID can be recomputed on demand — that is what makes the
/// reset *stateless*.
fn stateless_reset_token(reset_key: &[u8; 32], cid: &[u8]) -> [u8; 16] {
    use crate::courierust_tls::crypto::hash::Sha256;
    use crate::courierust_tls::crypto::hmac::hmac;
    let mut digest = Sha256::new();
    let mac = hmac(&mut digest, reset_key, cid);
    let mut token = [0u8; 16];
    token.copy_from_slice(&mac[..16]);
    token
}

/// Build a stateless reset datagram (RFC 9000 §10.3): a short-header
/// packet addressed to `dcid`, with a random body whose final 16 bytes
/// are the connection's stateless reset token.
///
/// `max_len` is the largest datagram the caller may send. RFC 9000 §10.3.3
/// requires a Stateless Reset to be *smaller* than the packet that
/// triggered it unless the endpoint keeps state about that packet, and
/// §10.3 forbids a reset three times larger than the trigger: an
/// unauthenticated datagram must not be an amplifier. `Ok(None)` means the
/// triggering packet is too small for a well-formed reset, in which case
/// the correct action is to send nothing.
fn build_stateless_reset(dcid: &[u8], token: &[u8; 16], max_len: usize) -> Result<Option<Vec<u8>>> {
    if dcid.is_empty() || dcid.len() > 20 {
        return Err(protocol("invalid connection ID for stateless reset"));
    }
    let head = 1 + dcid.len();
    let min_len = (head + 1 + token.len()).max(MIN_SHORT_DATAGRAM);
    if max_len < min_len {
        return Ok(None);
    }
    let total = (head + 21 + token.len()).min(max_len);
    let random_len = total - head - token.len();
    let mut out = Vec::with_capacity(total);
    // Short header with the destination connection ID length in the low
    // 6 bits (RFC 9000 §17.3).
    out.push(0x40 | ((dcid.len() as u8).saturating_sub(1) & 0x3f));
    out.extend_from_slice(dcid);
    let mut random = alloc::vec![0u8; random_len];
    if !crate::courierust_tls::crypto::rng::fill_random(&mut random) {
        return Err(protocol("OS randomness unavailable for stateless reset"));
    }
    out.extend_from_slice(&random);
    out.extend_from_slice(token);
    Ok(Some(out))
}

fn run_server(
    socket: UdpSocket,
    mut state: ServerState,
    handler: Arc<dyn Handler>,
    pool: &ThreadPool,
    stop: &ServerStop,
    wake_reader: TcpStream,
    wake_writer: Arc<TcpStream>,
) -> Result<()> {
    let (completed_tx, completed_rx) = mpsc::channel::<CompletedResponse>();
    let task_limit = pool.len().saturating_mul(2);
    // Only the reactor admits handlers and consumes their completions.
    let mut active_tasks = 0usize;
    let mut datagram = [0u8; MAX_DATAGRAM];
    let wake_fd = fd_of(&wake_reader);
    let mut poller = Poller::new();
    poller.register(SOCKET_ID, udp_fd_of(&socket), false);

    let idle_poll = server_poll_ms();
    let retry_interval = Duration::from_millis(idle_poll as u64);
    let trace = h3_packet_trace();
    let debug = h3_debug();
    while !stop.is_requested() {
        let wait_started = Instant::now();
        // While handlers are in flight a completed response must flush
        // promptly. A lost self-pipe wake would otherwise park it for a
        // full poll timeout; poll tightly with work outstanding (the wake
        // still wins the moment it fires).
        let mut poll_ms = if active_tasks > 0 { 1 } else { idle_poll };
        // Fold the earliest QUIC protocol deadline (pending ACK batch,
        // loss/PTO timer, path validation) into the poll timeout: a
        // deferred ACK or loss timer must fire at its absolute deadline,
        // not on the next fixed tick. Without this, a cwnd-limited
        // upload/response round sleeps the full idle poll (5 ms) instead
        // of waking at the ACK deadline — the loopback quantum.
        if let Some(deadline) = state.schedule.next_deadline() {
            let remaining = deadline.saturating_duration_since(wait_started);
            poll_ms = poll_ms.min(
                remaining
                    .as_nanos()
                    .div_ceil(1_000_000)
                    .min(i32::MAX as u128) as i32,
            );
        }
        let ready = poller
            .wait(poll_ms, Some(wake_fd))
            .map_err(|e| io_error(e.to_string()))?;
        if stop.is_requested() {
            break;
        }
        // Tail instrumentation: a wake that fails to interrupt the poll
        // shows up here as a multi-ms wait, i.e. a worker→reactor handoff
        // stall that surfaces as client-side wait_headers latency.
        if trace {
            let wait_us = wait_started.elapsed().as_micros() as u64;
            if wait_us > 1000 {
                eprintln!("H3TRACE|server|poll-wait={wait_us}us ready={ready:?}");
            }
        }
        if ready.contains(&SOCKET_ID) {
            // Bounded drain: a flood (or zero-length datagrams) must not
            // starve the ready queue that runs after this loop,
            // which is what flushes queued responses. Remaining data is
            // picked up on the next poll (the socket stays ready).
            for _ in 0..MAX_DATAGRAMS_PER_POLL {
                match socket.recv_from(&mut datagram) {
                    Ok((0, _)) => continue,
                    Ok((n, peer)) if n <= MAX_DATAGRAM => {
                        handle_server_datagram(&socket, &mut datagram[..n], peer, &mut state);
                    }
                    _ => break,
                }
            }
        }
        if ready.contains(&WAKE_ID) {
            drain_wake(&wake_reader);
        }
        while let Ok(completed) = completed_rx.try_recv() {
            if let Some(connection) = state.connections.get_mut(&completed.connection_id) {
                connection.trace_response(&completed);
                connection.queue_response(completed.stream_id, completed.response);
                state
                    .schedule
                    .activate(completed.connection_id, &mut connection.ticket);
            }
            active_tasks -= 1;
        }

        let now = Instant::now();
        while let Some(connection_id) = state.schedule.pop_ready(now) {
            let Some(connection) = state.connections.get_mut(&connection_id) else {
                continue;
            };
            if connection.peer_closed {
                if debug {
                    eprintln!("H3SERVER conn-closed: peer sent CONNECTION_CLOSE");
                }
                state.remove(connection_id);
                continue;
            }
            if (!connection.handshake_complete && now >= connection.handshake_deadline)
                || now.duration_since(connection.last_activity) >= connection.idle_timeout
            {
                if debug {
                    eprintln!(
                        "H3SERVER conn-removed: handshake={} idle={:?}",
                        connection.handshake_complete,
                        now.duration_since(connection.last_activity),
                    );
                }
                if connection.handshake_complete {
                    let _ = connection.send_goaway(&socket);
                }
                let _ = connection.transport.send_connection_close(
                    &socket,
                    0x1,
                    None,
                    if connection.handshake_complete {
                        "HTTP/3 idle timeout"
                    } else {
                        "QUIC handshake timeout"
                    },
                );
                state.remove(connection_id);
                continue;
            }
            if let Err(error) = connection.on_tick(&socket) {
                if debug {
                    eprintln!("H3SERVER on_tick error: {error}");
                }
                let _ = connection.transport.send_connection_close(
                    &socket,
                    0x1,
                    None,
                    &error.to_string(),
                );
                state.remove(connection_id);
                continue;
            }
            if !connection.handler_queued && !connection.pending_requests.is_empty() {
                state.handlers.push_back(connection_id);
                connection.handler_queued = true;
            }
            let deadline = connection.next_tick(Instant::now(), retry_interval);
            state
                .schedule
                .park(connection_id, &mut connection.ticket, deadline);
        }

        // One request per turn. A worker completion wakes this loop even
        // if no packet arrives for a connection waiting for a handler.
        while active_tasks < task_limit && !stop.is_requested() {
            let Some(connection_id) = state.handlers.pop_front() else {
                break;
            };
            let Some(connection) = state.connections.get_mut(&connection_id) else {
                continue;
            };
            connection.handler_queued = false;
            if let Some(request) = connection.pending_requests.pop_front() {
                if !connection.pending_requests.is_empty() {
                    state.handlers.push_back(connection_id);
                    connection.handler_queued = true;
                }
                if debug && request.request.body.len().unwrap_or(0) > 100 * 1024 {
                    eprintln!(
                        "H3SERVER request-taken: stream={} pending={}",
                        request.stream_id,
                        connection.pending_requests.len()
                    );
                }
                active_tasks += 1;
                let tx = completed_tx.clone();
                let handler = handler.clone();
                let max_body = state.config.max_body;
                let wake = wake_writer.clone();
                let received_at = request.received_at;
                let peer = connection.transport.peer;
                let shutdown = stop.clone();
                let is_head =
                    request.request.method == crate::courierust_http::method::Method::HEAD;
                pool.spawn(move || {
                    // The reactor can still be closing connections while a
                    // worker picks up a job dispatched before shutdown.
                    if shutdown.is_requested() {
                        return;
                    }
                    let caught = panic::catch_unwind(AssertUnwindSafe(|| {
                        let info = ConnectionInfo {
                            peer: peer.ok_or_else(|| protocol("missing QUIC peer address"))?,
                            secure: true,
                        };
                        let response = handler.handle_connected(&info, request.request);
                        materialize_response(response, max_body, is_head)
                    }));
                    let response = match caught {
                        Ok(response) => response,
                        Err(_) => Err(protocol("HTTP/3 request handler panicked")),
                    };
                    let _ = tx.send(CompletedResponse {
                        connection_id,
                        stream_id: request.stream_id,
                        response,
                        received_at,
                        completed_at: Instant::now(),
                    });
                    // Wake the reactor so the completed response is
                    // flushed without waiting for the next poll tick.
                    wake_nudge(&wake);
                });
            }
        }
    }
    for connection in state.connections.values_mut() {
        if connection.handshake_complete {
            let _ = connection.send_goaway(&socket);
            let _ = connection.transport.send_connection_close(
                &socket,
                0x100, // H3_NO_ERROR
                None,
                "server shutdown",
            );
        }
    }
    Ok(())
}

/// Route one inbound UDP datagram: to an existing connection (by
/// destination CID, address-checked), or through the Retry-based address
/// validation and `ServerConnection::accept` path for a fresh Initial.
fn handle_server_datagram(
    socket: &UdpSocket,
    datagram: &mut [u8],
    peer: SocketAddr,
    state: &mut ServerState,
) {
    let ServerState {
        connections,
        routes,
        schedule,
        retry_protector,
        identity,
        alpn,
        config,
        reset_key,
        ..
    } = state;
    let n = datagram.len();
    if let Some(stats) = config.stats.as_deref() {
        stats.h3_udp_recv_syscalls.fetch_add(1, Ordering::Relaxed);
    }
    if n == 0 || n > MAX_DATAGRAM {
        return;
    }
    let route = packet_destination_cid(datagram)
        .and_then(|cid| routes.get::<[u8]>(cid))
        .copied();
    if let Some(connection_id) = route {
        let Some(connection) = connections.get_mut(&connection_id) else {
            if let Some(cid) = packet_destination_cid(datagram) {
                routes.remove(cid);
            }
            return;
        };
        // A new peer address is authenticated by the transport before
        // starting path validation (RFC 9000 §9.3).
        let failure = connection.on_datagram(socket, peer, datagram).err();
        if let Some(error) = failure {
            if h3_debug() {
                eprintln!("H3SERVER conn-killed: {error}");
            }
            let _ =
                connection
                    .transport
                    .send_connection_close(socket, 0x1, None, &error.to_string());
            state.remove(connection_id);
        } else if connection.peer_closed {
            // RFC 9000 §10.2: the client closed the connection — normal
            // termination, removed without the conn-killed error path.
            if h3_debug() {
                eprintln!("H3SERVER conn-closed: peer sent CONNECTION_CLOSE");
            }
            state.remove(connection_id);
        } else {
            schedule.activate(connection_id, &mut connection.ticket);
        }
        return;
    }
    if let Ok(parsed) = parse_long_header_identity(datagram) {
        if parsed.version != crate::courierust_quic::VERSION_1
            && parsed.packet_type == LongType::Initial
            && n >= MIN_INITIAL_DATAGRAM
        {
            if let Ok(version_packet) = encode_version_negotiation(datagram) {
                if version_packet.len() <= n.saturating_mul(3) {
                    if let Some(stats) = config.stats.as_deref() {
                        stats.h3_udp_send_syscalls.fetch_add(1, Ordering::Relaxed);
                    }
                    let _ = socket.send_to(&version_packet, peer);
                }
            }
        }
    }
    if n >= MIN_SHORT_DATAGRAM && datagram[0] & 0x80 == 0 && datagram[0] & 0x40 != 0 {
        if let Some(dcid) = packet_destination_cid(datagram) {
            let token = stateless_reset_token(reset_key, dcid);
            if let Ok(Some(reset)) = build_stateless_reset(dcid, &token, n - 1) {
                if reset.len() <= MAX_DATAGRAM {
                    if let Some(stats) = config.stats.as_deref() {
                        stats.h3_udp_send_syscalls.fetch_add(1, Ordering::Relaxed);
                    }
                    let _ = socket.send_to(&reset, peer);
                    return;
                }
            }
        }
    }
    if config.max_connections != 0 && connections.len() >= config.max_connections {
        return;
    }
    if !looks_like_initial(datagram) || n < MIN_INITIAL_DATAGRAM {
        return;
    }
    let Ok(meta) = PacketMeta::parse(datagram, 8) else {
        return;
    };
    let token = retry_protector.validate(peer, &meta.token);
    let original_dcid = token.as_ref().map(|value| value.original_dcid.as_slice());
    if h3_retry_enabled()
        && token
            .as_ref()
            .map_or(true, |value| value.retry_dcid != meta.dcid)
    {
        let Ok(retry_dcid) = random_cid() else {
            return;
        };
        let Ok(token) = retry_protector.mint(peer, &meta.dcid, &retry_dcid) else {
            return;
        };
        let Ok(retry_packet) = encode_retry_packet(datagram, &meta.dcid, &retry_dcid, &token)
        else {
            return;
        };
        // Retry is sent before address validation; keep the 3x bound
        // explicit so a future token format cannot become an amplifier.
        if retry_packet.len() <= n.saturating_mul(3) {
            if let Some(stats) = config.stats.as_deref() {
                stats.h3_udp_send_syscalls.fetch_add(1, Ordering::Relaxed);
            }
            let _ = socket.send_to(&retry_packet, peer);
        }
        return;
    }
    if let Ok(mut connection) = ServerConnection::accept(
        peer,
        datagram,
        original_dcid,
        identity.clone(),
        alpn.to_vec(),
        config,
        &state.reset_key,
    ) {
        if connection.on_datagram(socket, peer, datagram).is_ok() {
            let local = &connection.transport.local_cid;
            let initial_id = &connection.transport.initial_dcid;
            let Ok(connection_id) = Id::try_from(local.as_slice()) else {
                return;
            };
            if routes.contains_key(local) || routes.contains_key(initial_id) {
                return;
            }
            if let Some(stats) = config.stats.as_deref() {
                stats.connections_accepted.fetch_add(1, Ordering::Relaxed);
                stats.connections_active.fetch_add(1, Ordering::Relaxed);
                stats.h3_connections.fetch_add(1, Ordering::Relaxed);
                stats.h3_connections_active.fetch_add(1, Ordering::Relaxed);
            }
            routes.insert(local.clone(), connection_id);
            routes.insert(initial_id.clone(), connection_id);
            schedule.activate(connection_id, &mut connection.ticket);
            connections.insert(connection_id, connection);
        }
    }
}

struct CompletedResponse {
    connection_id: Id,
    stream_id: u64,
    response: Result<Response<crate::Bytes>>,
    /// Tail instrumentation: when the request stream was fully received.
    received_at: Instant,
    /// When the handler finished (worker side).
    completed_at: Instant,
}

struct H3ActiveGuard {
    stats: Arc<Stats>,
}

impl Drop for H3ActiveGuard {
    fn drop(&mut self) {
        Stats::decrement(&self.stats.h3_connections_active, 1);
    }
}

/// Slow-request trace threshold in µs. `None` disables tracing. Enabled by
/// `COURIERUST_H3_TRACE_MS` (default 2), optionally combined with
/// `COURIERUST_H3_TRACE` — the per-request phase trace alone does NOT
/// enable the (expensive) per-packet `H3TRACE` stream, so a phase split
/// can be measured without the eprintln overhead distorting timing.
fn h3_trace_threshold_us() -> Option<u64> {
    static THRESHOLD: std::sync::OnceLock<Option<u64>> = std::sync::OnceLock::new();
    *THRESHOLD.get_or_init(|| {
        let threshold = std::env::var("COURIERUST_H3_TRACE_MS").ok();
        if !h3_packet_trace() && threshold.is_none() {
            return None;
        }
        let ms = threshold.and_then(|v| v.parse::<u64>().ok()).unwrap_or(2);
        Some(ms.saturating_mul(1000))
    })
}

fn h3_open_stream(stats: Option<&Stats>, active: usize) {
    let Some(stats) = stats else { return };
    stats.h3_streams_total.fetch_add(1, Ordering::Relaxed);
    Stats::add_active(&stats.h3_streams_active, &stats.h3_streams_active_peak, 1);
    Stats::bump_peak(&stats.h3_streams_per_connection_peak, active);
}

impl Drop for ClientConnection {
    fn drop(&mut self) {
        if let Some(stats) = self.transport.stats.as_deref() {
            Stats::decrement(&stats.h3_streams_active, self.active.len());
        }
    }
}

impl Drop for ServerConnection {
    fn drop(&mut self) {
        if let Some(stats) = self.transport.stats.as_deref() {
            Stats::decrement(&stats.h3_streams_active, self.transport.requests.active());
        }
    }
}

struct PendingRequest {
    stream_id: u64,
    request: Request<Body>,
    /// Tail instrumentation: when the request stream was fully received.
    received_at: Instant,
}

/// A request queued on a pooled client connection, waiting for the
/// handshake / peer SETTINGS to complete or for a free stream slot.
struct WaitingRequest {
    request: Request<Body>,
    reply: mpsc::Sender<Result<Response<Body>>>,
    deadline: Instant,
}

/// A request that owns a QUIC stream; `wire`/`offset` track the request
/// bytes already handed to the transport (a full congestion window defers
/// the remainder to a later tick). Incoming data lives in `ReceiveStream`.
struct ActiveRequest {
    wire: MessageWire,
    offset: usize,
    reply: mpsc::Sender<Result<Response<Body>>>,
    is_head: bool,
    deadline: Instant,
    // Tail instrumentation (COURIERUST_H3_TRACE): phase timestamps so a
    // slow request is attributed to send / wait-headers / receive-body
    // instead of surfacing as an opaque P99 spike.
    created: Instant,
    sent_at: Option<Instant>,
    headers_at: Option<Instant>,
}

struct ClientConnection {
    transport: QuicTransport,
    tls: QuicClient,
    pending_handshake: Vec<u8>,
    tls_server_hello: bool,
    handshake_complete: bool,
    control_sent: bool,
    authority: String,
    max_header_list: usize,
    peer_max_header_list: usize,
    max_body: usize,
    /// Requests submitted but not yet placed on a QUIC stream (the
    /// handshake or peer SETTINGS has not completed, or the per-connection
    /// stream cap is momentarily full).
    waiting: Buffers<VecDeque<WaitingRequest>>,
    /// Requests with an allocated client-initiated bidirectional stream,
    /// keyed by stream id.
    active: Buffers<BTreeMap<u64, ActiveRequest>>,
    /// One entry per unfinished upload, rotated after each STREAM frame.
    uploads: VecDeque<u64>,
    /// Next client-initiated bidirectional stream index (id = 4 * index).
    next_stream_index: u64,
    streams: Buffers<BTreeMap<u64, ReceiveStream>>,
    control_received: bool,
    peer_goaway: Option<u64>,
    /// True once GOAWAY has been sent on the control stream (RFC 9114 §7.2.8).
    goaway_sent: bool,
    /// True once the peer sent CONNECTION_CLOSE (RFC 9000 §10.2): the
    /// close is then normal termination, not a protocol error.
    peer_closed: bool,
    qpack: QpackConnection,
    initial_crypto: CryptoReassembly,
    handshake_crypto: CryptoReassembly,
    initial_tls: Vec<u8>,
    last_activity: Instant,
    /// Streams aborted with an HTTP/3 application error, queued while
    /// parsing (where no socket is in hand) and flushed by
    /// [`send_stream_signals`].
    pending_stream_signals: Vec<PendingStreamSignal>,
}

impl ClientConnection {
    fn new(
        transport: QuicTransport,
        tls: QuicClient,
        authority: String,
        limits: H3Limits,
    ) -> Result<Self> {
        if limits.max_header_list == 0 {
            return Err(protocol("HTTP/3 max_header_list must be non-zero"));
        }
        Ok(Self {
            transport,
            tls,
            pending_handshake: Vec::new(),
            tls_server_hello: false,
            handshake_complete: false,
            control_sent: false,
            authority,
            max_header_list: limits.max_header_list,
            peer_max_header_list: limits.max_header_list,
            max_body: limits.max_body,
            waiting: Buffers::default(),
            active: Buffers::default(),
            uploads: VecDeque::new(),
            next_stream_index: 0,
            streams: Buffers::default(),
            control_received: false,
            peer_goaway: None,
            goaway_sent: false,
            peer_closed: false,
            qpack: QpackConnection::new(QPACK_MAX_TABLE_CAPACITY, QPACK_BLOCKED_STREAMS),
            initial_crypto: CryptoReassembly::default(),
            handshake_crypto: CryptoReassembly::default(),
            initial_tls: Vec::new(),
            last_activity: Instant::now(),
            pending_stream_signals: Vec::new(),
        })
    }

    /// Flush every space's due ACK in one pass. Called after a receive
    /// batch so a burst coalesces into a single acknowledgement instead
    /// of one per datagram.
    fn flush_acks(&mut self, socket: &UdpSocket) -> Result<()> {
        self.transport.flush_acks(socket)
    }

    fn on_datagram(
        &mut self,
        socket: &UdpSocket,
        source: SocketAddr,
        datagram: &mut [u8],
    ) -> Result<()> {
        self.last_activity = Instant::now();
        if source == self.transport.peer.unwrap_or(source)
            || self.transport.pending_peer == Some(source)
        {
            if let Ok(Some(version_negotiation)) = version_negotiation_versions(datagram) {
                if version_negotiation.dcid == self.transport.local_cid {
                    if version_negotiation.scid != self.transport.original_dcid {
                        return Err(protocol(
                            "QUIC Version Negotiation has an unexpected source connection ID",
                        ));
                    }
                    if version_negotiation
                        .versions
                        .contains(&crate::courierust_quic::VERSION_1)
                    {
                        return Err(protocol(
                            "QUIC server sent Version Negotiation for a supported version",
                        ));
                    }
                    return Err(protocol("QUIC server does not support QUIC version 1"));
                }
                return Ok(());
            }
            if let Ok(Some(retry)) = parse_retry_packet(datagram) {
                if retry.dcid != self.transport.local_cid {
                    return Ok(());
                }
                let retry_wire = &datagram[..datagram.len().saturating_sub(16)];
                if !protection::verify_retry_integrity(
                    &self.transport.original_dcid,
                    retry_wire,
                    &retry.tag,
                )
                .map_err(|error| protocol(error.to_string()))?
                {
                    return Ok(());
                }
                if self.tls_server_hello || self.handshake_complete {
                    return Ok(());
                }
                if !self.transport.apply_retry(retry.scid, retry.token) {
                    return Ok(());
                }
                let retry_scid = self.transport.initial_dcid.clone();
                self.tls.set_retry_source_cid(retry_scid);
                return Ok(());
            }
        }
        let mut consumed = 0usize;
        while consumed < datagram.len() {
            let opened = self.transport.open(&mut datagram[consumed..]);
            let (level, _pn, frames, packet_len) = match opened {
                Ok(Some(value)) => value,
                _ => {
                    if self.transport.is_stateless_reset(&datagram[consumed..]) {
                        return Err(protocol("peer sent a stateless reset"));
                    }
                    break;
                }
            };
            if packet_len == 0 || packet_len > datagram.len() - consumed {
                return Err(protocol("QUIC packet decoder made no progress"));
            }
            consumed += packet_len;
            for frame in &frames {
                match frame {
                    QFrame::PathChallenge(token) => {
                        self.transport.handle_path_challenge(socket, *token, source);
                    }
                    QFrame::PathResponse(token) => {
                        self.transport.handle_path_response(token, source);
                    }
                    _ => {}
                }
            }
            if source != self.transport.peer.unwrap_or(source)
                && self.transport.pending_peer != Some(source)
            {
                self.transport.initiate_path_validation(socket, source)?;
            }
            for frame in frames {
                match frame {
                    QFrame::Crypto { offset, data } if level == INITIAL => {
                        let ready = self.initial_crypto.insert(offset, &data)?;
                        if !ready.is_empty() {
                            if self.tls_server_hello {
                                return Err(protocol("unexpected QUIC server Initial CRYPTO"));
                            }
                            self.initial_tls.extend_from_slice(&ready);
                            let Some(message_len) = complete_tls_message(&self.initial_tls)? else {
                                continue;
                            };
                            if message_len != self.initial_tls.len() {
                                return Err(protocol(
                                    "multiple TLS messages in QUIC Initial packet space",
                                ));
                            }
                            self.tls
                                .set_expected_server_cid(self.transport.remote_cid.clone());
                            self.tls.on_initial(&self.initial_tls).map_err(tls_error)?;
                            self.initial_tls = Vec::new();
                            self.tls_server_hello = true;
                            self.transport.set_handshake_keys(
                                packet_keys_from_flight(self.tls.handshake_read_key())?,
                                packet_keys_from_flight(self.tls.handshake_write_key())?,
                            );
                        }
                    }
                    QFrame::Crypto { offset, data } if level == HANDSHAKE => {
                        let ready = self.handshake_crypto.insert(offset, &data)?;
                        if !ready.is_empty() {
                            if self.handshake_complete {
                                return Err(protocol("unexpected QUIC server Handshake CRYPTO"));
                            }
                            if let Some(flight) =
                                self.tls.on_handshake(&ready).map_err(tls_error)?
                            {
                                self.pending_handshake = flight.handshake;
                                self.transport.flush_crypto(
                                    socket,
                                    HANDSHAKE,
                                    &mut self.pending_handshake,
                                )?;
                                self.transport.set_application_keys(
                                    packet_keys_from_flight(flight.application_read)?,
                                    packet_keys_from_flight(flight.application_write)?,
                                );
                                if let Some(parameters) = self.tls.peer_transport() {
                                    self.transport.set_peer_transport(parameters);
                                }
                                self.handshake_complete = true;
                            }
                        }
                    }
                    QFrame::Ack { .. } => {}
                    QFrame::MaxStreamData { stream_id, max } if level == APPLICATION => {
                        if stream_id::is_unidirectional(stream_id)
                            || self
                                .active
                                .get(&stream_id)
                                .is_some_and(|r| r.offset < r.wire.len())
                        {
                            self.transport.update_send_limit(stream_id, max)?;
                        }
                    }
                    QFrame::ResetStream {
                        stream_id,
                        app_error_code,
                        final_size,
                    } if level == APPLICATION && self.active.contains_key(&stream_id) => {
                        self.transport.accept_reset(
                            stream_id,
                            final_size,
                            self.streams.get(&stream_id),
                        )?;
                        let code = u32::try_from(app_error_code).unwrap_or(H3_REQUEST_CANCELLED);
                        self.cancel_request(
                            stream_id,
                            code,
                            Error::h3_stream(code, "peer reset HTTP/3 response"),
                            false,
                        );
                    }
                    QFrame::StopSending {
                        stream_id,
                        app_error_code,
                    } if level == APPLICATION => {
                        // A server may refuse an upload and still deliver a
                        // complete response on the other half of this stream.
                        let code = u32::try_from(app_error_code).unwrap_or(H3_REQUEST_CANCELLED);
                        self.stop_upload(stream_id, code, false);
                    }
                    QFrame::Stream {
                        stream_id,
                        offset,
                        data,
                        length,
                        fin,
                    } if level == APPLICATION => {
                        if let Some(wire_len) = length {
                            if wire_len != data.len() as u64 {
                                return Err(protocol("QUIC STREAM length does not match payload"));
                            }
                        }
                        self.receive_stream(stream_id, offset.unwrap_or(0), &data, fin)?;
                    }
                    QFrame::ConnectionClose { .. } => {
                        self.peer_closed = true;
                        return Ok(());
                    }
                    _ => {}
                }
            }
        }
        Ok(())
    }

    fn on_tick(&mut self, socket: &UdpSocket) -> Result<()> {
        self.transport.flush_acks(socket)?;
        send_stream_signals(
            &mut self.transport,
            socket,
            &mut self.pending_stream_signals,
        )?;
        self.transport
            .check_path_validation_timeout(socket, Instant::now())?;
        self.transport.flush_receive_credit(socket)?;
        self.transport.retransmit(socket)?;
        self.transport.maybe_key_update();
        if !self.tls_server_hello {
            let sent = self.transport.crypto_send_offsets[INITIAL] as usize;
            let hello = self.tls.client_hello();
            if sent < hello.len() {
                self.transport
                    .send_crypto(socket, INITIAL, &hello[sent..])?;
            }
        }
        if !self.pending_handshake.is_empty() {
            self.transport
                .flush_crypto(socket, HANDSHAKE, &mut self.pending_handshake)?;
            if !self.pending_handshake.is_empty() {
                return Ok(());
            }
        }
        if self.handshake_complete && !self.control_sent {
            self.control_sent =
                self.transport
                    .start_control(socket, &self.qpack, self.max_header_list)?;
        }
        if self.control_sent {
            self.admit_requests();
            self.transport.flush_qpack(socket, &mut self.qpack)?;
            self.flush_uploads(socket)?;
        }
        Ok(())
    }

    /// Queue a request for dispatch once the connection can carry it. The
    /// deadline covers the whole wait: handshake, peer SETTINGS and the
    /// response.
    fn queue_request(
        &mut self,
        request: Request<Body>,
        reply: mpsc::Sender<Result<Response<Body>>>,
        deadline: Instant,
    ) {
        if self.waiting.len() >= MAX_H3_STREAMS
            || request.buffered_len()
                > MAX_H3_CONNECTION_BUFFER.saturating_sub(self.buffered_bytes())
        {
            let _ = reply.send(Err(Error::overflow("HTTP/3 request queue limit exceeded")));
            return;
        }
        self.waiting.push_back(WaitingRequest {
            request,
            reply,
            deadline,
        });
    }

    fn send_goaway(&mut self, socket: &UdpSocket) -> Result<()> {
        if self.goaway_sent || !self.control_sent {
            return Ok(());
        }
        let goaway = h3frame::Frame::GoAway(0).to_bytes();
        match self
            .transport
            .send_stream_append(socket, APPLICATION, 2, &goaway)
        {
            Ok(()) => self.goaway_sent = true,
            Err(error) if error.kind == ErrorKind::WouldBlock => {}
            Err(error) => return Err(error),
        }
        Ok(())
    }

    /// Start every queued request the connection can currently carry:
    /// the handshake and peer SETTINGS are done and a stream slot is
    /// free. Peer MAX_STREAMS and byte credit can grow during the request.
    fn admit_requests(&mut self) {
        if !self.control_received || self.peer_goaway.is_some() {
            return;
        }
        while self.active.len() + self.pending_stream_signals.len() < MAX_H3_STREAMS
            && self.next_stream_index < self.transport.peer_stream_count_limit()
        {
            let Some(request) = self.waiting.pop_front() else {
                break;
            };
            if request.deadline <= Instant::now() {
                let _ = request.reply.send(Err(Error::new(ErrorKind::Timeout)));
                continue;
            }
            let outbound_limit = self.max_header_list.min(self.peer_max_header_list);
            let is_head = request.request.method == Method::HEAD;
            let wire = match build_request_wire(
                request.request,
                &self.authority,
                &mut self.qpack,
                outbound_limit,
                self.max_body,
            ) {
                Ok(wire) => wire,
                Err(error) => {
                    let _ = request.reply.send(Err(error));
                    continue;
                }
            };
            if wire.len() > MAX_H3_CONNECTION_BUFFER.saturating_sub(self.buffered_bytes()) {
                let _ = request.reply.send(Err(Error::overflow(
                    "HTTP/3 encoded request exceeds connection budget",
                )));
                continue;
            }
            let stream_id = 4 * self.next_stream_index;
            self.next_stream_index += 1; // bounded by the peer's MAX_STREAMS (2^60)
            if h3_packet_trace() {
                eprintln!("H3TRACE|client|stream-created stream={stream_id}");
            }
            let active = ActiveRequest {
                wire,
                offset: 0,
                reply: request.reply,
                is_head,
                deadline: request.deadline,
                created: Instant::now(),
                sent_at: None,
                headers_at: None,
            };
            self.uploads.push_back(stream_id);
            self.active.insert(stream_id, active);
            h3_open_stream(self.transport.stats.as_deref(), self.active.len());
        }
    }

    /// GOAWAY excludes the indicated stream and every higher ID. Earlier
    /// streams can finish, even if the peer later lowers the cutoff.
    fn reject_unaccepted(&mut self, first: u64) {
        while let Some(request) = self.waiting.pop_front() {
            let _ = request
                .reply
                .send(Err(Error::canceled("HTTP/3 connection received GOAWAY")));
        }
        while let Some((&id, _)) = self.active.range(first..).next() {
            self.cancel_request(
                id,
                H3_REQUEST_CANCELLED,
                Error::h3_stream(H3_REQUEST_REJECTED, "request excluded by HTTP/3 GOAWAY"),
                true,
            );
        }
    }

    /// A stream out of credit yields to its peers. A socket or congestion
    /// stall stops the whole round, preserving the next sender's position.
    fn flush_uploads(&mut self, socket: &UdpSocket) -> Result<()> {
        let mut blocked = 0;
        let mut sent_packets = 0;
        while blocked < self.uploads.len() && sent_packets < MAX_DATAGRAMS_PER_POLL {
            let id = self.uploads.pop_front().expect("queued upload");
            let mut request = self.active.get_mut(&id).expect("active upload");
            if request.deadline <= Instant::now() {
                drop(request);
                self.cancel_request(
                    id,
                    H3_REQUEST_CANCELLED,
                    Error::new(ErrorKind::Timeout),
                    true,
                );
                continue;
            }
            match self
                .transport
                .send_message_chunk(socket, id, &request.wire, request.offset)
            {
                Ok(0) => blocked += 1,
                Ok(sent) => {
                    blocked = 0;
                    sent_packets += 1;
                    request.offset += sent;
                    if request.offset == request.wire.len() {
                        request.sent_at = Some(Instant::now());
                        // The transport now owns all retransmission data.
                        request.wire = MessageWire::default();
                        self.transport.retire_send_stream(id);
                        continue;
                    }
                }
                Err(error) if error.kind == ErrorKind::WouldBlock => {
                    self.uploads.push_front(id);
                    break;
                }
                Err(error) => return Err(error),
            }
            self.uploads.push_back(id);
        }
        Ok(())
    }

    /// Deliver timeout errors to requests whose deadline has passed and
    /// release their streams.
    fn check_timeouts(&mut self, now: Instant) {
        self.waiting.retain(|request| {
            if request.deadline <= now {
                let _ = request.reply.send(Err(Error::new(ErrorKind::Timeout)));
                return false;
            }
            true
        });
        let expired: Vec<u64> = self
            .active
            .iter()
            .filter(|(_, request)| request.deadline <= now)
            .map(|(&stream_id, _)| stream_id)
            .collect();
        for stream_id in expired {
            if h3_debug() {
                let offset = self
                    .active
                    .get(&stream_id)
                    .map(|request| {
                        (
                            request.offset,
                            request.wire.len().max(request.offset),
                            request.headers_at.is_some(),
                        )
                    })
                    .unwrap_or((0, 0, false));
                eprintln!(
                    "H3CLIENT timeout: waiting={} active={} handshake={} control={} cwnd={} unacked={} stream_limit={} offset={} wire={} headers_received={}",
                    self.waiting.len(),
                    self.active.len(),
                    self.handshake_complete,
                    self.control_received,
                    self.transport.congestion_window,
                    self.transport.unacknowledged_bytes(),
                    self.transport.peer_stream_send_limit(stream_id),
                    offset.0,
                    offset.1,
                    offset.2,
                );
            }
            self.cancel_request(
                stream_id,
                H3_REQUEST_CANCELLED,
                Error::new(ErrorKind::Timeout),
                true,
            );
        }
    }

    /// Emit a per-request timeline when it exceeded the trace threshold.
    /// Splits total latency into send / wait-headers / receive-body so a
    /// slow path is attributed to a phase, plus the connection state at
    /// completion (cwnd, unacked, queue depths) to distinguish "sender
    /// blocked on ACK" from "peer handling" from "receiver flow control".
    fn trace_request(&self, stream_id: &u64, request: &ActiveRequest, done: Instant) {
        let Some(threshold) = h3_trace_threshold_us() else {
            return;
        };
        let total = done.duration_since(request.created).as_micros() as u64;
        if total < threshold {
            return;
        }
        let send = request
            .sent_at
            .map(|t| t.duration_since(request.created).as_micros() as u64)
            .unwrap_or(0);
        let wait_headers = match (request.sent_at, request.headers_at) {
            (Some(s), Some(h)) => h.duration_since(s).as_micros() as u64,
            (Some(s), None) => done.duration_since(s).as_micros() as u64,
            _ => 0,
        };
        let recv_body = request
            .headers_at
            .map(|h| done.duration_since(h).as_micros() as u64)
            .unwrap_or(0);
        eprintln!(
            "H3TRACE|client|stream={stream_id}|total_us={total}|send_us={send}|wait_headers_us={wait_headers}|recv_body_us={recv_body}|sent={}/{}\n  cwnd={} unacked={} active={} waiting={} peer_max_data={} sent_data={}",
            request.offset,
            request.wire.len().max(request.offset),
            self.transport.congestion_window,
            self.transport.unacknowledged_bytes(),
            self.active.len(),
            self.waiting.len(),
            self.transport.peer_max_data,
            self.transport.sent_data,
        );
    }

    /// Abort one response stream with an HTTP/3 application error.
    ///
    /// RFC 9114 §4.1.2: a malformed response is a *stream* error, so the
    /// stream is dropped and its caller told — the connection, and every
    /// other request on it, keeps working.
    ///
    /// The frame that expresses this from the client side is STOP_SENDING:
    /// the request and its FIN are already sent, so there is nothing left
    /// to reset, while the server has to hear "stop sending this response"
    /// before it gives up its send direction. The one case that does need a
    /// local reset is an early response: the request body is still being
    /// written and the abort is what stops it (RFC 9000 §3.5).
    fn abort_stream(&mut self, id: u64, code: u32) {
        self.cancel_request(
            id,
            code,
            Error::h3_stream(code, "malformed HTTP/3 response"),
            true,
        );
    }

    fn cancel_request(&mut self, id: u64, code: u32, error: Error, stop_sending: bool) {
        self.stop_upload(id, code, stop_sending);
        self.fail_stream(id, error);
    }

    fn stop_upload(&mut self, id: u64, code: u32, stop_sending: bool) {
        let Some(mut request) = self.active.get_mut(&id) else {
            return;
        };
        let reset_final_size = if request.offset < request.wire.len() {
            // Unsent bytes have consumed no connection or stream credit.
            self.uploads.retain(|&queued| queued != id);
            request.wire = MessageWire::default();
            self.transport.discard_stream_data(id);
            self.transport.retire_send_stream(id);
            Some(request.offset as u64)
        } else {
            None
        };
        if stop_sending || reset_final_size.is_some() {
            self.pending_stream_signals.push(PendingStreamSignal {
                stream_id: id,
                code,
                stop_sending,
                reset_final_size,
            });
        }
    }

    fn remove_active(&mut self, id: u64) -> Option<ActiveRequest> {
        let request = self.active.remove(&id)?;
        self.transport.retire_receive_stream(id);
        self.transport.retire_send_stream(id);
        if let Some(stats) = self.transport.stats.as_deref() {
            Stats::decrement(&stats.h3_streams_active, 1);
        }
        Some(request)
    }

    /// Drop one active stream and report `error` to its caller.
    fn fail_stream(&mut self, stream_id: u64, error: Error) {
        if let Some(request) = self.remove_active(stream_id) {
            self.qpack.cancel_stream(stream_id);
            let _ = request.reply.send(Err(error));
            self.streams.remove(&stream_id);
        }
    }

    /// Report `error` to every outstanding request and drop the streams.
    /// Called when the connection becomes unusable.
    fn fail_all(&mut self, error: Error) {
        self.uploads.clear();
        while let Some(request) = self.waiting.pop_front() {
            let _ = request.reply.send(Err(error.clone()));
        }
        while let Some((&stream_id, _)) = self.active.first_key_value() {
            self.fail_stream(stream_id, error.clone());
        }
    }

    /// Whether any request is outstanding (waiting or on a stream).
    fn has_work(&self) -> bool {
        !self.waiting.is_empty() || !self.active.is_empty()
    }

    /// Whether no request is outstanding (used for idle reaping).
    fn is_idle(&self) -> bool {
        self.waiting.is_empty() && self.active.is_empty()
    }

    /// The earliest request deadline, if any (bounds the driver's poll so
    /// a timeout is delivered on time).
    fn earliest_deadline(&self) -> Option<Instant> {
        self.active
            .values()
            .map(|request| request.deadline)
            .chain(self.waiting.iter().map(|request| request.deadline))
            .min()
    }

    /// Classify the outcome of decoding one stream: a malformed message
    /// (RFC 9114 §4.1.2) aborts only that stream — the caller is told and
    /// the peer is asked to stop — while every other error keeps its
    /// connection-level meaning.
    fn receive_stream(&mut self, id: u64, offset: u64, data: &[u8], fin: bool) -> Result<()> {
        match self.receive_stream_inner(id, offset, data, fin) {
            Ok(()) => Ok(()),
            Err(error) => match error.h3_stream_code() {
                Some(code) => {
                    self.abort_stream(id, code);
                    Ok(())
                }
                None => Err(error),
            },
        }
    }

    fn receive_stream_inner(&mut self, id: u64, offset: u64, data: &[u8], fin: bool) -> Result<()> {
        if stream_id::is_unidirectional(id) {
            if stream_id::is_client_initiated(id) {
                return Err(protocol(
                    "client received a client-initiated unidirectional stream",
                ));
            }
            if stream_id::stream_index(id) >= MAX_H3_UNI_STREAMS as u64 {
                return Err(protocol("HTTP/3 unidirectional stream limit exceeded"));
            }
        } else if !stream_id::is_client_initiated(id) {
            return Err(protocol("server response stream has invalid initiator"));
        } else if !self.active.contains_key(&id) {
            // A late retransmission must not recreate receive state, count
            // stream credit twice or reopen a completed stream in Stats.
            if stream_id::stream_index(id) < self.next_stream_index {
                return Ok(());
            }
            return Err(protocol("HTTP/3 response on an unrequested stream"));
        }
        self.transport.accept_stream_data(id, offset, data.len())?;
        let mut stream = self.streams.receive(
            id,
            offset,
            data,
            fin,
            self.max_body
                .checked_add(self.max_header_list)
                .ok_or_else(|| protocol("HTTP/3 stream limit overflows usize"))?,
        )?;
        if stream_id::is_unidirectional(id) {
            let previous = self.peer_goaway;
            let unblocked = process_unidirectional_stream(
                &mut stream,
                &mut self.control_received,
                &mut self.peer_goaway,
                &mut self.peer_max_header_list,
                &mut self.qpack,
                H3Limits {
                    max_header_list: self.max_header_list,
                    max_body: self.max_body,
                },
                true,
            )?
            .unwrap_or_default();
            drop(stream);
            if let Some(first) = self.peer_goaway.filter(|&id| Some(id) != previous) {
                self.reject_unaccepted(first);
            }
            self.unblock_streams(unblocked)?;
        } else {
            drop(stream);
            self.drain_response(id, None)?;
        }
        self.ensure_buffer_budget()
    }

    /// Apply field sections that the QPACK encoder stream just unblocked.
    /// A malformed section is a stream error (RFC 9114 §4.1.2), so that one
    /// response is aborted and the rest of the connection is untouched.
    fn unblock_streams(&mut self, unblocked: Vec<UnblockedSection>) -> Result<()> {
        for (id, fields) in unblocked {
            if let Err(error) = self.drain_response(id, Some(fields)) {
                match error.h3_stream_code() {
                    Some(code) => self.abort_stream(id, code),
                    None => return Err(error),
                }
            }
        }
        Ok(())
    }

    /// New STREAM data and unblocked QPACK sections complete responses
    /// through the same path. No response object is needed before FIN.
    fn drain_response(&mut self, id: u64, resumed: Option<Vec<FieldLine>>) -> Result<()> {
        let Some(mut stream) = self.streams.get_mut(&id) else {
            return Ok(()); // cancelled while blocked
        };
        if let Some(fields) = resumed {
            stream.accept_fields(fields, MessageKind::Response)?;
            stream.blocked = false;
        }
        let limits = H3Limits {
            max_header_list: self.max_header_list,
            max_body: self.max_body,
        };
        let message = stream.message(&mut self.qpack, limits, MessageKind::Response)?;
        let mut request = self
            .active
            .get_mut(&id)
            .ok_or_else(|| protocol("HTTP/3 response has no active request"))?;
        if request.headers_at.is_none() && (stream.headers.is_some() || message.is_some()) {
            request.headers_at = Some(Instant::now());
        }
        let Some((fields, body)) = message else {
            return Ok(());
        };
        let response = response_from_fields(fields, body, stream.trailers.take(), request.is_head)?;
        drop(stream);
        drop(request);
        self.stop_upload(id, H3_REQUEST_CANCELLED, false);
        let request = self
            .remove_active(id)
            .ok_or_else(|| protocol("HTTP/3 finished response has no active request"))?;
        self.streams.remove(&id);
        self.trace_request(&id, &request, Instant::now());
        let _ = request.reply.send(Ok(response));
        Ok(())
    }

    fn ensure_buffer_budget(&self) -> Result<()> {
        if self.buffered_bytes() > MAX_H3_CONNECTION_BUFFER {
            return Err(protocol("HTTP/3 connection buffer limit exceeded"));
        }
        Ok(())
    }

    fn buffered_bytes(&self) -> usize {
        self.active
            .bytes()
            .saturating_add(self.waiting.bytes())
            .saturating_add(self.qpack.buffered_bytes())
            .saturating_add(self.streams.bytes())
            .saturating_add(self.transport.queued_bytes)
    }
}

/// Send the queued stream-abort frames from a context that owns the socket
/// (RFC 9000 §3.5: RESET_STREAM ends our send direction, STOP_SENDING asks
/// the peer to end theirs). A `WouldBlock` requeues the signal instead of
/// dropping it, so an abort is at worst delayed, never lost.
fn send_stream_signals(
    transport: &mut QuicTransport,
    socket: &UdpSocket,
    pending: &mut Vec<PendingStreamSignal>,
) -> Result<()> {
    let mut sent = 0;
    for signal in pending.iter() {
        let frames = [
            QFrame::ResetStream {
                stream_id: signal.stream_id,
                app_error_code: u64::from(signal.code),
                final_size: signal.reset_final_size.unwrap_or_default(),
            },
            QFrame::StopSending {
                stream_id: signal.stream_id,
                app_error_code: u64::from(signal.code),
            },
        ];
        let start = usize::from(signal.reset_final_size.is_none());
        let end = 1 + usize::from(signal.stop_sending);
        match transport.send_frames(socket, APPLICATION, &frames[start..end], false) {
            Ok(()) => sent += 1,
            Err(error) if error.kind == ErrorKind::WouldBlock => break,
            Err(error) => return Err(error),
        }
    }
    pending.drain(..sent);
    Ok(())
}

struct ServerConnection {
    ticket: Ticket,
    handler_queued: bool,
    transport: QuicTransport,
    tls: QuicServer,
    tls_ready: bool,
    handshake_complete: bool,
    control_sent: bool,
    local_settings_received: bool,
    max_header_list: usize,
    peer_max_header_list: usize,
    max_body: usize,
    idle_timeout: Duration,
    handshake_deadline: Instant,
    last_activity: Instant,
    streams: Buffers<BTreeMap<u64, ReceiveStream>>,
    pending_requests: Buffers<VecDeque<PendingRequest>>,
    /// Stream errors queued by a malformed request, flushed on the next tick
    /// once the socket is in hand (see [`send_stream_signals`]).
    pending_stream_signals: Vec<PendingStreamSignal>,
    qpack: QpackConnection,
    initial_crypto: CryptoReassembly,
    handshake_crypto: CryptoReassembly,
    initial_tls: Vec<u8>,
    handshake_tls: Vec<u8>,
    pending_initial: Vec<u8>,
    pending_handshake: Vec<u8>,
    peer_goaway: Option<u64>,
    /// True once GOAWAY has been sent on the control stream (RFC 9114 §7.2.8).
    goaway_sent: bool,
    /// True once the peer sent CONNECTION_CLOSE (RFC 9000 §10.2): the
    /// close is then normal termination, not a protocol error.
    peer_closed: bool,
}

impl ServerConnection {
    fn next_tick(&self, now: Instant, retry: Duration) -> Option<Instant> {
        let transport = &self.transport;
        let mut next = self.last_activity.checked_add(self.idle_timeout);
        let mut include = |at: Instant| next = Some(next.map_or(at, |d| d.min(at)));
        if !self.handshake_complete {
            include(self.handshake_deadline);
        }
        if let Some(at) = transport.earliest_deadline() {
            include(at);
        }
        // An unsent frame may be waiting for socket writability rather
        // than a peer packet. Keep retry pacing only while work remains.
        if !transport.queued_streams.is_empty()
            || !self.pending_stream_signals.is_empty()
            || self.qpack.has_encoder_out()
            || self.qpack.has_decoder_out()
            || (!self.control_sent && self.handshake_complete)
            || !self.pending_initial.is_empty()
            || !self.pending_handshake.is_empty()
            || transport.credit_pending
            || transport.resend_blocked
            || transport
                .spaces
                .iter()
                .any(|space| space.ack_pending && space.ack_deadline.is_none())
        {
            include(now + retry);
        }
        next
    }

    fn accept(
        peer: SocketAddr,
        initial: &[u8],
        original_dcid: Option<&[u8]>,
        identity: crate::courierust_tls::Identity,
        alpn: Vec<Vec<u8>>,
        config: &ServerConfig,
        reset_key: &[u8; 32],
    ) -> Result<Self> {
        let meta = PacketMeta::parse(initial, 8)?;
        if meta.long_type != Some(LongType::Initial) || meta.dcid.is_empty() || meta.scid.is_empty()
        {
            return Err(protocol("invalid QUIC client Initial header"));
        }
        let local_cid = random_cid()?;
        let initial_dcid = meta.dcid.clone();
        let client_cid = meta.scid.clone();
        let mut local_tp = transport_parameters_for_limits(config.max_header_list, config.max_body);
        let reset_token = stateless_reset_token(reset_key, &local_cid);
        local_tp.stateless_reset_token = Some(reset_token);
        match original_dcid {
            Some(odcid) => {
                local_tp.original_destination_connection_id = Some(odcid.to_vec());
                local_tp.retry_source_connection_id = Some(meta.dcid.clone());
            }
            None => {
                local_tp.original_destination_connection_id = Some(meta.dcid.clone());
            }
        }
        let tls = QuicServer::new(identity, alpn, local_tp.clone(), local_cid.clone());
        let mut transport =
            QuicTransport::server(local_cid, client_cid, initial_dcid, config.stats.clone())?;
        transport.set_local_transport(&local_tp);
        transport.stateless_reset_token = Some(reset_token);
        transport.peer = Some(peer);
        let connection = Self {
            ticket: Ticket::default(),
            handler_queued: false,
            transport,
            tls,
            tls_ready: false,
            handshake_complete: false,
            control_sent: false,
            local_settings_received: false,
            max_header_list: config.max_header_list,
            peer_max_header_list: config.max_header_list,
            max_body: config.max_body,
            idle_timeout: config.idle_timeout.unwrap_or(Duration::from_secs(300)),
            handshake_deadline: Instant::now()
                .checked_add(config.handshake_timeout.unwrap_or(Duration::from_secs(10)))
                .unwrap_or_else(Instant::now),
            last_activity: Instant::now(),
            streams: Buffers::default(),
            pending_requests: Buffers::default(),
            pending_stream_signals: Vec::new(),
            qpack: QpackConnection::new(QPACK_MAX_TABLE_CAPACITY, QPACK_BLOCKED_STREAMS),
            initial_crypto: CryptoReassembly::default(),
            handshake_crypto: CryptoReassembly::default(),
            initial_tls: Vec::new(),
            handshake_tls: Vec::new(),
            pending_initial: Vec::new(),
            pending_handshake: Vec::new(),
            peer_goaway: None,
            goaway_sent: false,
            peer_closed: false,
        };
        Ok(connection)
    }

    fn on_datagram(
        &mut self,
        socket: &UdpSocket,
        source: SocketAddr,
        datagram: &mut [u8],
    ) -> Result<()> {
        self.last_activity = Instant::now();
        let mut consumed = 0usize;
        while consumed < datagram.len() {
            let opened = self.transport.open(&mut datagram[consumed..]);
            let Some((level, _pn, frames, packet_len)) = (match opened {
                Ok(value) => value,
                Err(error) => {
                    // RFC 9000 §10.3: a peer stateless reset is detected
                    // by the token in the final 16 bytes of a packet that
                    // fails to decrypt.
                    if self.transport.is_stateless_reset(&datagram[consumed..]) {
                        return Err(protocol("peer sent a stateless reset"));
                    }
                    return Err(error);
                }
            }) else {
                break;
            };
            if packet_len == 0 || packet_len > datagram.len() - consumed {
                return Err(protocol("QUIC packet decoder made no progress"));
            }
            consumed += packet_len;
            for frame in &frames {
                match frame {
                    QFrame::PathChallenge(token) => {
                        self.transport.handle_path_challenge(socket, *token, source);
                    }
                    QFrame::PathResponse(token) => {
                        self.transport.handle_path_response(token, source);
                    }
                    _ => {}
                }
            }
            if source != self.transport.peer.unwrap_or(source)
                && self.transport.pending_peer != Some(source)
            {
                self.transport.initiate_path_validation(socket, source)?;
            }
            for frame in frames {
                match frame {
                    QFrame::Crypto { offset, data } if level == INITIAL => {
                        let ready = self.initial_crypto.insert(offset, &data)?;
                        if !ready.is_empty() {
                            if self.tls_ready || !self.pending_initial.is_empty() {
                                return Err(protocol("unexpected QUIC client Initial CRYPTO"));
                            }
                            self.initial_tls.extend_from_slice(&ready);
                            let Some(message_len) = complete_tls_message(&self.initial_tls)? else {
                                continue;
                            };
                            if message_len != self.initial_tls.len() {
                                return Err(protocol(
                                    "multiple TLS messages in QUIC Initial packet space",
                                ));
                            }
                            let flight = self
                                .tls
                                .on_client_hello(&self.initial_tls)
                                .map_err(tls_error)?;
                            self.initial_tls = Vec::new();
                            self.pending_initial = flight.initial;
                            if self.tls.retry_pending() {
                                self.flush_pending_crypto(socket)?;
                                continue;
                            }
                            if let Some(parameters) = flight.peer_transport.as_ref() {
                                self.transport.set_peer_transport(parameters);
                            }
                            self.transport.set_handshake_keys(
                                packet_keys_from_flight(flight.handshake_read)?,
                                packet_keys_from_flight(flight.handshake_write)?,
                            );
                            self.pending_handshake = flight.handshake;
                            self.tls_ready = true;
                            self.flush_pending_crypto(socket)?;
                        }
                    }
                    QFrame::Crypto { offset, data } if level == HANDSHAKE => {
                        let ready = self.handshake_crypto.insert(offset, &data)?;
                        if !ready.is_empty() {
                            if !self.tls_ready || self.handshake_complete {
                                return Err(protocol("unexpected QUIC client Handshake CRYPTO"));
                            }
                            self.handshake_tls.extend_from_slice(&ready);
                            let Some(message_len) = complete_tls_message(&self.handshake_tls)?
                            else {
                                continue;
                            };
                            if message_len != self.handshake_tls.len() {
                                return Err(protocol(
                                    "multiple TLS messages in QUIC Handshake packet space",
                                ));
                            }
                            let flight = self
                                .tls
                                .on_client_finished(&self.handshake_tls)
                                .map_err(tls_error)?;
                            self.handshake_tls.clear();
                            self.transport.set_application_keys(
                                packet_keys_from_flight(flight.application_read)?,
                                packet_keys_from_flight(flight.application_write)?,
                            );
                            self.handshake_complete = true;
                            if h3_packet_trace() {
                                eprintln!("H3TRACE|client|handshake-complete");
                            }
                        }
                    }
                    QFrame::MaxStreamData { stream_id, max } if level == APPLICATION => {
                        if stream_id::is_unidirectional(stream_id)
                            || self.transport.observe_request(stream_id)?.is_some()
                        {
                            self.transport.update_send_limit(stream_id, max)?;
                        }
                    }
                    QFrame::ResetStream {
                        stream_id,
                        final_size,
                        app_error_code,
                    } if level == APPLICATION && !stream_id::is_unidirectional(stream_id) => {
                        if self.transport.observe_request(stream_id)? == Some(Phase::Receiving) {
                            self.transport.accept_reset(
                                stream_id,
                                final_size,
                                self.streams.get(&stream_id),
                            )?;
                            self.cancel_response(
                                stream_id,
                                u32::try_from(app_error_code).unwrap_or(H3_REQUEST_CANCELLED),
                                false,
                            );
                        }
                    }
                    QFrame::StopSending {
                        stream_id,
                        app_error_code,
                    } if level == APPLICATION && !stream_id::is_unidirectional(stream_id) => {
                        if let Some(phase) = self.transport.observe_request(stream_id)? {
                            self.cancel_response(
                                stream_id,
                                u32::try_from(app_error_code).unwrap_or(H3_REQUEST_CANCELLED),
                                phase == Phase::Receiving,
                            );
                        }
                    }
                    QFrame::Stream {
                        stream_id,
                        offset,
                        data,
                        length,
                        fin,
                    } if level == APPLICATION => {
                        if let Some(wire_len) = length {
                            if wire_len != data.len() as u64 {
                                return Err(protocol("QUIC STREAM length does not match payload"));
                            }
                        }
                        self.receive_stream(stream_id, offset.unwrap_or(0), &data, fin)?;
                    }
                    QFrame::ConnectionClose { .. } => {
                        self.peer_closed = true;
                        return Ok(());
                    }
                    _ => {}
                }
            }
        }
        Ok(())
    }

    fn on_tick(&mut self, socket: &UdpSocket) -> Result<()> {
        send_stream_signals(
            &mut self.transport,
            socket,
            &mut self.pending_stream_signals,
        )?;
        self.flush_pending_crypto(socket)?;
        if self.handshake_complete && !self.control_sent {
            self.control_sent =
                self.transport
                    .start_control(socket, &self.qpack, self.max_header_list)?;
        }
        if self.control_sent {
            self.transport.flush_qpack(socket, &mut self.qpack)?;
        }
        self.transport.flush_acks(socket)?;
        self.transport
            .check_path_validation_timeout(socket, Instant::now())?;
        self.transport.retransmit(socket)?;
        // Do not issue replacement slots while resets still await the socket.
        if self.pending_stream_signals.is_empty() {
            self.transport.flush_receive_credit(socket)?;
        }
        self.transport.maybe_key_update();
        Ok(())
    }

    /// The Initial stream can carry both HelloRetryRequest and ServerHello.
    /// Its absolute offset survives the interval between the two flights.
    fn flush_pending_crypto(&mut self, socket: &UdpSocket) -> Result<()> {
        if !self.pending_initial.is_empty() {
            self.transport
                .flush_crypto(socket, INITIAL, &mut self.pending_initial)?;
            if !self.pending_initial.is_empty() {
                return Ok(());
            }
        }
        if !self.pending_handshake.is_empty() {
            self.transport
                .flush_crypto(socket, HANDSHAKE, &mut self.pending_handshake)?;
        }
        Ok(())
    }

    /// Send a GOAWAY frame on the control stream before closing so the
    /// peer learns which request streams were processed (RFC 9114 §7.2.8).
    fn send_goaway(&mut self, socket: &UdpSocket) -> Result<()> {
        if self.goaway_sent || !self.control_sent {
            return Ok(());
        }
        let Some(first) = self.transport.requests.first_unaccepted() else {
            return Ok(()); // all representable request IDs have been used
        };
        let goaway = h3frame::Frame::GoAway(first).to_bytes();
        match self
            .transport
            .send_stream_append(socket, APPLICATION, 3, &goaway)
        {
            Ok(()) => self.goaway_sent = true,
            Err(error) if error.kind == ErrorKind::WouldBlock => {}
            Err(error) => return Err(error),
        }
        Ok(())
    }

    /// Classify the outcome of decoding one request stream: a malformed
    /// request (RFC 9114 §4.1.2) aborts only that stream — the peer is told
    /// and the request is discarded — while every other error keeps its
    /// connection-level meaning.
    fn receive_stream(&mut self, id: u64, offset: u64, data: &[u8], fin: bool) -> Result<()> {
        match self.receive_stream_inner(id, offset, data, fin) {
            Ok(()) => Ok(()),
            Err(error) => match error.h3_stream_code() {
                Some(code) => {
                    self.abort_request_stream(id, code);
                    Ok(())
                }
                None => Err(error),
            },
        }
    }

    fn receive_stream_inner(&mut self, id: u64, offset: u64, data: &[u8], fin: bool) -> Result<()> {
        if stream_id::is_unidirectional(id) {
            if !stream_id::is_client_initiated(id) {
                return Err(protocol(
                    "server received a server-initiated unidirectional stream",
                ));
            }
            if stream_id::stream_index(id) >= MAX_H3_UNI_STREAMS as u64 {
                return Err(protocol(format!(
                    "HTTP/3 unidirectional stream limit exceeded (id={id}, index={})",
                    stream_id::stream_index(id)
                )));
            }
        } else if self.transport.observe_request(id)? != Some(Phase::Receiving) {
            // Both a pending response and a fully closed stream have
            // already consumed the request. Do not debit credit twice.
            return Ok(());
        }
        self.transport.accept_stream_data(id, offset, data.len())?;
        let (unblocked, remove_stream) = {
            let max = self.max_body.saturating_add(self.max_header_list);
            let mut stream = self.streams.receive(id, offset, data, fin, max)?;
            let unblocked = process_server_stream(
                &mut stream,
                &mut self.local_settings_received,
                &mut self.peer_goaway,
                &mut self.peer_max_header_list,
                &mut self.qpack,
                H3Limits {
                    max_header_list: self.max_header_list,
                    max_body: self.max_body,
                },
                &mut self.pending_requests,
            )?;
            let remove_stream = stream.reassembly.finished() && stream.completed;
            (unblocked, remove_stream)
        };
        self.unblock_streams(unblocked)?;
        if remove_stream {
            self.streams.remove(&id);
            self.note_completed_stream(id);
        }
        self.ensure_buffer_budget()
    }

    /// Apply field sections that the QPACK encoder stream just unblocked.
    /// A malformed request is a stream error (RFC 9114 §4.1.2), so that one
    /// request is aborted and the rest of the connection is untouched.
    fn unblock_streams(&mut self, unblocked: Vec<UnblockedSection>) -> Result<()> {
        for (id, fields) in unblocked {
            if let Err(error) = self.resume_request_stream(id, fields) {
                match error.h3_stream_code() {
                    Some(code) => self.abort_request_stream(id, code),
                    None => return Err(error),
                }
            }
        }
        Ok(())
    }

    /// Install the unblocked field section on the paused request stream and
    /// resume draining its remaining frames (enqueueing the request when the
    /// stream is complete).
    fn resume_request_stream(&mut self, id: u64, fields: Vec<FieldLine>) -> Result<()> {
        let mut stream = match self.streams.remove(&id) {
            Some(stream) => stream,
            None => return Ok(()), // request stream already released
        };
        stream.accept_fields(fields, MessageKind::Request)?;
        stream.blocked = false;
        process_server_stream(
            &mut stream,
            &mut self.local_settings_received,
            &mut self.peer_goaway,
            &mut self.peer_max_header_list,
            &mut self.qpack,
            H3Limits {
                max_header_list: self.max_header_list,
                max_body: self.max_body,
            },
            &mut self.pending_requests,
        )?;
        if stream.reassembly.finished() && stream.completed {
            self.note_completed_stream(id);
        } else {
            self.streams.insert(id, stream);
        }
        Ok(())
    }

    fn note_completed_stream(&mut self, id: u64) {
        self.transport.retire_receive_stream(id);
        self.transport.requests.received(id);
    }

    /// Abort one request stream with an HTTP/3 application error.
    ///
    /// RFC 9114 §4.1.2: a malformed request is a *stream* error. The request
    /// is discarded before it ever reaches the handler, the peer is told to
    /// stop sending the rest of it and our send direction is reset — the
    /// connection keeps serving every other request multiplexed on it.
    fn abort_request_stream(&mut self, id: u64, code: u32) {
        self.cancel_response(id, code, true);
    }

    fn cancel_response(&mut self, id: u64, code: u32, stop_sending: bool) {
        self.streams.remove(&id);
        self.pending_requests
            .retain(|pending| pending.stream_id != id);
        self.transport.retire_receive_stream(id);
        self.qpack.cancel_stream(id);
        let final_size = self
            .transport
            .sent_stream_data
            .get(&id)
            .copied()
            .unwrap_or(0);
        self.transport.discard_stream_data(id);
        self.transport.retire_send_stream(id);
        self.pending_stream_signals.push(PendingStreamSignal {
            stream_id: id,
            code,
            stop_sending,
            reset_final_size: Some(final_size),
        });
    }

    /// Emit the worker→reactor handoff time when it exceeded the trace
    /// threshold: received → handler done → queued. This isolates the
    /// handoff that otherwise shows up as client-side wait_headers
    /// latency.
    fn trace_response(&self, completed: &CompletedResponse) {
        let Some(threshold) = h3_trace_threshold_us() else {
            return;
        };
        let now = Instant::now();
        let total = now.duration_since(completed.received_at).as_micros() as u64;
        if total < threshold {
            return;
        }
        let handler = completed
            .completed_at
            .duration_since(completed.received_at)
            .as_micros() as u64;
        let queue = now.duration_since(completed.completed_at).as_micros() as u64;
        eprintln!(
            "H3TRACE|server|stream={}|total_us={total}|handler_us={handler}|queue_us={queue}|pending={}|handshake={}",
            completed.stream_id,
            self.pending_requests.len(),
            self.handshake_complete,
        );
    }

    fn queue_response(&mut self, stream_id: u64, result: Result<Response<crate::Bytes>>) {
        if !self.transport.requests.responding(stream_id) {
            return; // The peer cancelled while the handler was running.
        }
        if result
            .and_then(|response| self.enqueue_response(stream_id, response))
            .is_ok()
        {
            return;
        }
        let response = Response::<crate::Bytes>::with_status(StatusCode::SERVICE_UNAVAILABLE)
            .header(
                HeaderName::from_static("content-length"),
                HeaderValue::from_static("0"),
            );
        if self.enqueue_response(stream_id, response).is_err() {
            self.transport.retire_send_stream(stream_id);
            self.pending_stream_signals.push(PendingStreamSignal {
                stream_id,
                code: 0x0102, // H3_INTERNAL_ERROR
                stop_sending: false,
                reset_final_size: Some(0),
            });
        }
    }

    fn enqueue_response(&mut self, id: u64, response: Response<crate::Bytes>) -> Result<()> {
        let limit = self.max_header_list.min(self.peer_max_header_list);
        let wire = build_response_wire(response, &mut self.qpack, limit)?;
        // Reserve room for received data and requests awaiting a worker
        // as well as responses already queued on this connection.
        if wire.len() > MAX_H3_CONNECTION_BUFFER.saturating_sub(self.buffered_bytes()) {
            return Err(Error::overflow("HTTP/3 response exceeds connection budget"));
        }
        self.transport.queue_stream_wire(id, wire)
    }

    fn ensure_buffer_budget(&self) -> Result<()> {
        if self.buffered_bytes() > MAX_H3_CONNECTION_BUFFER {
            return Err(protocol("HTTP/3 connection buffer limit exceeded"));
        }
        Ok(())
    }

    fn buffered_bytes(&self) -> usize {
        self.streams
            .bytes()
            .saturating_add(self.pending_requests.bytes())
            .saturating_add(self.qpack.buffered_bytes())
            .saturating_add(self.transport.queued_bytes)
    }
}

fn permits_response_body(status: StatusCode, is_head: bool) -> bool {
    !is_head
        && !status.is_informational()
        && !matches!(
            status,
            StatusCode::NO_CONTENT | StatusCode::RESET_CONTENT | StatusCode::NOT_MODIFIED
        )
}

fn materialize_response(
    mut response: Response<Body>,
    max_body: usize,
    is_head: bool,
) -> Result<Response<crate::Bytes>> {
    // A producer may keep its channel open indefinitely. Release it before
    // waiting for any chunk when the response cannot carry content.
    if !permits_response_body(response.status, is_head) {
        if matches!(
            response.status,
            StatusCode::NO_CONTENT | StatusCode::RESET_CONTENT
        ) {
            response.headers.remove("content-length");
        }
        response.trailers = None;
        return Ok(response.with_body(crate::Bytes::new()));
    }
    let Response {
        status,
        version,
        headers,
        body,
        trailers,
    } = response;
    let bytes = body
        .collect_limited(max_body)
        .map_err(|error| match error.kind {
            ErrorKind::Overflow => protocol("response body exceeds configured HTTP/3 limit"),
            _ => error,
        })?;
    Ok(Response {
        status,
        version,
        headers,
        body: bytes,
        trailers,
    })
}

#[derive(Default)]
struct ReceiveStream {
    id: u64,
    reassembly: StreamReassembly,
    /// Offset of the next frame or instruction in the contiguous prefix.
    cursor: usize,
    headers: Option<Vec<FieldLine>>,
    trailers: Option<HeaderMap>,
    field_bytes: usize,
    body_len: usize,
    completed: bool,
    stream_type: Option<u64>,
    control_started: bool,
    /// True once this stream's type has been registered with the
    /// connection (the per-type "only one of each" bookkeeping): the
    /// handler runs again for every arriving chunk of the same stream, and
    /// the registration must happen exactly once.
    type_registered: bool,
    /// True while a HEADERS frame waits for the QPACK encoder stream
    /// (Required Insert Count not yet met). The stream's remaining frames
    /// stay buffered and are drained once the section is decoded.
    blocked: bool,
}

#[derive(Default)]
struct StreamReassembly {
    next: u64,
    chunks: BTreeMap<u64, Vec<u8>>,
    out_of_order: usize,
    final_size: Option<u64>,
    delivered: Vec<u8>,
}

impl StreamReassembly {
    fn insert(&mut self, offset: u64, data: &[u8], fin: bool, max: usize) -> Result<&[u8]> {
        let end = offset
            .checked_add(data.len() as u64)
            .ok_or_else(|| protocol("QUIC stream offset overflow"))?;
        let max_u64 = u64::try_from(max).map_err(|_| protocol("stream limit does not fit u64"))?;
        // Message streams retain bytes through FIN. Long-lived control and
        // QPACK streams release parsed prefixes and keep absolute offsets.
        let base = self.next - self.delivered.len() as u64;
        if end.saturating_sub(base) > max_u64 {
            return Err(protocol("QUIC stream flow-control limit exceeded"));
        }
        if fin {
            if end < self.next
                || self
                    .chunks
                    .last_key_value()
                    .is_some_and(|(&start, chunk)| start + chunk.len() as u64 > end)
            {
                return Err(protocol("QUIC final size precedes received stream data"));
            }
            if let Some(previous) = self.final_size {
                if previous != end {
                    return Err(protocol("inconsistent QUIC final stream size"));
                }
            }
            self.final_size = Some(end);
        } else if let Some(final_size) = self.final_size {
            if end > final_size {
                return Err(protocol("QUIC data exceeds final stream size"));
            }
        }
        if data.is_empty() {
            return Ok(&[]);
        }
        if offset < self.next {
            let start = offset.max(base);
            let stop = end.min(self.next);
            if start < stop {
                // The overlap lies within both existing slices, even when
                // the absolute stream offset exceeds usize::MAX.
                let history = (start - base) as usize..(stop - base) as usize;
                let incoming = (start - offset) as usize..(stop - offset) as usize;
                if self.delivered[history] != data[incoming] {
                    return Err(protocol("overlapping QUIC stream data is not identical"));
                }
            }
            if end <= self.next {
                return Ok(&[]);
            }
            let skip = (self.next - offset) as usize;
            let data = &data[skip..];
            return self.insert(self.next, data, fin, max);
        }
        let start = self.delivered.len();
        // Ordered STREAM frames can append directly. Only a gap or an
        // overlap requires an entry in the reassembly tree.
        if offset == self.next
            && self
                .chunks
                .first_key_value()
                .map_or(true, |(&first, _)| first >= end)
        {
            self.delivered.extend_from_slice(data);
            self.next = end;
            return Ok(self.take_ready(start));
        }
        // Disjoint intervals before the immediate predecessor cannot
        // overlap. A retransmission contained in one interval needs no copy.
        let mut first = offset;
        if let Some((&start, chunk)) = self.chunks.range(..=offset).next_back() {
            let stop = start + chunk.len() as u64;
            if stop >= end {
                let skip = (offset - start) as usize;
                if &chunk[skip..skip + data.len()] != data {
                    return Err(protocol("conflicting QUIC stream retransmission"));
                }
                return Ok(&[]);
            }
            if stop > offset {
                first = start;
            }
        }
        let affected: Vec<u64> = self.chunks.range(first..end).map(|(&s, _)| s).collect();
        if affected.is_empty() {
            if self.chunks.len() >= MAX_STREAM_CHUNKS {
                return Err(protocol("too many out-of-order QUIC stream chunks"));
            }
            self.chunks.insert(offset, data.to_vec());
            self.out_of_order += data.len();
        } else {
            let merged_start = offset.min(affected[0]);
            let last = affected[affected.len() - 1];
            let last_end = last + self.chunks[&last].len() as u64;
            let merged_end = core::cmp::max(end, last_end);
            // Verify every overlapped region carries identical bytes.
            for s in &affected {
                let c = &self.chunks[s];
                let a_start = core::cmp::max(*s, offset);
                let a_end = core::cmp::min(s.saturating_add(c.len() as u64), end);
                if a_start >= a_end {
                    continue;
                }
                let in_new = usize::try_from(a_start - offset)
                    .map_err(|_| protocol("QUIC stream overlap does not fit usize"))?;
                let len = usize::try_from(a_end - a_start)
                    .map_err(|_| protocol("QUIC stream overlap does not fit usize"))?;
                let in_old = usize::try_from(a_start - *s)
                    .map_err(|_| protocol("QUIC stream overlap does not fit usize"))?;
                if c[in_old..in_old + len] != data[in_new..in_new + len] {
                    return Err(protocol("conflicting QUIC stream retransmission"));
                }
            }
            let total = usize::try_from(merged_end - merged_start)
                .map_err(|_| protocol("QUIC stream merge does not fit usize"))?;
            if total > max {
                return Err(protocol("QUIC stream flow-control limit exceeded"));
            }
            let mut combined = vec![0u8; total];
            let base = merged_start;
            for s in affected {
                let c = self.chunks.remove(&s).expect("overlapping chunk");
                self.out_of_order -= c.len();
                let idx = usize::try_from(s - base)
                    .map_err(|_| protocol("QUIC stream merge does not fit usize"))?;
                combined[idx..idx + c.len()].copy_from_slice(&c);
            }
            let new_idx = usize::try_from(offset - base)
                .map_err(|_| protocol("QUIC stream merge does not fit usize"))?;
            combined[new_idx..new_idx + data.len()].copy_from_slice(data);
            self.chunks.insert(merged_start, combined);
            self.out_of_order += total;
        }
        Ok(self.take_ready(start))
    }

    fn take_ready(&mut self, start: usize) -> &[u8] {
        while let Some(chunk) = self.chunks.remove(&self.next) {
            // Every inserted interval has already passed the end bound.
            self.out_of_order -= chunk.len();
            self.next += chunk.len() as u64;
            self.delivered.extend_from_slice(&chunk);
        }
        &self.delivered[start..]
    }

    fn finished(&self) -> bool {
        self.final_size == Some(self.next)
    }

    fn buffered_len(&self) -> usize {
        self.out_of_order + self.delivered.len()
    }
}

#[derive(Default)]
struct CryptoReassembly {
    next: u64,
    chunks: BTreeMap<u64, Vec<u8>>,
}

impl CryptoReassembly {
    fn insert(&mut self, offset: u64, data: &[u8]) -> Result<Vec<u8>> {
        let end = offset
            .checked_add(data.len() as u64)
            .ok_or_else(|| protocol("QUIC CRYPTO offset overflow"))?;
        if end > MAX_CRYPTO_BUFFER as u64 {
            return Err(protocol("QUIC CRYPTO stream limit exceeded"));
        }
        if end <= self.next {
            return Ok(Vec::new());
        }
        let (offset, data) = if offset < self.next {
            let skip = usize::try_from(self.next - offset)
                .map_err(|_| protocol("QUIC CRYPTO overlap does not fit usize"))?;
            (self.next, &data[skip..])
        } else {
            (offset, data)
        };
        if let Some(previous) = self.chunks.get(&offset) {
            if previous.as_slice() != data {
                return Err(protocol("conflicting QUIC CRYPTO retransmission"));
            }
            return self.take_ready();
        }
        let end = offset
            .checked_add(data.len() as u64)
            .ok_or_else(|| protocol("QUIC CRYPTO offset overflow"))?;
        let affected: Vec<(u64, Vec<u8>)> = self
            .chunks
            .range(..end)
            .filter(|(s, c)| s.saturating_add(c.len() as u64) > offset)
            .map(|(s, c)| (*s, c.clone()))
            .collect();
        if affected.is_empty() {
            if self.chunks.len() >= MAX_STREAM_CHUNKS {
                return Err(protocol("too many out-of-order QUIC CRYPTO chunks"));
            }
            self.chunks.insert(offset, data.to_vec());
        } else {
            let merged_start = core::cmp::min(offset, affected[0].0);
            let last_end = affected
                .last()
                .map(|(s, c)| s.saturating_add(c.len() as u64))
                .unwrap_or(end);
            let merged_end = core::cmp::max(end, last_end);
            for (s, c) in &affected {
                let a_start = core::cmp::max(*s, offset);
                let a_end = core::cmp::min(s.saturating_add(c.len() as u64), end);
                if a_start >= a_end {
                    continue;
                }
                let in_new = usize::try_from(a_start - offset)
                    .map_err(|_| protocol("QUIC CRYPTO overlap does not fit usize"))?;
                let len = usize::try_from(a_end - a_start)
                    .map_err(|_| protocol("QUIC CRYPTO overlap does not fit usize"))?;
                let in_old = usize::try_from(a_start - *s)
                    .map_err(|_| protocol("QUIC CRYPTO overlap does not fit usize"))?;
                if c[in_old..in_old + len] != data[in_new..in_new + len] {
                    return Err(protocol("conflicting QUIC CRYPTO retransmission"));
                }
            }
            let total = usize::try_from(merged_end - merged_start)
                .map_err(|_| protocol("QUIC CRYPTO merge does not fit usize"))?;
            if total > MAX_CRYPTO_BUFFER {
                return Err(protocol("QUIC CRYPTO stream limit exceeded"));
            }
            let mut combined = vec![0u8; total];
            let base = merged_start;
            for (s, c) in &affected {
                let idx = usize::try_from(*s - base)
                    .map_err(|_| protocol("QUIC CRYPTO merge does not fit usize"))?;
                combined[idx..idx + c.len()].copy_from_slice(c);
            }
            let new_idx = usize::try_from(offset - base)
                .map_err(|_| protocol("QUIC CRYPTO merge does not fit usize"))?;
            combined[new_idx..new_idx + data.len()].copy_from_slice(data);
            for (s, _) in &affected {
                self.chunks.remove(s);
            }
            self.chunks.insert(merged_start, combined);
        }
        self.take_ready()
    }

    fn take_ready(&mut self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        while let Some(chunk) = self.chunks.remove(&self.next) {
            self.next = self
                .next
                .checked_add(chunk.len() as u64)
                .ok_or_else(|| protocol("QUIC CRYPTO offset overflow"))?;
            out.extend_from_slice(&chunk);
        }
        Ok(out)
    }
}

fn complete_tls_message(buf: &[u8]) -> Result<Option<usize>> {
    if buf.len() < 4 {
        return Ok(None);
    }
    let body_len = ((buf[1] as usize) << 16) | ((buf[2] as usize) << 8) | buf[3] as usize;
    let total = 4usize
        .checked_add(body_len)
        .ok_or_else(|| protocol("TLS handshake message length overflow"))?;
    if total > MAX_CRYPTO_BUFFER {
        return Err(protocol("TLS handshake message exceeds limit"));
    }
    Ok((buf.len() >= total).then_some(total))
}

/// Process a unidirectional stream (control / QPACK encoder / QPACK
/// decoder). Returns `Ok(None)` when the stream is a bidirectional
/// request/response stream that still needs draining; `Ok(Some(...))`
/// when the stream was consumed, carrying any field sections that were
/// blocked and are now decodable (their request/response streams must be
/// resumed by the caller).
fn process_unidirectional_stream(
    stream: &mut ReceiveStream,
    control_received: &mut bool,
    peer_goaway: &mut Option<u64>,
    peer_max_header_list: &mut usize,
    qpack: &mut QpackConnection,
    limits: H3Limits,
    client_side: bool,
) -> Result<Option<Vec<UnblockedSection>>> {
    let wire = &stream.reassembly.delivered;
    if stream.stream_type.is_none() && stream_id::is_unidirectional(stream.id) {
        let (kind, used) = match varint::decode(&wire[stream.cursor..]) {
            Ok(v) => v,
            Err(error) if error.kind == ErrorKind::UnexpectedEof => {
                if stream.reassembly.finished() {
                    return Err(protocol(
                        "HTTP/3 unidirectional stream ended before its type",
                    ));
                }
                return Ok(Some(Vec::new()));
            }
            Err(error) => return Err(error),
        };
        stream.cursor += used;
        stream.stream_type = Some(kind);
    }
    let Some(kind) = stream.stream_type else {
        return Ok(None);
    };
    let first_time = !core::mem::replace(&mut stream.type_registered, true);
    let unblocked = match kind {
        H3_CONTROL_STREAM => {
            while let Some(frame) = h3frame::Frame::decode(wire, &mut stream.cursor)? {
                if !stream.control_started {
                    let h3frame::Frame::Settings(settings) = frame else {
                        return Err(protocol("HTTP/3 SETTINGS must be the first control frame"));
                    };
                    if *control_received {
                        return Err(protocol("duplicate HTTP/3 SETTINGS"));
                    }
                    let (capacity, blocked) = validate_settings(&settings, peer_max_header_list)?;
                    qpack.set_peer_settings(capacity, blocked);
                    stream.control_started = true;
                    *control_received = true;
                } else {
                    match frame {
                        h3frame::Frame::Settings(_) => {
                            return Err(protocol("duplicate HTTP/3 SETTINGS"));
                        }
                        h3frame::Frame::GoAway(id) => {
                            validate_goaway_id(id, *peer_goaway, client_side)?;
                            *peer_goaway =
                                Some(peer_goaway.map_or(id, |previous| previous.min(id)));
                        }
                        h3frame::Frame::Unknown { .. } => {}
                        _ => return Err(protocol("invalid frame on HTTP/3 control stream")),
                    }
                }
            }
            if stream.reassembly.finished() {
                return Err(protocol("HTTP/3 control stream cannot be closed"));
            }
            Vec::new()
        }
        H3_QPACK_ENCODER_STREAM => {
            // RFC 9204 §4.2: only one encoder stream per peer.
            if first_time {
                qpack.mark_encoder_stream()?;
            }
            // Apply the peer's encoder-stream instructions (Set Capacity,
            // inserts, duplicates) and retry any field sections that were
            // waiting on the entries they define.
            stream.cursor += qpack.on_encoder_stream(&wire[stream.cursor..])?;
            // Bound one incomplete instruction, independent of how many
            // complete instructions arrived in the same datagram.
            // Huffman codes can occupy up to 30 bits per decoded byte.
            let limit = (qpack.capacity() as usize)
                .saturating_mul(4)
                .saturating_add(32);
            if wire.len() - stream.cursor > limit {
                return Err(protocol("QPACK encoder instruction exceeds limit"));
            }
            if stream.reassembly.finished() {
                return Err(protocol("HTTP/3 QPACK encoder stream cannot be closed"));
            }
            qpack.retry_blocked(limits.max_header_list)?
        }
        H3_QPACK_DECODER_STREAM => {
            // RFC 9204 §4.2: only one decoder stream per peer.
            if first_time {
                qpack.mark_decoder_stream()?;
            }
            // Apply the peer's decoder-stream instructions: Insert Count
            // Increment raises our encoder-side Known Received Count.
            stream.cursor += qpack.on_decoder_stream(&wire[stream.cursor..])?;
            if stream.reassembly.finished() {
                return Err(protocol("HTTP/3 QPACK decoder stream cannot be closed"));
            }
            Vec::new()
        }
        _ => {
            // RFC 9114 §6.2.3 includes reserved (grease) stream types.
            stream.cursor = wire.len();
            Vec::new()
        }
    };
    if stream.cursor > 0 {
        let buffer = &mut stream.reassembly.delivered;
        buffer.drain(..stream.cursor);
        stream.cursor = 0;
        if buffer.capacity() > 64 * 1024 && buffer.len() < buffer.capacity() / 4 {
            buffer.shrink_to_fit();
        }
    }
    Ok(Some(unblocked))
}

fn process_server_stream(
    stream: &mut ReceiveStream,
    control_received: &mut bool,
    peer_goaway: &mut Option<u64>,
    peer_max_header_list: &mut usize,
    qpack: &mut QpackConnection,
    limits: H3Limits,
    requests: &mut Buffers<VecDeque<PendingRequest>>,
) -> Result<Vec<UnblockedSection>> {
    if let Some(unblocked) = process_unidirectional_stream(
        stream,
        control_received,
        peer_goaway,
        peer_max_header_list,
        qpack,
        limits,
        false,
    )? {
        return Ok(unblocked);
    }
    if let Some((fields, body)) = stream.message(qpack, limits, MessageKind::Request)? {
        // Request and control streams can arrive in either order. Until
        // SETTINGS arrives, the response encoder uses the protocol defaults.
        if requests.len() >= MAX_H3_PENDING_REQUESTS {
            return Err(Error::h3_stream(
                H3_REQUEST_REJECTED,
                "HTTP/3 pending request limit exceeded",
            ));
        }
        requests.push_back(PendingRequest {
            stream_id: stream.id,
            request: request_from_fields(fields, body)?,
            received_at: Instant::now(),
        });
    }
    Ok(Vec::new())
}

/// Both QPACK settings default to zero (RFC 9204 §5).
fn validate_settings(
    settings: &[(u64, u64)],
    peer_max_header_list: &mut usize,
) -> Result<(u64, u64)> {
    let mut seen = BTreeSet::new();
    let mut peer_qpack_capacity = 0u64;
    let mut blocked = 0u64;
    for (id, value) in settings {
        if !seen.insert(*id) {
            return Err(protocol("duplicate HTTP/3 SETTINGS identifier"));
        }
        match *id {
            h3frame::SETTINGS_QPACK_MAX_TABLE_CAPACITY => {
                peer_qpack_capacity = *value;
            }
            h3frame::SETTINGS_QPACK_BLOCKED_STREAMS => blocked = *value,
            h3frame::SETTINGS_ENABLE_CONNECT_PROTOCOL
            | h3frame::SETTINGS_H3_DATAGRAM
            | h3frame::SETTINGS_WEBTRANSPORT_MAX_SESSIONS => {}
            h3frame::SETTINGS_MAX_FIELD_SECTION_SIZE => {
                *peer_max_header_list = usize::try_from(*value).unwrap_or(usize::MAX);
            }
            0x02..=0x05 => {
                return Err(protocol("reserved HTTP/3 SETTINGS identifier"));
            }
            _ => {}
        }
    }
    Ok((peer_qpack_capacity, blocked))
}

fn validate_content_length(headers: &HeaderMap, actual: Option<usize>) -> Result<()> {
    let mut declared = None;
    for value in headers.get_all("content-length") {
        let bytes = value.as_bytes();
        let start = bytes
            .iter()
            .position(|byte| !matches!(*byte, b' ' | b'\t'))
            .unwrap_or(bytes.len());
        let end = bytes
            .iter()
            .rposition(|byte| !matches!(*byte, b' ' | b'\t'))
            .map_or(start, |position| position + 1);
        let digits = &bytes[start..end];
        if digits.is_empty() {
            return Err(protocol("HTTP/3 content-length is empty"));
        }
        let mut length = 0usize;
        for &digit in digits {
            if !digit.is_ascii_digit() {
                return Err(protocol("HTTP/3 content-length is not decimal"));
            }
            length = length
                .checked_mul(10)
                .and_then(|value| value.checked_add((digit - b'0') as usize))
                .ok_or_else(|| protocol("HTTP/3 content-length overflows usize"))?;
        }
        if declared.is_some_and(|previous| previous != length) {
            return Err(protocol("conflicting HTTP/3 content-length"));
        }
        declared = Some(length);
    }
    if declared
        .zip(actual)
        .is_some_and(|(length, size)| length != size)
    {
        return Err(protocol("HTTP/3 content-length does not match body"));
    }
    Ok(())
}

fn validate_goaway_id(id: u64, previous: Option<u64>, client_side: bool) -> Result<()> {
    if client_side && id & 0x03 != 0 {
        return Err(protocol("HTTP/3 GOAWAY contains an invalid stream id"));
    }
    if previous.is_some_and(|last| id > last) {
        return Err(protocol("HTTP/3 GOAWAY stream id increased"));
    }
    Ok(())
}

/// HTTP/3 application error code: the message was malformed
/// (RFC 9114 §8.1).
const H3_MESSAGE_ERROR: u32 = 0x010e;

/// Map any failure while assembling a message from its field section to
/// H3_MESSAGE_ERROR, the *stream* error RFC 9114 §4.1.2 prescribes.
///
/// Nothing in that assembly fails for a connection-level reason — the
/// errors are field-name/value syntax, the pseudo-header rules and the
/// content-length check — so the mapping is total on purpose: one bad
/// request must not cost every other request multiplexed on the same QUIC
/// connection.
fn as_malformed(error: Error) -> Error {
    if error.h3_stream_code().is_some() {
        return error;
    }
    let detail = format!("malformed HTTP/3 message: {error}");
    Error::h3_stream(H3_MESSAGE_ERROR, detail)
}

fn request_from_fields(fields: Vec<FieldLine>, body: Vec<u8>) -> Result<Request<Body>> {
    request_from_fields_inner(fields, body).map_err(as_malformed)
}

fn connection_specific(name: &str) -> bool {
    matches!(
        name,
        "connection" | "keep-alive" | "proxy-connection" | "transfer-encoding" | "upgrade"
    )
}

fn field_value(value: Vec<u8>) -> Result<HeaderValue> {
    if !crate::courierust_http::header::is_valid_field_value(&value) {
        return Err(Error::invalid_header_value());
    }
    Ok(value.into())
}

fn append_field(headers: &mut HeaderMap, field: FieldLine) -> Result<()> {
    if field.name.starts_with(':')
        || field.name.bytes().any(|b| b.is_ascii_uppercase())
        || connection_specific(&field.name)
    {
        return Err(protocol("invalid HTTP/3 regular field name"));
    }
    let name = HeaderName::from_bytes(field.name.as_bytes())?;
    headers.append(name, field_value(field.value)?);
    Ok(())
}

fn request_from_fields_inner(fields: Vec<FieldLine>, body: Vec<u8>) -> Result<Request<Body>> {
    let mut method = None;
    let mut path = None;
    let mut scheme = None;
    let mut authority = None;
    let mut headers = HeaderMap::new();
    let mut regular = false;
    for field in fields {
        if field.name.starts_with(':') {
            if regular {
                return Err(protocol("HTTP/3 pseudo-header follows regular header"));
            }
            match field.name.as_str() {
                ":method" if method.is_none() => method = Some(field.value),
                ":path" if path.is_none() => path = Some(field.value),
                ":scheme" if scheme.is_none() => scheme = Some(field.value),
                ":authority" if authority.is_none() => authority = Some(field.value),
                _ => return Err(protocol("duplicate or unsupported HTTP/3 pseudo-header")),
            }
        } else {
            regular = true;
            append_field(&mut headers, field)?;
        }
    }
    if scheme.as_deref() != Some(b"https") {
        return Err(protocol("HTTP/3 request :scheme must be https"));
    }
    let method = Method::from_bytes(
        method
            .as_deref()
            .ok_or_else(|| protocol("HTTP/3 request lacks :method"))?,
    )?;
    let path = PathAndQuery::from_bytes(
        path.as_deref()
            .ok_or_else(|| protocol("HTTP/3 request lacks :path"))?,
    )?;
    if let Some(authority) = authority {
        headers.insert(HeaderName::from_static("host"), field_value(authority)?);
    }
    validate_content_length(&headers, Some(body.len()))?;
    let head = RequestHead {
        method,
        uri: path,
        version: Version::HTTP_3,
        headers,
    };
    Ok(head.with_body(Body::from(body)))
}

fn response_from_fields(
    fields: Vec<FieldLine>,
    body: Vec<u8>,
    trailers: Option<HeaderMap>,
    is_head: bool,
) -> Result<Response<Body>> {
    response_from_fields_inner(fields, body, trailers, is_head).map_err(as_malformed)
}

fn response_from_fields_inner(
    fields: Vec<FieldLine>,
    body: Vec<u8>,
    trailers: Option<HeaderMap>,
    is_head: bool,
) -> Result<Response<Body>> {
    // :status is the only response pseudo-field and must come first. The
    // regular-field validator rejects any subsequent pseudo-field.
    let mut fields = fields.into_iter();
    let first = fields
        .next()
        .filter(|field| field.name == ":status")
        .ok_or_else(|| protocol("HTTP/3 response lacks a leading :status"))?;
    let [hundreds @ b'1'..=b'5', tens @ b'0'..=b'9', ones @ b'0'..=b'9'] = first.value[..] else {
        return Err(protocol("invalid HTTP/3 :status"));
    };
    let status = StatusCode::from_u16(
        u16::from(hundreds - b'0') * 100 + u16::from(tens - b'0') * 10 + u16::from(ones - b'0'),
    );
    if status == StatusCode::SWITCHING_PROTOCOLS {
        return Err(protocol("HTTP/3 does not support 101 Switching Protocols"));
    }
    let mut headers = HeaderMap::with_capacity(fields.len());
    for field in fields {
        append_field(&mut headers, field)?;
    }
    if (status.is_informational() || status == StatusCode::NO_CONTENT)
        && headers.contains_key("content-length")
    {
        return Err(protocol("HTTP/3 response status forbids content-length"));
    }
    // For HEAD and 304, Content-Length describes the selected representation
    // and can be nonzero even though no content is sent (RFC 9110 §8.6).
    let metadata_only = is_head || status == StatusCode::NOT_MODIFIED;
    if !permits_response_body(status, is_head) && !body.is_empty() {
        return Err(protocol("HTTP/3 response status forbids a body"));
    }
    if (metadata_only || status == StatusCode::NO_CONTENT) && trailers.is_some() {
        return Err(protocol("unexpected HTTP/3 response trailers"));
    }
    validate_content_length(&headers, (!metadata_only).then_some(body.len()))?;
    Ok(Response {
        status,
        version: Version::HTTP_3,
        headers,
        body: Body::from(body),
        trailers,
    })
}

fn response_trailers_from_fields(fields: Vec<FieldLine>) -> Result<HeaderMap> {
    response_trailers_from_fields_inner(fields).map_err(as_malformed)
}

fn response_trailers_from_fields_inner(fields: Vec<FieldLine>) -> Result<HeaderMap> {
    let mut trailers = HeaderMap::with_capacity(fields.len());
    for field in fields {
        if field.name == "content-length" {
            return Err(protocol("invalid HTTP/3 response trailer field"));
        }
        append_field(&mut trailers, field)?;
    }
    Ok(trailers)
}

fn build_request_wire(
    request: Request<Body>,
    authority: &str,
    qpack: &mut QpackConnection,
    max_header_list: usize,
    max_body: usize,
) -> Result<MessageWire> {
    let Request {
        method,
        uri,
        headers,
        body,
        ..
    } = request;
    let bytes = match body {
        Body::Empty => crate::Bytes::new(),
        Body::Bytes(bytes) if bytes.len() <= max_body => bytes,
        Body::Bytes(_) => return Err(protocol("HTTP/3 request body exceeds configured limit")),
        _ => return Err(protocol("HTTP/3 driver requires a buffered request")),
    };
    let pseudo = [
        (":method", method.as_str().as_bytes()),
        (":scheme", b"https".as_slice()),
        (":authority", authority.as_bytes()),
        (":path", uri.as_bytes()),
    ];
    let fields = outbound_fields(&headers).filter(|(name, _)| *name != "host");
    let header_block = qpack.encode_fields(pseudo.into_iter().chain(fields), max_header_list)?;
    Ok(MessageWire::new(header_block, bytes, None))
}

fn outbound_fields(headers: &HeaderMap) -> impl Iterator<Item = (&str, &[u8])> {
    headers
        .iter()
        .filter(|(name, _)| !name.is_pseudo() && !connection_specific(name.as_str()))
        .map(|(name, value)| (name.as_str(), value.as_bytes()))
}

fn build_response_wire(
    response: Response<crate::Bytes>,
    qpack: &mut QpackConnection,
    max_header_list: usize,
) -> Result<MessageWire> {
    let body = response.body;
    let code = response.status.as_u16();
    if !(200..=599).contains(&code) {
        return Err(protocol("invalid HTTP/3 final response status"));
    }
    let digits = [
        b'0' + (code / 100) as u8,
        b'0' + (code / 10 % 10) as u8,
        b'0' + (code % 10) as u8,
    ];
    let fields =
        core::iter::once((":status", digits.as_slice())).chain(outbound_fields(&response.headers));
    let header_block = qpack.encode_fields(fields, max_header_list)?;
    let mut trailer_block = None;
    if let Some(trailers) = response.trailers {
        for (name, _) in trailers.iter() {
            let n = name.as_str();
            if name.is_pseudo() || connection_specific(n) || n == "content-length" {
                return Err(protocol("invalid HTTP/3 response trailer field"));
            }
        }
        if !trailers.is_empty() {
            trailer_block = Some(qpack.encode_fields(outbound_fields(&trailers), max_header_list)?);
        }
    }
    Ok(MessageWire::new(header_block, body, trailer_block))
}

fn packet_keys_from_flight(key: Option<PacketKey>) -> Result<PacketKey> {
    key.ok_or_else(|| protocol("QUIC TLS flight did not contain required packet keys"))
}

struct LongHeaderIdentity {
    version: u32,
    packet_type: LongType,
    dcid: Vec<u8>,
    scid: Vec<u8>,
    payload_offset: usize,
}

struct RetryPacket {
    dcid: Vec<u8>,
    scid: Vec<u8>,
    token: Vec<u8>,
    tag: [u8; 16],
}

struct VersionNegotiationPacket {
    dcid: Vec<u8>,
    scid: Vec<u8>,
    versions: Vec<u32>,
}

fn parse_long_header_identity(buf: &[u8]) -> Result<LongHeaderIdentity> {
    if buf.len() < 7 || buf[0] & 0x80 == 0 {
        return Err(protocol("truncated QUIC long header"));
    }
    let version = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]);
    let packet_type = match (buf[0] >> 4) & 0x03 {
        0 => LongType::Initial,
        1 => LongType::ZeroRtt,
        2 => LongType::Handshake,
        _ => LongType::Retry,
    };
    let dcid_len = buf[5] as usize;
    let dcid_start = 6usize;
    let dcid_end = dcid_start
        .checked_add(dcid_len)
        .ok_or_else(|| protocol("QUIC DCID offset overflow"))?;
    if dcid_len > 20 || dcid_end >= buf.len() {
        return Err(protocol("invalid QUIC DCID length"));
    }
    let scid_len = buf[dcid_end] as usize;
    let scid_start = dcid_end + 1;
    let scid_end = scid_start
        .checked_add(scid_len)
        .ok_or_else(|| protocol("QUIC SCID offset overflow"))?;
    if scid_len > 20 || scid_end > buf.len() {
        return Err(protocol("invalid QUIC SCID length"));
    }
    Ok(LongHeaderIdentity {
        version,
        packet_type,
        dcid: buf[dcid_start..dcid_end].to_vec(),
        scid: buf[scid_start..scid_end].to_vec(),
        payload_offset: scid_end,
    })
}

fn encode_version_negotiation(initial: &[u8]) -> Result<Vec<u8>> {
    let identity = parse_long_header_identity(initial)?;
    if identity.packet_type != LongType::Initial
        || identity.dcid.is_empty()
        || identity.scid.is_empty()
    {
        return Err(protocol("invalid QUIC Initial for Version Negotiation"));
    }
    let mut out = Vec::with_capacity(6 + identity.scid.len() + identity.dcid.len() + 8);
    out.push(0x80);
    out.extend_from_slice(&crate::courierust_quic::VERSION_NEGOTIATION.to_be_bytes());
    out.push(identity.scid.len() as u8);
    out.extend_from_slice(&identity.scid);
    out.push(identity.dcid.len() as u8);
    out.extend_from_slice(&identity.dcid);
    out.extend_from_slice(&crate::courierust_quic::VERSION_1.to_be_bytes());
    Ok(out)
}

fn encode_retry_packet(
    initial: &[u8],
    original_dcid: &[u8],
    retry_dcid: &[u8],
    token: &[u8],
) -> Result<Vec<u8>> {
    let identity = parse_long_header_identity(initial)?;
    if identity.packet_type != LongType::Initial
        || identity.scid.is_empty()
        || retry_dcid.is_empty()
        || retry_dcid.len() > 20
    {
        return Err(protocol("invalid QUIC Initial for Retry"));
    }
    if token.len() as u64 > varint::MAX {
        return Err(protocol("QUIC Retry token is too large"));
    }
    let mut out = Vec::with_capacity(32 + token.len());
    out.push(0xf0);
    out.extend_from_slice(&crate::courierust_quic::VERSION_1.to_be_bytes());
    out.push(identity.scid.len() as u8);
    out.extend_from_slice(&identity.scid);
    out.push(retry_dcid.len() as u8);
    out.extend_from_slice(retry_dcid);
    out.extend_from_slice(token);
    let tag = protection::retry_integrity_tag(original_dcid, &out)
        .map_err(|error| protocol(error.to_string()))?;
    out.extend_from_slice(&tag);
    Ok(out)
}

fn parse_retry_packet(buf: &[u8]) -> Result<Option<RetryPacket>> {
    if buf.first().map_or(true, |first| first & 0x80 == 0) {
        return Ok(None);
    }
    let identity = parse_long_header_identity(buf)?;
    if identity.version != crate::courierust_quic::VERSION_1
        || identity.packet_type != LongType::Retry
    {
        return Ok(None);
    }
    if identity.dcid.is_empty() || identity.scid.is_empty() {
        return Err(protocol("QUIC Retry contains an empty connection ID"));
    }
    if buf.len() < identity.payload_offset + 16 {
        return Err(protocol("QUIC Retry is shorter than its integrity tag"));
    }
    let tag_start = buf.len() - 16;
    if tag_start < identity.payload_offset {
        return Err(protocol("QUIC Retry token is truncated"));
    }
    let tag: [u8; 16] = buf[tag_start..]
        .try_into()
        .map_err(|_| protocol("QUIC Retry integrity tag has invalid length"))?;
    Ok(Some(RetryPacket {
        dcid: identity.dcid,
        scid: identity.scid,
        token: buf[identity.payload_offset..tag_start].to_vec(),
        tag,
    }))
}

fn version_negotiation_versions(buf: &[u8]) -> Result<Option<VersionNegotiationPacket>> {
    if buf.first().map_or(true, |first| first & 0x80 == 0) {
        return Ok(None);
    }
    let identity = parse_long_header_identity(buf)?;
    if identity.version != crate::courierust_quic::VERSION_NEGOTIATION {
        return Ok(None);
    }
    let versions = &buf[identity.payload_offset..];
    if versions.is_empty() || versions.len() % 4 != 0 {
        return Err(protocol("malformed QUIC Version Negotiation packet"));
    }
    let version_blocks = versions.chunks_exact(4);
    debug_assert!(
        version_blocks.remainder().is_empty(),
        "version list length checked as multiple of 4"
    );
    let versions = version_blocks
        .map(|chunk| u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]))
        .collect();
    Ok(Some(VersionNegotiationPacket {
        dcid: identity.dcid,
        scid: identity.scid,
        versions,
    }))
}

fn looks_like_initial(buf: &[u8]) -> bool {
    parse_long_header_identity(buf).is_ok_and(|identity| {
        identity.version == crate::courierust_quic::VERSION_1
            && identity.packet_type == LongType::Initial
            && !identity.dcid.is_empty()
            && !identity.scid.is_empty()
    })
}

/// The destination connection id of a packet as a slice into the
/// datagram (zero allocation). Long headers carry it at `[6..]`; short
/// headers always use the 8-byte CID this runtime generates.
fn packet_destination_cid(buf: &[u8]) -> Option<&[u8]> {
    if buf.first().is_some_and(|first| first & 0x80 != 0) {
        let dcid_len = *buf.get(5)? as usize;
        let end = 6usize.checked_add(dcid_len)?;
        (dcid_len <= 20 && end < buf.len()).then(|| &buf[6..end])
    } else {
        let end = 1usize.checked_add(8)?;
        (buf.len() >= end).then(|| &buf[1..end])
    }
}

// -------------------------------------------------------------------------
// QUIC packet transport
// -------------------------------------------------------------------------

#[derive(Default)]
struct PacketSpace {
    next_send: u64,
    largest_received: Option<u64>,
    /// Highest acknowledged packet number in this space (for the RFC 9002
    /// §6.1.1 packet-threshold loss detector).
    largest_acked: Option<u64>,
    /// Highest packet number ever sent in this space (RFC 9000 §13.1:
    /// an ACK is only an error when it exceeds this, never for a
    /// duplicate ACK of an already-acknowledged packet).
    largest_sent: Option<u64>,
    received: BTreeSet<u64>,
    sent: BTreeMap<u64, SentPacket>,
    bytes_in_flight: usize,
    ack_pending: bool,
    ack_deadline: Option<Instant>,
}

struct SentPacket {
    frames: Vec<QFrame>,
    pad_initial: bool,
    sent_at: Instant,
    retransmits: u8,
    ack_eliciting: bool,
    size: usize,
    pending_resend: bool,
}

impl PacketSpace {
    fn track(&mut self, pn: u64, packet: SentPacket) {
        self.bytes_in_flight += packet.size;
        let previous = self.sent.insert(pn, packet);
        debug_assert!(previous.is_none());
    }

    fn take(&mut self, pn: u64) -> Option<SentPacket> {
        let packet = self.sent.remove(&pn)?;
        self.bytes_in_flight -= packet.size;
        Some(packet)
    }
}

impl SentPacket {
    /// Stop charging congestion credit immediately. Keep the frames until
    /// an ACK arrives or the transport can resend them under a fresh number.
    fn schedule_resend(&mut self, bytes_in_flight: &mut usize) {
        debug_assert!(!self.pending_resend);
        *bytes_in_flight -= core::mem::take(&mut self.size);
        self.pending_resend = true;
        self.retransmits = self.retransmits.saturating_add(1);
    }
}

/// A response body queued for the wire. `queued_at` feeds the tail
/// instrumentation that splits worker→reactor handoff from the actual
/// flush — the two surfaces where a slow response hides from the client.
struct QueuedStream {
    id: u64,
    wire: MessageWire,
    offset: usize,
    queued_at: Instant,
}

struct QuicTransport {
    server: bool,
    peer: Option<SocketAddr>,
    /// Candidate peer address undergoing RFC 9000 §9.3 path validation.
    /// While set, all application data keeps flowing to `peer`; only the
    /// PATH_CHALLENGE probe is sent to this address, and no more than the
    /// anti-amplification budget may be sent to it.
    pending_peer: Option<SocketAddr>,
    /// The outstanding PATH_CHALLENGE token for the pending path.
    path_challenge: Option<[u8; 8]>,
    /// When the pending PATH_CHALLENGE was last sent (drives retry/abort).
    path_challenge_sent: Option<Instant>,
    /// Number of PATH_CHALLENGE retries on the pending path (max 1).
    path_validation_retries: u8,
    /// The peer's `disable_active_migration` transport parameter (RFC 9000
    /// §18.2): when set, this endpoint MUST NOT actively migrate, though
    /// passive path validation still runs.
    peer_disable_active_migration: bool,
    /// Maximum UDP datagram this endpoint will send: the peer's
    /// `max_udp_payload_size`, discovered up via DPLPMTUD-style probing
    /// (RFC 8899) and never above the hard UDP ceiling. RFC 9000 §14
    /// requires sending nothing larger.
    max_packet_size: usize,
    local_cid: Vec<u8>,
    remote_cid: Vec<u8>,
    original_dcid: Vec<u8>,
    initial_dcid: Vec<u8>,
    initial_token: Vec<u8>,
    retry_seen: bool,
    initial_send: PacketKey,
    initial_recv: PacketKey,
    handshake_send: Option<PacketKey>,
    handshake_recv: Option<PacketKey>,
    application_send: Option<PacketKey>,
    application_recv: Option<PacketKey>,
    application_send_phase: bool,
    application_recv_phase: bool,
    key_phase_packets: u64,
    key_update_interval: u64,
    send_update_pending: bool,
    spaces: [PacketSpace; 3],
    crypto_send_offsets: [u64; 3],
    queued_streams: VecDeque<QueuedStream>,
    /// A partially transmitted message still owns its entire body.
    queued_bytes: usize,
    resend_blocked: bool,
    congestion_window: usize,
    slow_start_threshold: usize,
    smoothed_rtt: Option<Duration>,
    rtt_variance: Duration,
    latest_rtt: Option<Duration>,
    peer_max_data: u64,
    peer_max_stream_data_bidi_local: u64,
    peer_max_stream_data_bidi_remote: u64,
    peer_max_stream_data_uni: u64,
    peer_stream_limits: BTreeMap<u64, u64>,
    sent_data: u64,
    sent_stream_data: BTreeMap<u64, u64>,
    local_max_data: u64,
    receive_window: u64,
    local_max_stream_data_bidi_local: u64,
    local_max_stream_data_bidi_remote: u64,
    local_max_stream_data_uni: u64,
    local_stream_limits: BTreeMap<u64, u64>,
    /// Only streams crossing a receive threshold need MAX_STREAM_DATA.
    pending_stream_limits: BTreeMap<u64, u64>,
    credit_pending: bool,
    received_data: u64,
    received_stream_data: BTreeMap<u64, u64>,
    peer_max_streams_bidi: u64,
    peer_max_streams_uni: u64,
    local_max_streams_bidi: u64,
    local_max_streams_uni: u64,
    requests: Requests,
    peer_stateless_reset_token: Option<[u8; 16]>,
    stateless_reset_token: Option<[u8; 16]>,
    stats: Option<Arc<Stats>>,
}

impl QuicTransport {
    fn client(
        local_cid: Vec<u8>,
        remote_cid: Vec<u8>,
        initial_dcid: Vec<u8>,
        stats: Option<Arc<Stats>>,
    ) -> Result<Self> {
        let (client_key, server_key) = protection::initial_pair(&initial_dcid)?;
        Ok(Self::new(
            local_cid,
            remote_cid,
            initial_dcid,
            false,
            client_key,
            server_key,
            stats,
        ))
    }

    fn server(
        local_cid: Vec<u8>,
        remote_cid: Vec<u8>,
        initial_dcid: Vec<u8>,
        stats: Option<Arc<Stats>>,
    ) -> Result<Self> {
        let (client_key, server_key) = protection::initial_pair(&initial_dcid)?;
        Ok(Self::new(
            local_cid,
            remote_cid,
            initial_dcid,
            true,
            server_key,
            client_key,
            stats,
        ))
    }

    /// Shared constructor for both roles; only the role flag and the
    /// initial-direction key swap differ between client and server.
    fn new(
        local_cid: Vec<u8>,
        remote_cid: Vec<u8>,
        initial_dcid: Vec<u8>,
        server: bool,
        initial_send: PacketKey,
        initial_recv: PacketKey,
        stats: Option<Arc<Stats>>,
    ) -> Self {
        Self {
            server,
            peer: None,
            pending_peer: None,
            path_challenge: None,
            path_challenge_sent: None,
            path_validation_retries: 0,
            peer_disable_active_migration: false,
            max_packet_size: 1200,
            local_cid,
            remote_cid,
            original_dcid: initial_dcid.clone(),
            initial_dcid,
            initial_token: Vec::new(),
            retry_seen: false,
            initial_send,
            initial_recv,
            handshake_send: None,
            handshake_recv: None,
            application_send: None,
            application_recv: None,
            application_send_phase: false,
            application_recv_phase: false,
            key_phase_packets: 0,
            key_update_interval: key_update_threshold(),
            send_update_pending: false,
            spaces: [
                PacketSpace::default(),
                PacketSpace::default(),
                PacketSpace::default(),
            ],
            crypto_send_offsets: [0; 3],
            queued_streams: VecDeque::new(),
            queued_bytes: 0,
            resend_blocked: false,
            congestion_window: initial_congestion_window(),
            slow_start_threshold: usize::MAX,
            smoothed_rtt: None,
            rtt_variance: Duration::from_millis(0),
            latest_rtt: None,
            peer_max_data: 16 * 1024 * 1024,
            peer_max_stream_data_bidi_local: 16 * 1024 * 1024,
            peer_max_stream_data_bidi_remote: 16 * 1024 * 1024,
            peer_max_stream_data_uni: 1024 * 1024,
            peer_stream_limits: BTreeMap::new(),
            sent_data: 0,
            sent_stream_data: BTreeMap::new(),
            local_max_data: MAX_H3_CONNECTION_BUFFER as u64,
            receive_window: MAX_H3_CONNECTION_BUFFER as u64,
            local_max_stream_data_bidi_local: 16 * 1024 * 1024,
            local_max_stream_data_bidi_remote: 16 * 1024 * 1024,
            local_max_stream_data_uni: 1024 * 1024,
            local_stream_limits: BTreeMap::new(),
            pending_stream_limits: BTreeMap::new(),
            credit_pending: false,
            received_data: 0,
            received_stream_data: BTreeMap::new(),
            peer_max_streams_bidi: 1024,
            peer_max_streams_uni: 16,
            local_max_streams_bidi: MAX_H3_STREAMS as u64,
            local_max_streams_uni: MAX_H3_UNI_STREAMS as u64,
            requests: Requests::default(),
            peer_stateless_reset_token: None,
            stateless_reset_token: None,
            stats,
        }
    }

    fn set_handshake_keys(&mut self, recv: PacketKey, send: PacketKey) {
        self.handshake_recv = Some(recv);
        self.handshake_send = Some(send);
    }

    fn set_application_keys(&mut self, recv: PacketKey, send: PacketKey) {
        self.application_recv = Some(recv);
        self.application_send = Some(send);
        self.application_send_phase = false;
        self.application_recv_phase = false;
        self.send_update_pending = false;
    }

    fn set_peer_transport(&mut self, parameters: &TransportParameters) {
        self.peer_max_data = parameters.initial_max_data;
        self.peer_max_stream_data_bidi_local = parameters.initial_max_stream_data_bidi_local;
        self.peer_max_stream_data_bidi_remote = parameters.initial_max_stream_data_bidi_remote;
        self.peer_max_stream_data_uni = parameters.initial_max_stream_data_uni;
        self.peer_max_streams_bidi = parameters.initial_max_streams_bidi;
        self.peer_max_streams_uni = parameters.initial_max_streams_uni;
        self.peer_stateless_reset_token = parameters.stateless_reset_token;
        self.peer_disable_active_migration = parameters.disable_active_migration;
        let peer_cap = usize::try_from(parameters.max_udp_payload_size).unwrap_or(MAX_DATAGRAM);
        self.max_packet_size = peer_cap.clamp(1200, MAX_DATAGRAM);
    }

    /// Whether `datagram` is a stateless reset (RFC 9000 §10.3): a
    /// short-header packet whose final 16 bytes match the token the peer
    /// advertised in its transport parameters. Constant-time comparison.
    fn is_stateless_reset(&self, datagram: &[u8]) -> bool {
        let Some(token) = &self.peer_stateless_reset_token else {
            return false;
        };
        if datagram.is_empty() || datagram[0] & 0x80 != 0 || datagram[0] & 0x40 == 0 {
            return false;
        }
        if datagram.len() < 17 || datagram.len() > MAX_DATAGRAM {
            return false;
        }
        constant_time_equal(&datagram[datagram.len() - 16..], token)
    }

    /// Apply a server's Retry: swap in the connection IDs and token it
    /// chose and drop every packet number space, since the whole handshake
    /// restarts.
    ///
    /// `false` means "discard this Retry": a second one, or a malformed one
    /// (a length-zero or oversized connection ID, an empty token). RFC 9000
    /// §17.2.5.2 makes the *later* Retry a discard, and §17.2 drops long
    /// header packets with an oversized connection ID — neither is a
    /// connection error.
    fn apply_retry(&mut self, retry_dcid: Vec<u8>, token: Vec<u8>) -> bool {
        if self.server || self.retry_seen {
            return false;
        }
        if retry_dcid.is_empty() || retry_dcid.len() > 20 || token.is_empty() {
            return false;
        }
        let (client_initial, server_initial) = match protection::initial_pair(&retry_dcid) {
            Ok(pair) => pair,
            Err(_) => return false,
        };
        self.initial_dcid.clone_from(&retry_dcid);
        self.remote_cid = retry_dcid;
        self.initial_send = client_initial;
        self.initial_recv = server_initial;
        self.initial_token = token;
        self.retry_seen = true;
        self.spaces[INITIAL] = PacketSpace::default();
        self.spaces[HANDSHAKE] = PacketSpace::default();
        self.spaces[APPLICATION] = PacketSpace::default();
        self.resend_blocked = false;
        self.crypto_send_offsets = [0; 3];
        self.handshake_send = None;
        self.handshake_recv = None;
        self.application_send = None;
        self.application_recv = None;
        self.application_send_phase = false;
        self.application_recv_phase = false;
        self.key_phase_packets = 0;
        self.send_update_pending = false;
        self.sent_data = 0;
        self.sent_stream_data.clear();
        self.peer_stream_limits.clear();
        self.local_stream_limits.clear();
        self.pending_stream_limits.clear();
        self.credit_pending = false;
        self.received_data = 0;
        self.received_stream_data.clear();
        self.latest_rtt = None;
        self.smoothed_rtt = None;
        self.rtt_variance = Duration::from_millis(0);
        self.peer_stateless_reset_token = None;
        true
    }

    fn set_local_transport(&mut self, parameters: &TransportParameters) {
        self.local_max_data = parameters.initial_max_data;
        self.receive_window = parameters.initial_max_data;
        self.local_max_stream_data_bidi_local = parameters.initial_max_stream_data_bidi_local;
        self.local_max_stream_data_bidi_remote = parameters.initial_max_stream_data_bidi_remote;
        self.local_max_stream_data_uni = parameters.initial_max_stream_data_uni;
        self.local_max_streams_bidi = parameters.initial_max_streams_bidi;
        self.local_max_streams_uni = parameters.initial_max_streams_uni;
    }

    /// The peer's advertised cumulative limit on the bidi streams we
    /// initiate (RFC 9000 §4.6), raised by any MAX_STREAMS we received.
    fn peer_stream_count_limit(&self) -> u64 {
        self.peer_max_streams_bidi
    }

    /// The peer's advertised send limit for `id` (its transport parameter,
    /// raised by any `MAX_STREAM_DATA` we received).
    fn peer_stream_send_limit(&self, id: u64) -> u64 {
        let default_limit = if stream_id::is_unidirectional(id) {
            self.peer_max_stream_data_uni
        } else if stream_id::is_client_initiated(id) != self.server {
            self.peer_max_stream_data_bidi_remote
        } else {
            self.peer_max_stream_data_bidi_local
        };
        self.peer_stream_limits
            .get(&id)
            .copied()
            .unwrap_or(default_limit)
    }

    /// The connection-wide counters are cumulative. Only per-stream
    /// offsets and outstanding MAX_STREAM_DATA updates can be retired.
    fn retire_receive_stream(&mut self, id: u64) {
        self.received_stream_data.remove(&id);
        self.local_stream_limits.remove(&id);
        self.pending_stream_limits.remove(&id);
    }

    fn retire_send_stream(&mut self, id: u64) {
        self.sent_stream_data.remove(&id);
        self.peer_stream_limits.remove(&id);
        if self.server && self.requests.close(id) {
            self.credit_pending = true;
            if let Some(stats) = self.stats.as_deref() {
                Stats::decrement(&stats.h3_streams_active, 1);
            }
        }
    }

    fn observe_request(&mut self, id: u64) -> Result<Option<Phase>> {
        let active = self.requests.active();
        let phase = self.requests.observe(id, self.local_max_streams_bidi)?;
        if self.requests.active() != active {
            h3_open_stream(self.stats.as_deref(), self.requests.active());
            self.credit_pending |= stream_id::stream_index(id) + 1 == self.local_max_streams_bidi;
        }
        Ok(phase)
    }

    fn update_send_limit(&mut self, id: u64, max: u64) -> Result<()> {
        if stream_id::is_unidirectional(id)
            && (stream_id::is_client_initiated(id) == self.server
                || stream_id::stream_index(id) >= 3)
        {
            return Err(protocol(
                "MAX_STREAM_DATA on an invalid unidirectional stream",
            ));
        }
        if max > self.peer_stream_send_limit(id) {
            self.peer_stream_limits.insert(id, max);
        }
        Ok(())
    }

    fn accept_reset(
        &mut self,
        id: u64,
        final_size: u64,
        stream: Option<&ReceiveStream>,
    ) -> Result<()> {
        if self
            .received_stream_data
            .get(&id)
            .is_some_and(|&end| end > final_size)
            || stream
                .and_then(|s| s.reassembly.final_size)
                .is_some_and(|end| end != final_size)
        {
            return Err(protocol("inconsistent QUIC reset final size"));
        }
        // RFC 9000 §4.5 charges even the missing bytes through final_size.
        self.accept_stream_data(id, final_size, 0)
    }

    /// Drop the original send buffer and its retransmission copies. Bytes
    /// already on the wire remain in flight until acknowledged or lost.
    fn discard_stream_data(&mut self, id: u64) {
        if let Some(index) = self.queued_streams.iter().position(|q| q.id == id) {
            let queued = self.queued_streams.remove(index).expect("queued stream");
            self.queued_bytes -= queued.wire.len();
        }
        if self.sent_stream_data.contains_key(&id) {
            for packet in self.spaces[APPLICATION].sent.values_mut() {
                packet
                    .frames
                    .retain(|f| !matches!(f, QFrame::Stream { stream_id, .. } if *stream_id == id));
            }
        }
    }

    fn accept_stream_data(&mut self, id: u64, offset: u64, length: usize) -> Result<()> {
        if stream_id::is_client_initiated(id) == self.server {
            let limit = if stream_id::is_unidirectional(id) {
                self.local_max_streams_uni
            } else {
                self.local_max_streams_bidi
            };
            if stream_id::stream_index(id) >= limit {
                return Err(protocol("QUIC peer stream limit exceeded"));
            }
        }
        let end = offset
            .checked_add(length as u64)
            .ok_or_else(|| protocol("QUIC stream receive offset overflow"))?;
        let default_limit = if stream_id::is_unidirectional(id) {
            self.local_max_stream_data_uni
        } else if stream_id::is_client_initiated(id) != self.server {
            self.local_max_stream_data_bidi_local
        } else {
            self.local_max_stream_data_bidi_remote
        };
        let advertised = self
            .local_stream_limits
            .get(&id)
            .copied()
            .unwrap_or(default_limit);
        if end > advertised {
            return Err(protocol("QUIC local stream flow-control limit exceeded"));
        }
        let previous = self.received_stream_data.get(&id).copied().unwrap_or(0);
        let newly_received = end.saturating_sub(previous);
        if self.received_data.saturating_add(newly_received) > self.local_max_data {
            return Err(protocol(
                "QUIC local connection flow-control limit exceeded",
            ));
        }
        if newly_received != 0 {
            self.received_data += newly_received;
            self.received_stream_data.insert(id, end);
            self.credit_pending = true;
            if advertised - end <= default_limit / 2 {
                let limit = end.saturating_add(default_limit).min(varint::MAX);
                if limit > advertised {
                    self.pending_stream_limits.insert(id, limit);
                }
            }
        }
        Ok(())
    }

    fn open(&mut self, datagram: &mut [u8]) -> Result<Option<OpenPacket>> {
        if datagram.len() < 21 || datagram.len() > MAX_DATAGRAM {
            return Ok(None);
        }
        let meta = match PacketMeta::parse(datagram, self.local_cid.len()) {
            Ok(meta) => meta,
            Err(_) => return Ok(None),
        };
        let (level, key) = if meta.long_type == Some(LongType::Initial) {
            (INITIAL, &self.initial_recv)
        } else if meta.long_type == Some(LongType::Handshake) {
            let Some(key) = self.handshake_recv.as_ref() else {
                return Ok(None);
            };
            (HANDSHAKE, key)
        } else if meta.long_type.is_none() {
            let Some(key) = self.application_recv.as_ref() else {
                return Ok(None);
            };
            (APPLICATION, key)
        } else {
            return Ok(None);
        };
        if meta.long_type != Some(LongType::Initial) && meta.dcid != self.local_cid {
            return Ok(None);
        }
        if meta.long_type == Some(LongType::Initial)
            && self.server
            && meta.dcid != self.initial_dcid
            && meta.dcid != self.local_cid
        {
            return Ok(None);
        }
        let expected = self.spaces[level]
            .largest_received
            .map(|pn| pn.saturating_add(1))
            .unwrap_or(0);
        let current_phase = if level == APPLICATION {
            Some(self.application_recv_phase)
        } else {
            None
        };
        let mut opened = open_packet_with_key(datagram, &meta, key, expected, current_phase)?;
        let mut next_key = None;
        if opened.is_none() && level == APPLICATION {
            if let Ok(next) = key.next_key_phase() {
                if let Some((pn, plaintext)) = open_packet_with_key(
                    datagram,
                    &meta,
                    &next,
                    expected,
                    Some(!self.application_recv_phase),
                )? {
                    opened = Some((pn, plaintext));
                    next_key = Some(next);
                }
            }
        }
        let Some((pn, plaintext)) = opened else {
            if h3_debug() {
                let phase_bit = if meta.long_type.is_none() {
                    Some((datagram[0] >> 2) & 1)
                } else {
                    None
                };
                let recv_phase = if level == APPLICATION {
                    Some(self.application_recv_phase)
                } else {
                    None
                };
                let recv_fp = self.application_recv.as_ref().map(|k| k.fingerprint());
                let next_fp = self
                    .application_recv
                    .as_ref()
                    .and_then(|k| k.next_key_phase().ok())
                    .map(|k| k.fingerprint());
                let initial_fp = if level == INITIAL {
                    Some(self.initial_recv.fingerprint())
                } else {
                    None
                };
                eprintln!(
                    "H3 auth-fail: {} long_type={:?} level={} len={} recv_phase={:?} send_phase={} phase_bit={:?} pn={} recv_fp={:?} next_fp={:?} send_fp={:?} initial_fp={:?} dcid={:?} scid={:?} token_len={}",
                    if self.server { "server" } else { "client" },
                    meta.long_type,
                    level,
                    datagram.len(),
                    recv_phase,
                    self.application_send_phase,
                    phase_bit,
                    expected,
                    recv_fp,
                    next_fp,
                    self.application_send.as_ref().map(|k| k.fingerprint()),
                    initial_fp,
                    meta.dcid,
                    meta.scid,
                    meta.token.len()
                );
            }
            return Ok(None);
        };
        if let Some(next) = next_key {
            self.application_recv = Some(next);
            self.application_recv_phase = !self.application_recv_phase;
            if self.application_send_phase != self.application_recv_phase {
                if let Some(next_send) = self
                    .application_send
                    .as_ref()
                    .and_then(|k| k.next_key_phase().ok())
                {
                    self.application_send = Some(next_send);
                    self.application_send_phase = self.application_recv_phase;
                }
            }
            if self.application_send_phase == self.application_recv_phase {
                self.send_update_pending = false;
            }
            self.key_phase_packets = 0;
            if h3_debug() {
                eprintln!(
                    "H3 key-update: {} mirrored peer update -> send_phase={} recv_phase={} pending={} counter={}",
                    if self.server { "server" } else { "client" },
                    self.application_send_phase,
                    self.application_recv_phase,
                    self.send_update_pending,
                    self.key_phase_packets
                );
            }
        }
        if !self.spaces[level].received.insert(pn) {
            // A duplicate must not postpone an ACK that is already due.
            if !self.spaces[level].ack_pending {
                let delay = self.current_ack_delay();
                self.spaces[level].ack_pending = true;
                self.spaces[level].ack_deadline = Instant::now().checked_add(delay);
            }
            return Ok(Some((level, pn, Vec::new(), meta.packet_end)));
        }
        let space = &mut self.spaces[level];
        if space.received.len() > 8192 {
            if let Some(first) = space.received.iter().next().copied() {
                space.received.remove(&first);
            }
        }
        if space.largest_received.map_or(true, |largest| pn > largest) {
            space.largest_received = Some(pn);
        }
        if !self.server && level == INITIAL && !meta.scid.is_empty() {
            self.remote_cid = meta.scid;
        }
        let frames = decode_quic_frames(&plaintext)?;
        let mut ack_eliciting = false;
        let mut acknowledged_bytes = 0usize;
        let mut rtt_sample = None;
        for frame in &frames {
            if !matches!(
                frame,
                QFrame::Ack { .. } | QFrame::Padding(_) | QFrame::ConnectionClose { .. }
            ) {
                ack_eliciting = true;
            }
            if let QFrame::Ack {
                largest_acked,
                ranges,
                ..
            } = frame
            {
                let (bytes, sample) = acknowledge(space, *largest_acked, ranges)?;
                acknowledged_bytes = acknowledged_bytes.saturating_add(bytes);
                rtt_sample = rtt_sample.or(sample);
            }
            match frame {
                QFrame::MaxData(max) => {
                    if h3_packet_trace() {
                        eprintln!(
                            "H3TRACE|{}|credit max_data={max} sent_data={} cwnd={}",
                            h3_role(self.server),
                            self.sent_data,
                            self.congestion_window
                        );
                    }
                    self.peer_max_data = self.peer_max_data.max(*max);
                }
                QFrame::MaxStreams {
                    unidirectional,
                    max,
                } => {
                    if *max > (1u64 << 60) {
                        return Err(protocol("MAX_STREAMS exceeds the stream id space"));
                    }
                    if *unidirectional {
                        self.peer_max_streams_uni = self.peer_max_streams_uni.max(*max);
                    } else {
                        self.peer_max_streams_bidi = self.peer_max_streams_bidi.max(*max);
                    }
                }
                _ => {}
            }
        }
        if ack_eliciting {
            space.ack_pending = true;
            space.ack_deadline = None;
        }
        if acknowledged_bytes != 0 {
            self.on_acknowledgement(acknowledged_bytes, rtt_sample, level);
        }
        Ok(Some((level, pn, frames, meta.packet_end)))
    }

    fn on_acknowledgement(&mut self, bytes: usize, sample: Option<Duration>, level: LevelIndex) {
        if let Some(sample) = sample {
            if let Some(stats) = &self.stats {
                stats.h3_rtt_samples.fetch_add(1, Ordering::Relaxed);
                Stats::add_duration_us(&stats.h3_rtt_sum_us, sample);
            }
            self.latest_rtt = Some(sample);
            if self.smoothed_rtt.is_none() {
                self.smoothed_rtt = Some(sample);
                self.rtt_variance = sample / 2;
            } else if let Some(smoothed) = self.smoothed_rtt {
                let difference = if smoothed >= sample {
                    smoothed - sample
                } else {
                    sample - smoothed
                };
                self.rtt_variance = (self.rtt_variance * 3 + difference) / 4;
                self.smoothed_rtt = Some((smoothed * 7 + sample) / 8);
            }
        }
        if self.congestion_window < self.slow_start_threshold {
            self.congestion_window = self
                .congestion_window
                .saturating_add(bytes)
                .min(16 * 1024 * 1024);
        } else {
            let increment = 1200usize
                .saturating_mul(bytes)
                .checked_div(self.congestion_window.max(1))
                .unwrap_or(1)
                .max(1);
            self.congestion_window = self
                .congestion_window
                .saturating_add(increment)
                .min(16 * 1024 * 1024);
        }
        let _ = self.detect_lost_packets(level, Instant::now());
        if h3_packet_trace() {
            let rtt_us = self.latest_rtt.map_or(0, |d| d.as_micros() as u64);
            eprintln!(
                "H3TRACE|{}|ack acked_bytes={bytes} cwnd={} unacked={} rtt_us={rtt_us}",
                h3_role(self.server),
                self.congestion_window,
                self.unacknowledged_bytes()
            );
        }
    }

    /// RFC 9002 §6.1.1 time threshold: `9/8 * max(latest_rtt,
    /// smoothed_rtt) + max_ack_delay`, floored to absorb Windows timer
    /// granularity and scheduler jitter (a loopback RTT of ~0.3 ms would
    /// otherwise declare a packet lost while its ACK is still in flight,
    /// collapse the congestion window, and degrade a large transfer to a
    /// crawl).
    fn loss_detection_threshold(&self) -> Duration {
        let rtt = self
            .smoothed_rtt
            .or(self.latest_rtt)
            .unwrap_or(Duration::from_millis(100));
        let scaled = rtt
            .checked_mul(TIME_THRESHOLD_NUM)
            .map(|v| v / TIME_THRESHOLD_DEN)
            .unwrap_or(rtt);
        (scaled + ack_delay()).max(LOSS_TIMEOUT_FLOOR)
    }

    /// RFC 9002 §6.2.1: PTO = smoothed_rtt + max(4·rttvar, granularity) +
    /// max_ack_delay. A PTO expiry triggers a single retransmission (a
    /// probe) and does not by itself declare loss or collapse the
    /// congestion window — only time-threshold detection does.
    fn pto_timeout(&self) -> Duration {
        let Some(smoothed) = self.smoothed_rtt else {
            return Duration::from_millis(1000);
        };
        let variance = (self.rtt_variance * 4).max(Duration::from_millis(1));
        (smoothed + variance + ack_delay()).max(LOSS_TIMEOUT_FLOOR)
    }

    /// Declare ack-eliciting packets in `level` lost once they are older
    /// than the time threshold or `kPacketThreshold` packets behind the
    /// highest acknowledged packet (RFC 9002 §6.1.1). Returns the number
    /// of packets declared lost and shrinks the congestion window once per batch.
    fn detect_lost_packets(&mut self, level: LevelIndex, now: Instant) -> usize {
        let threshold = self.loss_detection_threshold();
        let rtt = self
            .smoothed_rtt
            .or(self.latest_rtt)
            .unwrap_or(Duration::from_millis(100));
        let reorder_window = (rtt / 8).max(Duration::from_millis(1));
        let space = &mut self.spaces[level];
        let largest_acked = space.largest_acked;
        let mut lost = 0;
        for (&pn, packet) in &mut space.sent {
            if !packet.ack_eliciting || packet.pending_resend {
                continue;
            }
            let over_time = now.duration_since(packet.sent_at) >= threshold;
            let over_packet = largest_acked
                .is_some_and(|la| la.saturating_sub(pn) >= PACKET_THRESHOLD && pn < la)
                && now.duration_since(packet.sent_at) >= reorder_window;
            if over_time || over_packet {
                packet.schedule_resend(&mut space.bytes_in_flight);
                lost += 1;
            }
        }
        if lost != 0 {
            self.on_loss(lost);
        }
        lost
    }

    /// RFC 9002 §5.1 congestion window reaction to loss.
    fn on_loss(&mut self, lost: usize) {
        if let Some(stats) = &self.stats {
            stats.h3_packets_lost.fetch_add(lost, Ordering::Relaxed);
        }
        self.congestion_window = (self.congestion_window / 2).max(2400);
        self.slow_start_threshold = self.congestion_window;
    }

    fn flush_crypto(
        &mut self,
        socket: &UdpSocket,
        level: LevelIndex,
        pending: &mut Vec<u8>,
    ) -> Result<()> {
        let sent = self.send_crypto(socket, level, pending)?;
        if sent == pending.len() {
            *pending = Vec::new();
        } else if sent != 0 {
            pending.drain(..sent);
        }
        Ok(())
    }

    /// Append the unsent suffix and return the number of committed bytes.
    fn send_crypto(
        &mut self,
        socket: &UdpSocket,
        level: LevelIndex,
        bytes: &[u8],
    ) -> Result<usize> {
        if level > HANDSHAKE {
            return Err(protocol(
                "CRYPTO is only valid in Initial or Handshake space",
            ));
        }
        let mut sent = 0;
        for chunk in bytes.chunks(MAX_CRYPTO_CHUNK) {
            let offset = self.crypto_send_offsets[level];
            let frame = QFrame::Crypto {
                offset,
                data: chunk.to_vec(),
            };
            match self.send_frames(socket, level, &[frame], level == INITIAL) {
                Ok(()) => sent += chunk.len(),
                Err(error) if error.kind == ErrorKind::WouldBlock => break,
                Err(error) => return Err(error),
            }
            self.crypto_send_offsets[level] = offset
                .checked_add(chunk.len() as u64)
                .ok_or_else(|| protocol("QUIC CRYPTO send offset overflow"))?;
        }
        Ok(sent)
    }

    /// Append a short control frame at the next committed send offset.
    fn send_stream_append(
        &mut self,
        socket: &UdpSocket,
        level: LevelIndex,
        id: u64,
        bytes: &[u8],
    ) -> Result<()> {
        if bytes.is_empty() {
            return Ok(());
        }
        let offset = self.sent_stream_data.get(&id).copied().unwrap_or(0);
        self.send_stream_chunk(socket, level, id, offset, bytes, false)
    }

    fn send_stream_chunk(
        &mut self,
        socket: &UdpSocket,
        level: LevelIndex,
        id: u64,
        offset: u64,
        bytes: &[u8],
        fin: bool,
    ) -> Result<()> {
        let progress = if level == APPLICATION && !bytes.is_empty() {
            let end = offset
                .checked_add(bytes.len() as u64)
                .ok_or_else(|| protocol("QUIC stream send offset overflow"))?;
            if end > self.peer_stream_send_limit(id) {
                return Err(Error::new(ErrorKind::WouldBlock));
            }
            let previous = self.sent_stream_data.get(&id).copied().unwrap_or(0);
            let newly_sent = end.saturating_sub(previous);
            if self.sent_data.saturating_add(newly_sent) > self.peer_max_data {
                return Err(Error::new(ErrorKind::WouldBlock));
            }
            Some((newly_sent, previous.max(end)))
        } else {
            None
        };
        let frame = QFrame::Stream {
            stream_id: id,
            offset: (offset != 0).then_some(offset),
            data: bytes.to_vec(),
            length: Some(bytes.len() as u64),
            fin,
        };
        self.send_frames(socket, level, &[frame], false)?;
        if let Some((newly_sent, end)) = progress {
            self.sent_data += newly_sent;
            self.sent_stream_data.insert(id, end);
        }
        Ok(())
    }

    fn send_credit(&self, id: u64, offset: u64) -> u64 {
        self.peer_stream_send_limit(id)
            .saturating_sub(offset)
            .min(self.peer_max_data.saturating_sub(self.sent_data))
    }

    /// A zero return indicates exhausted flow credit. The sender can
    /// continue on another stream and resume this one after a MAX_* frame.
    fn send_message_chunk(
        &mut self,
        socket: &UdpSocket,
        id: u64,
        wire: &MessageWire,
        offset: usize,
    ) -> Result<usize> {
        let credit = self.send_credit(id, offset as u64);
        let bytes = wire.chunk(offset, credit);
        if !bytes.is_empty() {
            self.send_stream_chunk(
                socket,
                APPLICATION,
                id,
                offset as u64,
                bytes,
                offset + bytes.len() == wire.len(),
            )?;
        }
        Ok(bytes.len())
    }

    fn queue_stream_wire(&mut self, id: u64, wire: MessageWire) -> Result<()> {
        if wire.len() > 32 * 1024 * 1024 {
            return Err(protocol("HTTP/3 response stream exceeds queue limit"));
        }
        if self.queued_bytes.saturating_add(wire.len()) > MAX_H3_CONNECTION_BUFFER {
            return Err(protocol("HTTP/3 response queue limit exceeded"));
        }
        self.queued_bytes += wire.len();
        self.queued_streams.push_back(QueuedStream {
            id,
            wire,
            offset: 0,
            queued_at: Instant::now(),
        });
        if h3_debug() {
            eprintln!(
                "H3SERVER wire-queued: stream={} len={}",
                id,
                self.queued_streams.back().map_or(0, |s| s.wire.len())
            );
        }
        if let Some(stats) = self.stats.as_deref() {
            Stats::bump_peak(&stats.h3_queue_depth_peak, self.queued_streams.len());
        }
        Ok(())
    }

    fn flush_queued_streams(&mut self, socket: &UdpSocket) -> Result<()> {
        // One packet per stream per turn. Stop after a full round with no
        // progress, or immediately on a socket/congestion stall.
        let mut blocked = 0;
        let mut sent_packets = 0;
        while blocked < self.queued_streams.len() && sent_packets < MAX_DATAGRAMS_PER_POLL {
            let mut queued = self.queued_streams.pop_front().expect("queued response");
            if let Some(threshold) = h3_trace_threshold_us() {
                let wait = Instant::now().duration_since(queued.queued_at).as_micros() as u64;
                if wait > threshold {
                    eprintln!(
                        "H3TRACE|server|response-queue-wait|stream={}|wait_us={wait}|offset={}/{}|cwnd={}|unacked={}",
                        queued.id,
                        queued.offset,
                        queued.wire.len(),
                        self.congestion_window,
                        self.unacknowledged_bytes(),
                    );
                }
            }
            match self.send_message_chunk(socket, queued.id, &queued.wire, queued.offset) {
                Ok(0) => blocked += 1,
                Ok(sent) => {
                    blocked = 0;
                    sent_packets += 1;
                    queued.offset += sent;
                }
                Err(error) if error.kind == ErrorKind::WouldBlock => {
                    self.queued_streams.push_front(queued);
                    break;
                }
                Err(error) => return Err(error),
            }
            if queued.offset < queued.wire.len() {
                self.queued_streams.push_back(queued);
            } else {
                self.queued_bytes -= queued.wire.len();
                self.retire_send_stream(queued.id);
            }
        }
        Ok(())
    }

    /// Adaptive ACK batch window: `2 × smoothed_rtt` clamped to
    /// [MIN_ACK_DELAY, ACK_DELAY], so loopback/DC flows are not paced by a
    /// constant 2 ms while WAN flows keep a bounded batch for bursts.
    fn current_ack_delay(&self) -> Duration {
        let Some(smoothed) = self.smoothed_rtt else {
            return ack_delay();
        };
        let window = smoothed.saturating_mul(2);
        let maximum = ack_delay();
        window.clamp(min_ack_delay().min(maximum), maximum)
    }

    fn flush_ack(&mut self, socket: &UdpSocket, level: LevelIndex) -> Result<()> {
        if !self.spaces[level].ack_pending {
            return Ok(());
        }
        if self.spaces[level]
            .ack_deadline
            .is_some_and(|deadline| deadline > Instant::now())
        {
            if let Some(stats) = self.stats.as_deref() {
                stats.h3_ack_deferred.fetch_add(1, Ordering::Relaxed);
            }
            return Ok(());
        }
        let Some(largest) = self.spaces[level].largest_received else {
            return Ok(());
        };
        let ranges = ack_ranges(&self.spaces[level].received, largest);
        let frame = QFrame::Ack {
            largest_acked: largest,
            ack_delay: 0,
            ranges,
            ecn: None,
        };
        match self.send_frames(socket, level, &[frame], false) {
            Ok(()) => {
                self.spaces[level].ack_pending = false;
                self.spaces[level].ack_deadline = None;
                Ok(())
            }
            Err(error) if error.kind == ErrorKind::WouldBlock => {
                // The ACK is due. A blocked socket uses the retry timer.
                self.spaces[level].ack_deadline = None;
                Ok(())
            }
            Err(error) => Err(error),
        }
    }

    /// Retry any ACK deferred by a full send buffer. Called every tick so
    /// a deferred ACK is not left waiting for the peer's retransmission.
    fn flush_acks(&mut self, socket: &UdpSocket) -> Result<()> {
        for level in [INITIAL, HANDSHAKE, APPLICATION] {
            self.flush_ack(socket, level)?;
        }
        Ok(())
    }

    /// Publish credit only after the corresponding packet was sent. On
    /// WouldBlock the unsent limits stay pending for the next writable turn.
    fn flush_receive_credit(&mut self, socket: &UdpSocket) -> Result<()> {
        if !self.credit_pending {
            return Ok(());
        }
        match self.send_receive_credit(socket) {
            Ok(()) => self.credit_pending = false,
            Err(error) if error.kind == ErrorKind::WouldBlock => {}
            Err(error) => return Err(error),
        }
        Ok(())
    }

    fn send_receive_credit(&mut self, socket: &UdpSocket) -> Result<()> {
        let limit = self.local_max_data;
        // MAX_DATA is a cumulative offset. Renew a fixed window rather
        // than growing the available credit with the connection's age.
        if limit.saturating_sub(self.received_data) <= self.receive_window / 2 {
            let next = self
                .received_data
                .saturating_add(self.receive_window)
                .min(varint::MAX);
            if next > limit {
                self.send_frames(socket, APPLICATION, &[QFrame::MaxData(next)], false)?;
                self.local_max_data = next;
            }
        }
        while let Some((&stream_id, &max)) = self.pending_stream_limits.first_key_value() {
            let update = QFrame::MaxStreamData { stream_id, max };
            self.send_frames(socket, APPLICATION, &[update], false)?;
            self.local_stream_limits.insert(stream_id, max);
            self.pending_stream_limits.pop_first();
        }
        // Only the server accepts new bidirectional request streams. Do
        // not advertise unidirectional IDs beyond the receiver's limit.
        if self.server {
            if let Some(max) = self.requests.next_limit(self.local_max_streams_bidi) {
                let update = QFrame::MaxStreams {
                    unidirectional: false,
                    max,
                };
                self.send_frames(socket, APPLICATION, &[update], false)?;
                self.local_max_streams_bidi = max;
            }
        }
        Ok(())
    }

    /// Automatic bidirectional key update (RFC 9001 §6): after a
    /// configurable number of packets on the current application key
    /// phase, the endpoint derives the next packet-protection keys and
    /// toggles the key phase, so long-lived connections refresh their
    /// AEAD keys in both directions instead of reusing one generation
    /// indefinitely.
    ///
    /// The packet number space is deliberately NOT reset on a key update:
    /// RFC 9001 §6.1 only requires the new phase to not reuse a packet
    /// number, and continuing the sequence keeps the peer's packet-number
    /// recovery (`expected = largest_received + 1`) valid across phases.
    fn maybe_key_update(&mut self) {
        if self.send_update_pending
            || self.application_send.is_none()
            || self.key_phase_packets < self.key_update_interval
        {
            return;
        }
        if let Some(next) = self
            .application_send
            .as_ref()
            .and_then(|k| k.next_key_phase().ok())
        {
            self.application_send = Some(next);
            self.application_send_phase = !self.application_send_phase;
            self.key_phase_packets = 0;
            self.send_update_pending = true;
            if h3_debug() {
                eprintln!(
                    "H3 key-update: {} initiated -> send_phase={} recv_phase={} pending=true counter={} fp={:?}",
                    if self.server { "server" } else { "client" },
                    self.application_send_phase,
                    self.application_recv_phase,
                    self.key_phase_packets,
                    self.application_send.as_ref().map(|k| k.fingerprint()),
                );
            }
        }
    }

    fn retransmit(&mut self, socket: &UdpSocket) -> Result<()> {
        let now = Instant::now();
        let lost_threshold = self.loss_detection_threshold();
        let pto = self.pto_timeout();
        let mut resend = Vec::new();
        let mut lost = 0;
        let mut probe_armed = false;

        for level in [INITIAL, HANDSHAKE, APPLICATION] {
            let space = &mut self.spaces[level];
            let before = resend.len();
            let mut oldest = None;
            for (&pn, packet) in &mut space.sent {
                if !packet.pending_resend && now.duration_since(packet.sent_at) >= lost_threshold {
                    packet.schedule_resend(&mut space.bytes_in_flight);
                    lost += 1;
                }
                if packet.pending_resend {
                    resend.push((level, pn));
                } else if oldest.map_or(true, |(_, at)| packet.sent_at < at) {
                    oldest = Some((pn, packet.sent_at));
                }
            }
            if before == resend.len() && !probe_armed {
                if let Some((pn, _)) = oldest.filter(|(_, at)| now.duration_since(*at) >= pto) {
                    let packet = space.sent.get_mut(&pn).expect("oldest packet still queued");
                    packet.schedule_resend(&mut space.bytes_in_flight);
                    resend.push((level, pn));
                    probe_armed = true;
                }
            }
        }
        if lost != 0 {
            self.on_loss(lost);
        }
        if h3_packet_trace() && (lost != 0 || probe_armed) {
            eprintln!(
                "H3TRACE|{}|retransmit lost={lost} probe={probe_armed} cwnd={} unacked={}",
                h3_role(self.server),
                self.congestion_window,
                self.unacknowledged_bytes()
            );
        }
        self.resend_blocked = false;
        for (level, pn) in resend {
            let packet = self.spaces[level]
                .take(pn)
                .expect("resend packet still queued");
            if packet.frames.is_empty() {
                continue; // Cancelled stream, already removed from flight.
            }
            if packet.retransmits > MAX_RETRANSMITS {
                return Err(protocol("QUIC packet loss exceeded retransmission limit"));
            }
            match self.send_frames_with_retransmits(
                socket,
                level,
                &packet.frames,
                packet.pad_initial,
                packet.retransmits,
            ) {
                Ok(()) => {}
                Err(error) if error.kind == ErrorKind::WouldBlock => {
                    self.spaces[level].track(pn, packet);
                    self.resend_blocked = true;
                    // The other marked packets stay in the map for the next tick.
                    break;
                }
                Err(error) => return Err(error),
            }
        }
        self.flush_queued_streams(socket)
    }

    fn send_frames(
        &mut self,
        socket: &UdpSocket,
        level: LevelIndex,
        frames: &[QFrame],
        pad_initial: bool,
    ) -> Result<()> {
        self.send_frames_with_retransmits(socket, level, frames, pad_initial, 0)
    }

    /// Send frames to an explicit destination (used for the PATH_CHALLENGE
    /// probe to an unvalidated address during RFC 9000 §9.3 validation).
    fn send_frames_to(
        &mut self,
        socket: &UdpSocket,
        level: LevelIndex,
        frames: &[QFrame],
        pad_initial: bool,
        dest: SocketAddr,
    ) -> Result<()> {
        self.send_frames_inner(socket, level, frames, pad_initial, 0, Some(dest))
    }

    fn send_frames_with_retransmits(
        &mut self,
        socket: &UdpSocket,
        level: LevelIndex,
        frames: &[QFrame],
        pad_initial: bool,
        retransmits: u8,
    ) -> Result<()> {
        self.send_frames_inner(socket, level, frames, pad_initial, retransmits, None)
    }

    fn send_frames_inner(
        &mut self,
        socket: &UdpSocket,
        level: LevelIndex,
        frames: &[QFrame],
        pad_initial: bool,
        retransmits: u8,
        dest: Option<SocketAddr>,
    ) -> Result<()> {
        let due_ack = !frames
            .iter()
            .any(|frame| matches!(frame, QFrame::Ack { .. }))
            && self.spaces[level].ack_pending
            && self.spaces[level]
                .ack_deadline
                .map_or(true, |deadline| deadline <= Instant::now());
        // Acknowledgements describe the current receive history and are
        // regenerated when needed. Never copy them into retransmission state.
        let mut piggyback =
            self.spaces[level]
                .largest_received
                .filter(|_| due_ack)
                .map(|largest| QFrame::Ack {
                    largest_acked: largest,
                    ack_delay: 0,
                    ranges: ack_ranges(&self.spaces[level].received, largest),
                    ecn: None,
                });
        let key = match level {
            INITIAL => &self.initial_send,
            HANDSHAKE => self
                .handshake_send
                .as_ref()
                .ok_or_else(|| protocol("QUIC handshake send key is unavailable"))?,
            APPLICATION => self
                .application_send
                .as_ref()
                .ok_or_else(|| protocol("QUIC application send key is unavailable"))?,
            _ => return Err(protocol("invalid QUIC packet-number space")),
        };
        let pn = self.spaces[level].next_send;
        let mut plaintext = if pad_initial {
            Vec::with_capacity(MIN_INITIAL_DATAGRAM)
        } else {
            Vec::new()
        };
        for frame in frames {
            frame.encode(&mut plaintext);
        }
        let frame_bytes = plaintext.len();
        if let Some(ack) = &piggyback {
            ack.encode(&mut plaintext);
        }
        let long_type = match level {
            INITIAL => Some(LongType::Initial),
            HANDSHAKE => Some(LongType::Handshake),
            _ => None,
        };
        let pn_len = 4usize;
        let mut wire = loop {
            // Account for the two-byte Length varint before padding an
            // Initial. Otherwise a short final fragment can grow to 1201.
            let min_plaintext = if pad_initial { 64 - pn_len - 16 } else { 4 };
            if plaintext.len() < min_plaintext {
                plaintext.resize(min_plaintext, 0);
            }
            let header = if let Some(packet_type) = long_type {
                packet::encode_long(
                    packet_type,
                    &self.remote_cid,
                    &self.local_cid,
                    pn,
                    pn_len,
                    if !self.server && level == INITIAL {
                        &self.initial_token
                    } else {
                        &[]
                    },
                    (pn_len + plaintext.len() + 16) as u64,
                )?
            } else {
                packet::encode_short(&self.remote_cid, pn, pn_len, self.application_send_phase)?
            };
            let size = header.len() + plaintext.len() + 16;
            if size > self.max_packet_size && piggyback.take().is_some() {
                // Fragmented ACK ranges can exceed the space remaining
                // in a data packet. Leave the ACK pending for flush_ack.
                plaintext.truncate(frame_bytes);
                continue;
            }
            if !pad_initial || size >= MIN_INITIAL_DATAGRAM {
                break header;
            }
            plaintext.resize(plaintext.len() + MIN_INITIAL_DATAGRAM - size, 0);
        };
        let wire_size = wire.len() + plaintext.len() + 16;
        if wire_size > self.max_packet_size {
            return Err(protocol(
                "QUIC packet exceeds the peer's max_udp_payload_size",
            ));
        }
        let ack_eliciting = frames.iter().any(|frame| {
            !matches!(
                frame,
                QFrame::Ack { .. } | QFrame::Padding(_) | QFrame::ConnectionClose { .. }
            )
        });
        if ack_eliciting
            && self.unacknowledged_bytes().saturating_add(wire_size) > self.congestion_window
        {
            if let Some(stats) = self.stats.as_deref() {
                stats.h3_credit_stalls.fetch_add(1, Ordering::Relaxed);
            }
            return Err(Error::new(ErrorKind::WouldBlock));
        }
        let pn_offset = wire.len() - pn_len;
        // A congestion stall has not used the number. Once sealed, never
        // reuse it, including after a socket write failure.
        if pn > varint::MAX {
            return Err(protocol("QUIC packet number exhausted"));
        }
        self.spaces[level].next_send = pn + 1;
        let sealed = key.seal(pn, &wire, &plaintext)?;
        wire.extend_from_slice(&sealed);
        debug_assert_eq!(wire.len(), wire_size);
        key.protect_header(&mut wire, pn_offset, long_type.is_some())?;
        if h3_packet_trace() {
            let mut stream_bytes = 0usize;
            let mut first_stream = None;
            for frame in frames {
                if let QFrame::Stream {
                    stream_id, data, ..
                } = frame
                {
                    stream_bytes = stream_bytes.saturating_add(data.len());
                    first_stream = Some(*stream_id);
                }
            }
            eprintln!(
                "H3TRACE|{}|send pn={pn} level={level} wire={} ack_eliciting={ack_eliciting} stream={first_stream:?} stream_bytes={stream_bytes} cwnd={} unacked={}",
                h3_role(self.server),
                wire.len(),
                self.congestion_window,
                self.unacknowledged_bytes()
            );
        }
        self.send_wire(socket, &wire, dest)?;
        self.spaces[level].largest_sent = Some(pn);
        if piggyback.is_some() {
            self.spaces[level].ack_pending = false;
            self.spaces[level].ack_deadline = None;
        }
        if level == APPLICATION {
            self.key_phase_packets = self.key_phase_packets.saturating_add(1);
        }
        if ack_eliciting {
            self.spaces[level].track(
                pn,
                SentPacket {
                    frames: frames.to_vec(),
                    pad_initial,
                    sent_at: Instant::now(),
                    retransmits,
                    ack_eliciting,
                    size: wire.len(),
                    pending_resend: false,
                },
            );
        }
        Ok(())
    }

    fn unacknowledged_bytes(&self) -> usize {
        self.spaces.iter().map(|space| space.bytes_in_flight).sum()
    }

    /// The earliest instant at which a protocol timer fires: a pending
    /// ACK batch deadline, the path-validation timeout, or the
    /// loss/PTO timer of the oldest ack-eliciting packet in flight. The
    /// reactor folds this into its poll timeout so every protocol event
    /// is handled on time even when no datagram wakes it — without it, a
    /// deferred ACK or loss timer waits for the next fixed poll tick,
    /// which is the multi-millisecond H3 loopback tail.
    fn earliest_deadline(&self) -> Option<Instant> {
        let mut earliest: Option<Instant> = None;
        let loss = self.loss_detection_threshold();
        let pto = self.pto_timeout();
        for space in &self.spaces {
            if let Some(deadline) = space.ack_deadline {
                earliest = Some(earliest.map_or(deadline, |e| e.min(deadline)));
            }
            // Successfully sent packet numbers are monotone, including
            // retransmissions. A blocked resend has its own retry timer.
            let oldest = space.sent.values().find(|packet| !packet.pending_resend);
            if let Some(deadline) = oldest.and_then(|p| p.sent_at.checked_add(loss.min(pto))) {
                earliest = Some(earliest.map_or(deadline, |e| e.min(deadline)));
            }
        }
        if let Some(sent) = self.path_challenge_sent {
            let deadline = sent + PATH_VALIDATION_TIMEOUT;
            earliest = Some(earliest.map_or(deadline, |e| e.min(deadline)));
        }
        earliest
    }

    /// Whether any packet is in flight awaiting an ACK (drives the
    /// driver's periodic retransmit pacing).
    fn has_unacknowledged(&self) -> bool {
        self.spaces.iter().any(|space| !space.sent.is_empty())
    }

    fn send_wire(&self, socket: &UdpSocket, wire: &[u8], dest: Option<SocketAddr>) -> Result<()> {
        if let Some(stats) = self.stats.as_deref() {
            stats.h3_udp_send_syscalls.fetch_add(1, Ordering::Relaxed);
        }
        send_datagram(socket, dest.or(self.peer), wire)
    }

    // -----------------------------------------------------------------
    // Path validation (RFC 9000 §9.3) — connection migration / NAT
    // rebinding.
    // -----------------------------------------------------------------

    /// Validate a new peer address before switching traffic to it. Only a
    /// small PATH_CHALLENGE probe is sent to the candidate; all other
    /// traffic continues on the validated path until PATH_RESPONSE commits
    /// the migration (anti-amplification / anti-hijacking).
    fn initiate_path_validation(
        &mut self,
        socket: &UdpSocket,
        candidate: SocketAddr,
    ) -> Result<()> {
        if self.peer_disable_active_migration && !self.server {
            return Ok(());
        }
        let mut token = [0u8; 8];
        if !crate::courierust_tls::crypto::rng::fill_random(&mut token) {
            return Err(protocol("OS randomness unavailable for PATH_CHALLENGE"));
        }
        self.pending_peer = Some(candidate);
        self.path_challenge = Some(token);
        self.path_challenge_sent = Some(Instant::now());
        self.send_frames_to(
            socket,
            APPLICATION,
            &[QFrame::PathChallenge(token)],
            false,
            candidate,
        )
    }

    /// Respond to a PATH_CHALLENGE on the path the challenge arrived on
    /// (RFC 9000 §9.3.2): echo the 8-byte token back to the sender.
    fn handle_path_challenge(&mut self, socket: &UdpSocket, token: [u8; 8], source: SocketAddr) {
        let _ = self.send_frames_to(
            socket,
            APPLICATION,
            &[QFrame::PathResponse(token)],
            false,
            source,
        );
    }

    /// Commit a validated migration: the PATH_RESPONSE echoes our token
    /// and arrives from the candidate address.
    fn handle_path_response(&mut self, token: &[u8; 8], source: SocketAddr) {
        if self.pending_peer != Some(source) || self.path_challenge.as_ref() != Some(token) {
            return;
        }
        self.peer = Some(source);
        self.pending_peer = None;
        self.path_challenge = None;
        self.path_challenge_sent = None;
    }

    /// Re-send or abandon an unanswered PATH_CHALLENGE. A challenge older
    /// than the probe timeout is retried once, then abandoned (the old
    /// path stays authoritative).
    fn check_path_validation_timeout(&mut self, socket: &UdpSocket, now: Instant) -> Result<()> {
        let Some(sent) = self.path_challenge_sent else {
            return Ok(());
        };
        if now.duration_since(sent) < PATH_VALIDATION_TIMEOUT {
            return Ok(());
        }
        let Some(candidate) = self.pending_peer else {
            self.path_challenge_sent = None;
            return Ok(());
        };
        let Some(token) = self.path_challenge else {
            return Ok(());
        };
        // Retry once, then abandon the pending path.
        if self.path_validation_retries < 1 {
            self.path_validation_retries += 1;
            self.path_challenge_sent = Some(now);
            self.send_frames_to(
                socket,
                APPLICATION,
                &[QFrame::PathChallenge(token)],
                false,
                candidate,
            )?;
        } else {
            self.pending_peer = None;
            self.path_challenge = None;
            self.path_challenge_sent = None;
            self.path_validation_retries = 0;
        }
        Ok(())
    }

    fn send_connection_close(
        &mut self,
        socket: &UdpSocket,
        error_code: u64,
        frame_type: Option<u64>,
        reason: &str,
    ) -> Result<()> {
        let level = if self.application_send.is_some() {
            APPLICATION
        } else if self.handshake_send.is_some() {
            HANDSHAKE
        } else {
            INITIAL
        };
        let mut reason_bytes = reason.as_bytes().to_vec();
        reason_bytes.truncate(256);
        self.send_frames(
            socket,
            level,
            &[QFrame::ConnectionClose {
                error_code,
                frame_type,
                reason: reason_bytes,
            }],
            level == INITIAL,
        )
    }
}

fn send_datagram(socket: &UdpSocket, peer: Option<SocketAddr>, wire: &[u8]) -> Result<()> {
    let result = match peer {
        Some(peer) => socket.send_to(wire, peer),
        None => socket.send(wire),
    };
    match result {
        Ok(_) => Ok(()),
        Err(e)
            if e.kind() == std::io::ErrorKind::WouldBlock
                || e.kind() == std::io::ErrorKind::TimedOut =>
        {
            Err(Error::new(ErrorKind::WouldBlock))
        }
        Err(e) => Err(io_error(e.to_string())),
    }
}

fn ack_ranges(received: &BTreeSet<u64>, largest: u64) -> Vec<(u64, u64)> {
    const MAX_ACK_RANGES: usize = 60;
    let mut ranges = Vec::new();
    let mut iter = received.range(..=largest).rev();
    let Some(mut high) = iter.next().copied() else {
        return vec![(0, 0)];
    };
    let mut low = high;
    let mut pending_gap: Option<u64> = None;
    for packet_number in iter {
        if *packet_number + 1 == low {
            low = *packet_number;
            continue;
        }
        let gap = low.saturating_sub(*packet_number).saturating_sub(2);
        ranges.push((pending_gap.unwrap_or(0), high.saturating_sub(low)));
        if ranges.len() == MAX_ACK_RANGES {
            return ranges;
        }
        pending_gap = Some(gap);
        high = *packet_number;
        low = *packet_number;
    }
    ranges.push((pending_gap.unwrap_or(0), high.saturating_sub(low)));
    ranges
}

fn acknowledge(
    space: &mut PacketSpace,
    largest: u64,
    ranges: &[(u64, u64)],
) -> Result<(usize, Option<Duration>)> {
    if space.largest_sent.map_or(true, |max| largest > max) {
        return Err(protocol("ACK acknowledges an unsent packet number"));
    }
    space.largest_acked = Some(space.largest_acked.map_or(largest, |n| n.max(largest)));
    let now = Instant::now();
    let mut acknowledged_bytes = 0usize;
    let mut rtt_sample = None;
    let mut previous_low = largest;
    for (index, &(gap, length)) in ranges.iter().enumerate() {
        // The gap precedes the range it belongs to (RFC 9000 §19.3.1).
        let high = if index == 0 {
            largest
        } else {
            previous_low
                .checked_sub(gap)
                .and_then(|n| n.checked_sub(2))
                .ok_or_else(|| protocol("invalid QUIC ACK gap"))?
        };
        let low = high
            .checked_sub(length)
            .ok_or_else(|| protocol("invalid QUIC ACK range"))?;
        previous_low = low;
        while let Some((&pn, _)) = space.sent.range(low..=high).next() {
            let packet = space.take(pn).expect("packet in ACK range");
            acknowledged_bytes += packet.size;
            if pn == largest && !packet.pending_resend {
                rtt_sample = now.checked_duration_since(packet.sent_at);
            }
        }
    }
    Ok((acknowledged_bytes, rtt_sample))
}

fn decode_quic_frames(buf: &[u8]) -> Result<Vec<QFrame>> {
    if buf.is_empty() {
        return Err(protocol("QUIC packet contains no frames"));
    }
    let mut pos = 0usize;
    let mut frames = Vec::new();
    while pos < buf.len() {
        if frames.len() >= MAX_PACKET_FRAMES {
            return Err(protocol("too many QUIC frames in one packet"));
        }
        let (frame, used) = QFrame::decode(&buf[pos..])?;
        if used == 0 || used > buf.len() - pos {
            return Err(protocol("QUIC frame decoder made no progress"));
        }
        pos += used;
        frames.push(frame);
    }
    Ok(frames)
}

/// Remove header protection in place and verify the AEAD tag. Only the
/// flags and up to four packet number bytes can change before a retry.
/// Returns `Ok(None)` when the header cannot be unprotected or the tag
/// does not verify (wrong key, key phase, or corrupted packet).
fn open_packet_with_key(
    datagram: &mut [u8],
    meta: &PacketMeta,
    key: &PacketKey,
    expected_pn: u64,
    expected_phase: Option<bool>,
) -> Result<Option<(u64, Vec<u8>)>> {
    let Some(number) = datagram.get(meta.pn_offset..meta.pn_offset.saturating_add(4)) else {
        return Ok(None);
    };
    let saved: [u8; 4] = number.try_into().expect("four packet number bytes");
    let flags = datagram[0];
    let restore = |packet: &mut [u8]| {
        packet[0] = flags;
        packet[meta.pn_offset..meta.pn_offset + 4].copy_from_slice(&saved);
    };
    let pn_len = match key.unprotect_header(datagram, meta.pn_offset, meta.long_type.is_some()) {
        Ok(pn_len) => pn_len,
        Err(_) => {
            restore(datagram);
            return Ok(None);
        }
    };
    if let Some(expected_phase) = expected_phase {
        let phase = datagram[0] & 0x04 != 0;
        if phase != expected_phase {
            restore(datagram);
            return Ok(None);
        }
    }
    let payload_start = meta.pn_offset.saturating_add(pn_len);
    if payload_start > meta.packet_end {
        restore(datagram);
        return Ok(None);
    }
    let pn = packet::decode_pn(
        &datagram[meta.pn_offset..payload_start],
        expected_pn,
        pn_len,
    );
    match key.open(
        pn,
        &datagram[..payload_start],
        &datagram[payload_start..meta.packet_end],
    ) {
        Ok(plaintext) => Ok(Some((pn, plaintext))),
        Err(_) => {
            restore(datagram);
            Ok(None)
        }
    }
}

struct PacketMeta {
    long_type: Option<LongType>,
    dcid: Vec<u8>,
    scid: Vec<u8>,
    pn_offset: usize,
    packet_end: usize,
    token: Vec<u8>,
}

impl PacketMeta {
    fn parse(buf: &[u8], local_cid_len: usize) -> Result<Self> {
        let first = *buf.first().ok_or_else(|| protocol("empty QUIC datagram"))?;
        if first & 0x40 == 0 {
            return Err(protocol("QUIC fixed bit is not set"));
        }
        if first & 0x80 == 0 {
            let pn_offset = 1usize
                .checked_add(local_cid_len)
                .ok_or_else(|| protocol("QUIC short-header offset overflow"))?;
            if buf.len() < pn_offset + 1 {
                return Err(protocol("truncated QUIC short header"));
            }
            return Ok(Self {
                long_type: None,
                dcid: buf[1..pn_offset].to_vec(),
                scid: Vec::new(),
                pn_offset,
                packet_end: buf.len(),
                token: Vec::new(),
            });
        }
        if buf.len() < 7 {
            return Err(protocol("truncated QUIC long header"));
        }
        let version = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]);
        if version != crate::courierust_quic::VERSION_1 {
            return Err(protocol("unsupported QUIC version"));
        }
        let packet_type = match (first >> 4) & 0x03 {
            0 => LongType::Initial,
            1 => LongType::ZeroRtt,
            2 => LongType::Handshake,
            _ => LongType::Retry,
        };
        if packet_type == LongType::Retry {
            return Err(protocol(
                "QUIC Retry packets are not supported by this endpoint",
            ));
        }
        let dcid_len = buf[5] as usize;
        let mut pos = 6usize;
        let dcid_end = pos
            .checked_add(dcid_len)
            .ok_or_else(|| protocol("QUIC DCID overflow"))?;
        if dcid_len > 20 || dcid_end >= buf.len() {
            return Err(protocol("invalid QUIC DCID length"));
        }
        let dcid = buf[pos..dcid_end].to_vec();
        pos = dcid_end;
        let scid_len = buf[pos] as usize;
        pos += 1;
        let scid_end = pos
            .checked_add(scid_len)
            .ok_or_else(|| protocol("QUIC SCID overflow"))?;
        if scid_len > 20 || scid_end > buf.len() {
            return Err(protocol("invalid QUIC SCID length"));
        }
        let scid = buf[pos..scid_end].to_vec();
        pos = scid_end;
        let token = if packet_type == LongType::Initial {
            let (len, used) =
                varint::decode(&buf[pos..]).map_err(|_| protocol("invalid QUIC token length"))?;
            pos = pos
                .checked_add(used)
                .ok_or_else(|| protocol("QUIC token offset overflow"))?;
            let len = usize::try_from(len).map_err(|_| protocol("QUIC token length overflow"))?;
            let end = pos
                .checked_add(len)
                .ok_or_else(|| protocol("QUIC token length overflow"))?;
            if end > buf.len() {
                return Err(protocol("truncated QUIC token"));
            }
            let token = buf[pos..end].to_vec();
            pos = end;
            token
        } else {
            Vec::new()
        };
        let (payload_len, used) =
            varint::decode(&buf[pos..]).map_err(|_| protocol("invalid QUIC payload length"))?;
        pos = pos
            .checked_add(used)
            .ok_or_else(|| protocol("QUIC payload offset overflow"))?;
        let payload_len =
            usize::try_from(payload_len).map_err(|_| protocol("QUIC payload length overflow"))?;
        let packet_end = pos
            .checked_add(payload_len)
            .ok_or_else(|| protocol("QUIC packet length overflow"))?;
        if payload_len < 4usize.saturating_add(16) || packet_end > buf.len() {
            return Err(protocol("invalid QUIC protected payload length"));
        }
        Ok(Self {
            long_type: Some(packet_type),
            dcid,
            scid,
            pn_offset: pos,
            packet_end,
            token,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::courierust_server::TlsSettings;

    #[test]
    fn retained_bytes_follow_reassembly_blocked_headers_and_completion() {
        let mut client = raw_client_connection(vec![1; 8], vec![2; 8], vec![3; 8]);
        let deadline = Instant::now() + Duration::from_secs(10);
        let (tx, rx) = mpsc::channel();
        client.queue_request(
            Request::<Body>::new(Method::GET, "/").header("x", "one"),
            tx,
            deadline,
        );
        assert_eq!(client.buffered_bytes(), 8); // GET, /, x, one
        client.control_received = true;
        client.admit_requests();
        let upload = client.active[&0].wire.len();
        assert_eq!(client.buffered_bytes(), upload);

        let mut encoder = QpackConnection::new(4096, 100);
        encoder.set_peer_settings(4096, 100);
        let block = encoder
            .encode_fields([(":status", b"200".as_slice()), ("x-tag", b"alpha")], 4096)
            .unwrap();
        let blocked = block.len();
        let wire = h3frame::Frame::Headers(block).to_bytes();
        for _ in 0..2 {
            client.receive_stream(0, 2, &wire[2..], false).unwrap();
            assert_eq!(client.buffered_bytes(), upload + wire.len() - 2);
        }
        client.receive_stream(0, 0, &wire[..2], false).unwrap();
        assert_eq!(client.buffered_bytes(), upload + wire.len() + blocked);
        let mut instructions = vec![H3_QPACK_ENCODER_STREAM as u8];
        instructions.extend(encoder.take_encoder_out());
        client.receive_stream(7, 0, &instructions, false).unwrap();
        let acknowledgements = client.qpack.take_decoder_out();
        assert!(!acknowledgements.is_empty());
        assert_eq!(
            client.buffered_bytes(),
            upload + wire.len() + b":status200x-tagalpha".len()
        );
        client
            .receive_stream(0, wire.len() as u64, &[0, 2, 1, 2], true)
            .unwrap();
        assert_eq!(
            rx.try_recv().unwrap().unwrap().body.as_bytes(),
            Some(&[1, 2][..])
        );
        assert_eq!(client.buffered_bytes(), 0);
    }

    #[test]
    fn request_queue_releases_expired_bytes_before_next_admission() {
        let mut client = raw_client_connection(vec![1; 8], vec![2; 8], vec![3; 8]);
        let now = Instant::now();
        let (tx, rx) = mpsc::channel();
        client.queue_request(
            Request::<Body>::new(Method::POST, "/a").with_body(Body::from(vec![5; 4096])),
            tx.clone(),
            now,
        );
        client.queue_request(
            Request::<Body>::new(Method::GET, "/b"),
            tx,
            now + Duration::from_secs(10),
        );
        client.control_received = true;
        client.transport.peer_max_streams_bidi = 0;
        client.admit_requests();
        assert!(client.active.is_empty());
        assert_eq!(client.earliest_deadline(), Some(now));
        assert_eq!(client.buffered_bytes(), 4096 + 6 + 5);
        client.check_timeouts(now);
        assert_eq!(rx.try_recv().unwrap().unwrap_err().kind, ErrorKind::Timeout);
        assert_eq!(client.buffered_bytes(), 5);
        client.transport.peer_max_streams_bidi = 1;
        client.admit_requests();
        assert_eq!(client.uploads, [0]);
        assert_eq!(client.buffered_bytes(), client.active[&0].wire.len());
        client.fail_all(Error::eof());
        assert_eq!(client.buffered_bytes(), 0);
    }

    #[test]
    fn control_stream_retains_only_the_partial_instruction_across_retransmission() {
        let mut client = raw_client_connection(vec![1; 8], vec![2; 8], vec![3; 8]);
        client.max_body = 64;
        client.max_header_list = 64;
        let id = 7;
        // QPACK Set Capacity(32) occupies two bytes, 0x3f and 0x01.
        client.receive_stream(id, 0, &[2, 0x3f], false).unwrap();
        for n in 0..512 {
            let offset = 1 + 2 * n;
            let stream = &client.streams[&id];
            assert_eq!(stream.reassembly.delivered, [0x3f]);
            assert_eq!(client.buffered_bytes(), 1);
            assert_eq!(stream.reassembly.next, offset + 1);
            client
                .receive_stream(id, offset, &[0x3f, 1, 0x3f], false)
                .unwrap();
        }
        client.receive_stream(id, 0, &[2, 0x3f], false).unwrap();
        assert!(client.receive_stream(id, 1025, &[0x40], false).is_err());
        assert_eq!(client.buffered_bytes(), 1);
        client.receive_stream(id, 1026, &[1], false).unwrap();
        assert_eq!(client.streams[&id].buffered_len(), 0);
        assert_eq!(client.buffered_bytes(), 0);
        assert_eq!(client.transport.received_data, 1027);
    }

    #[test]
    fn initial_crypto_resumes_after_a_blocked_second_flight() {
        let mut tx = QuicTransport::client(vec![1; 8], vec![2; 8], vec![3; 8], None).unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        tx.peer = Some(socket.local_addr().unwrap());
        let mut first = vec![1; 48];
        tx.flush_crypto(&socket, INITIAL, &mut first).unwrap();
        assert!(first.is_empty());
        let mut later = vec![2; MAX_CRYPTO_CHUNK + 5];
        tx.congestion_window = tx.unacknowledged_bytes() + 1250;
        tx.flush_crypto(&socket, INITIAL, &mut later).unwrap();
        assert_eq!(later, [2; 5]);
        tx.congestion_window += 1250;
        tx.flush_crypto(&socket, INITIAL, &mut later).unwrap();
        assert!(later.is_empty());
        let offsets: Vec<_> = tx.spaces[INITIAL]
            .sent
            .values()
            .flat_map(|packet| &packet.frames)
            .filter_map(|frame| match frame {
                QFrame::Crypto { offset, .. } => Some(*offset),
                _ => None,
            })
            .collect();
        assert_eq!(offsets, [0, 48, 48 + MAX_CRYPTO_CHUNK as u64]);
    }

    #[test]
    fn blocked_response_yields_and_resumes_at_the_advertised_offset() {
        let mut conn = QuicTransport::client(vec![1; 8], vec![2; 8], vec![3; 8], None).unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        conn.peer = Some(socket.local_addr().unwrap());
        conn.set_application_keys(
            PacketKey::from_secret(0x1301, &[0x42; 32]).unwrap(),
            PacketKey::from_secret(0x1301, &[0x43; 32]).unwrap(),
        );
        let large = MessageWire::new(vec![0, 0], crate::Bytes::from(vec![1; 3000]), None);
        let small = MessageWire::new(vec![0, 0], crate::Bytes::new(), None);
        let size = large.len();
        let total = size + small.len();
        conn.peer_stream_limits.insert(0, 19);
        conn.queue_stream_wire(0, large).unwrap();
        conn.queue_stream_wire(4, small).unwrap();
        conn.flush_queued_streams(&socket).unwrap();
        assert_eq!(conn.queued_streams.len(), 1);
        assert_eq!(conn.queued_streams[0].id, 0);
        assert_eq!(conn.queued_streams[0].offset, 19);
        assert_eq!(conn.queued_bytes, size);
        conn.peer_stream_limits.insert(0, size as u64);
        conn.flush_queued_streams(&socket).unwrap();
        assert_eq!(conn.queued_bytes, 0);
        assert_eq!(conn.sent_data, total as u64);
        assert!(conn.sent_stream_data.is_empty());
        assert!(conn.peer_stream_limits.is_empty());
    }

    #[test]
    fn late_data_does_not_reopen_a_finished_client_stream() {
        let mut conn = raw_client_connection(vec![1; 8], vec![2; 8], vec![3; 8]);
        conn.next_stream_index = 1;
        conn.transport.stats = Some(Stats::new());
        conn.receive_stream(0, 0, b"late", true).unwrap();
        assert!(conn.streams.is_empty());
        assert_eq!(
            conn.transport
                .stats
                .as_ref()
                .unwrap()
                .snapshot()
                .h3_streams_total,
            0
        );
        assert!(conn.transport.received_stream_data.is_empty());
        assert_eq!(conn.transport.received_data, 0);
        assert!(conn.receive_stream(4, 0, b"unrequested", true).is_err());
    }

    #[test]
    fn uploads_rotate_and_timeout_resets_only_the_committed_prefix() {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut conn = raw_client_connection(vec![1; 8], vec![2; 8], vec![3; 8]);
        conn.transport.peer = Some(peer.local_addr().unwrap());
        conn.transport.set_application_keys(
            PacketKey::from_secret(0x1301, &[0x42; 32]).unwrap(),
            PacketKey::from_secret(0x1301, &[0x43; 32]).unwrap(),
        );
        conn.handshake_complete = true;
        conn.control_received = true;
        conn.control_sent = true;
        conn.transport.peer_max_data = 2000;
        let now = Instant::now();
        let (tx, rx) = mpsc::channel();
        conn.queue_request(
            Request::<Body>::new(Method::POST, "/upload").with_body(Body::from(vec![1; 8192])),
            tx,
            now + Duration::from_secs(5),
        );
        let (tx, _other) = mpsc::channel();
        conn.queue_request(
            Request::<Body>::new(Method::GET, "/short"),
            tx,
            now + Duration::from_secs(20),
        );
        conn.admit_requests();
        conn.flush_uploads(&socket).unwrap();
        assert!(conn.active[&4].sent_at.is_some());
        let committed = conn.active[&0].offset as u64;
        assert!(committed > 0 && committed < 2000);
        assert_eq!(conn.transport.sent_data, 2000);
        assert_eq!(conn.uploads, [0]);
        let in_flight = conn.transport.unacknowledged_bytes();
        conn.check_timeouts(now + Duration::from_secs(6));
        assert_eq!(rx.try_recv().unwrap().unwrap_err().kind, ErrorKind::Timeout);
        assert!(conn.active.contains_key(&4));
        assert!(conn.uploads.is_empty());
        assert_eq!(conn.buffered_bytes(), 0);
        assert_eq!(conn.transport.unacknowledged_bytes(), in_flight);
        assert!(conn.transport.spaces[APPLICATION]
            .sent
            .values()
            .flat_map(|p| &p.frames)
            .all(|f| !matches!(f, QFrame::Stream { stream_id: 0, .. })));
        let pending = &mut conn.pending_stream_signals;
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].reset_final_size, Some(committed));
        assert_eq!(pending[0].code, H3_REQUEST_CANCELLED);
        conn.transport.congestion_window = 0;
        send_stream_signals(&mut conn.transport, &socket, pending).unwrap();
        assert_eq!(pending.len(), 1);
        conn.transport.congestion_window = 12_000;
        send_stream_signals(&mut conn.transport, &socket, pending).unwrap();
        assert!(pending.is_empty());
        let frames = &conn.transport.spaces[APPLICATION]
            .sent
            .last_key_value()
            .unwrap()
            .1
            .frames;
        assert!(
            matches!(&frames[..], [QFrame::ResetStream { stream_id: 0, final_size, .. }, QFrame::StopSending { stream_id: 0, .. }] if *final_size == committed)
        );
    }

    #[test]
    fn reset_accounts_for_missing_bytes_and_rejects_inconsistent_sizes() {
        let mut conn = QuicTransport::server(vec![1; 8], vec![2; 8], vec![3; 8], None).unwrap();
        conn.local_max_data = 64;
        conn.accept_stream_data(0, 20, 10).unwrap();
        assert!(conn.accept_reset(0, 29, None).is_err());
        assert!(conn.accept_reset(0, 65, None).is_err());
        let mut stream = ReceiveStream::default();
        stream.reassembly.insert(48, &[], true, 64).unwrap();
        assert!(conn.accept_reset(0, 47, Some(&stream)).is_err());
        conn.accept_reset(0, 48, Some(&stream)).unwrap();
        assert_eq!(conn.received_data, 48);
        conn.retire_receive_stream(0);
        assert!(conn.received_stream_data.is_empty());
    }

    #[test]
    fn cancelled_response_releases_queue_and_ignores_late_frames_and_handler() {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut initial =
            packet::encode_long(LongType::Initial, &[1; 8], &[2; 8], 0, 4, &[], 20).unwrap();
        initial.extend_from_slice(&[0; 16]);
        let mut server = ServerConnection::accept(
            peer.local_addr().unwrap(),
            &initial,
            None,
            crate::courierust_tls::testdata::server_identity(),
            vec![b"h3".to_vec()],
            &ServerConfig::default(),
            &[3; 32],
        )
        .unwrap();
        server.handshake_complete = true;
        let mut client = QuicTransport::client(
            vec![2; 8],
            server.transport.local_cid.clone(),
            vec![1; 8],
            None,
        )
        .unwrap();
        client.peer = Some(socket.local_addr().unwrap());
        let read = PacketKey::from_secret(0x1301, &[0x42; 32]).unwrap();
        let write = PacketKey::from_secret(0x1301, &[0x43; 32]).unwrap();
        server
            .transport
            .set_application_keys(read.clone(), write.clone());
        client.set_application_keys(write, read);
        let wire = build_request_wire(
            Request::<Body>::new(Method::GET, "/"),
            "localhost",
            &mut QpackConnection::new(0, 0),
            4096,
            4096,
        )
        .unwrap();
        // The request can precede SETTINGS on an independent QUIC stream.
        server
            .receive_stream(0, 0, wire.chunk(0, u64::MAX), true)
            .unwrap();
        server.receive_stream(2, 0, &[0, 4, 0], false).unwrap();
        assert!(server.local_settings_received);
        let queued = server.buffered_bytes();
        let removed = server.pending_requests.pop_front().unwrap();
        assert!(queued > 0);
        assert_eq!(removed.buffered_len(), queued);
        assert_eq!(server.buffered_bytes(), 0);
        let response = || {
            Ok(Response::<crate::Bytes>::with_status(StatusCode::OK)
                .with_body(crate::Bytes::from(vec![1; 4096])))
        };
        server.queue_response(0, response());
        server.transport.peer_stream_limits.insert(0, 45);
        server.transport.flush_queued_streams(&socket).unwrap();
        assert!(server.transport.queued_bytes >= 4096);
        let received = server.transport.received_data;
        client
            .send_frames(
                &peer,
                APPLICATION,
                &[
                    QFrame::StopSending {
                        stream_id: 0,
                        app_error_code: H3_REQUEST_CANCELLED as u64,
                    },
                    QFrame::MaxStreamData {
                        stream_id: 0,
                        max: 1 << 30,
                    },
                    QFrame::Stream {
                        stream_id: 0,
                        offset: None,
                        data: wire.chunk(0, u64::MAX).to_vec(),
                        length: Some(wire.len() as u64),
                        fin: true,
                    },
                ],
                false,
            )
            .unwrap();
        let mut buf = [0; 1500];
        let (n, src) = socket.recv_from(&mut buf).unwrap();
        server.on_datagram(&socket, src, &mut buf[..n]).unwrap();
        server.queue_response(0, response());
        assert!(server.pending_requests.is_empty());
        assert!(server.transport.queued_streams.is_empty());
        assert_eq!(server.transport.queued_bytes, 0);
        assert_eq!(server.buffered_bytes(), 0);
        assert_eq!(server.transport.received_data, received);
        assert!(server.transport.peer_stream_limits.is_empty());
        assert_eq!(server.pending_stream_signals.len(), 1);
        assert_eq!(server.pending_stream_signals[0].reset_final_size, Some(45));
    }

    #[test]
    fn goaway_rejects_waiters_and_only_streams_at_or_above_the_cutoff() {
        let mut client = raw_client_connection(vec![1; 8], vec![2; 8], vec![3; 8]);
        let stats = Stats::new();
        client.transport.stats = Some(stats.clone());
        client.transport.peer_max_streams_bidi = 2;
        let mut control = vec![H3_CONTROL_STREAM as u8];
        h3frame::Frame::Settings(Vec::new()).encode(&mut control);
        client.receive_stream(3, 0, &control, false).unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        let [first, rejected, waiting] = std::array::from_fn(|_| {
            let (tx, rx) = mpsc::channel();
            client.queue_request(Request::<Body>::new(Method::GET, "/"), tx, deadline);
            rx
        });
        client.admit_requests();
        assert_eq!(client.uploads, [0, 4]);
        let offset = control.len() as u64;
        let goaway = h3frame::Frame::GoAway(4).to_bytes();
        client.receive_stream(3, offset, &goaway, false).unwrap();
        assert!(matches!(first.try_recv(), Err(mpsc::TryRecvError::Empty)));
        assert_eq!(
            rejected.try_recv().unwrap().unwrap_err().h3_stream_code(),
            Some(H3_REQUEST_REJECTED)
        );
        assert_eq!(
            waiting.try_recv().unwrap().unwrap_err().kind,
            ErrorKind::Canceled
        );
        assert_eq!(client.uploads, [0]);
        assert_eq!(stats.snapshot().h3_streams_active, 1);
        client.transport.peer_max_streams_bidi = 3;
        client.admit_requests();
        assert_eq!(client.next_stream_index, 2);
        client
            .receive_stream(
                3,
                offset + goaway.len() as u64,
                &h3frame::Frame::GoAway(0).to_bytes(),
                false,
            )
            .unwrap();
        assert_eq!(
            first.try_recv().unwrap().unwrap_err().h3_stream_code(),
            Some(H3_REQUEST_REJECTED)
        );
        assert!(client.is_idle());
        assert_eq!(client.buffered_bytes(), 0);
        assert_eq!(stats.snapshot().h3_streams_active, 0);
    }

    #[test]
    fn server_yields_after_one_batch_and_tracks_the_stream_through_fin() {
        let stats = Stats::new();
        let mut tx =
            QuicTransport::server(vec![1; 8], vec![2; 8], vec![3; 8], Some(stats.clone())).unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        tx.peer = Some(socket.local_addr().unwrap());
        tx.set_application_keys(
            PacketKey::from_secret(0x1301, &[0x42; 32]).unwrap(),
            PacketKey::from_secret(0x1301, &[0x43; 32]).unwrap(),
        );
        tx.congestion_window = 1024 * 1024;
        tx.observe_request(4).unwrap();
        tx.requests.received(4);
        let body = crate::Bytes::from(vec![1; message::MAX_CHUNK * MAX_DATAGRAMS_PER_POLL]);
        tx.queue_stream_wire(4, MessageWire::new(vec![0, 0], body, None))
            .unwrap();
        tx.flush_queued_streams(&socket).unwrap();
        assert_eq!(tx.spaces[APPLICATION].sent.len(), MAX_DATAGRAMS_PER_POLL);
        assert_eq!(tx.queued_streams.len(), 1);
        assert_eq!(stats.snapshot().h3_streams_active, 1);
        tx.flush_queued_streams(&socket).unwrap();
        assert!(tx.queued_streams.is_empty());
        assert_eq!(tx.queued_bytes, 0);
        assert_eq!(stats.snapshot().h3_streams_active, 0);
        assert_eq!(stats.snapshot().h3_streams_total, 1);
    }

    #[test]
    fn large_ack_is_sent_separately_when_a_data_packet_has_no_room() {
        let mut tx = QuicTransport::client(vec![1; 8], vec![2; 8], vec![3; 8], None).unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        tx.peer = Some(socket.local_addr().unwrap());
        tx.set_application_keys(
            PacketKey::from_secret(0x1301, &[0x42; 32]).unwrap(),
            PacketKey::from_secret(0x1301, &[0x43; 32]).unwrap(),
        );
        let space = &mut tx.spaces[APPLICATION];
        space.received.extend((0..60).map(|i| i * 100));
        space.largest_received = Some(5900);
        space.ack_pending = true;
        tx.send_stream_append(&socket, APPLICATION, 2, &[1; message::MAX_CHUNK])
            .unwrap();
        assert!(tx.spaces[APPLICATION].ack_pending);
        assert_eq!(tx.spaces[APPLICATION].sent[&0].frames.len(), 1);
        tx.flush_acks(&socket).unwrap();
        assert!(!tx.spaces[APPLICATION].ack_pending);
        assert_eq!(tx.spaces[APPLICATION].largest_sent, Some(1));
    }

    #[test]
    fn blocked_credit_and_piggybacked_ack_are_committed_only_after_send() {
        let mut conn = QuicTransport::server(vec![1; 8], vec![2; 8], vec![3; 8], None).unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        conn.peer = Some(socket.local_addr().unwrap());
        conn.set_application_keys(
            PacketKey::from_secret(0x1301, &[0x42; 32]).unwrap(),
            PacketKey::from_secret(0x1301, &[0x43; 32]).unwrap(),
        );
        conn.local_max_stream_data_bidi_remote = 128;
        let initial = MAX_H3_STREAMS as u64;
        conn.local_max_data = 128;
        conn.receive_window = 128;
        conn.observe_request(0).unwrap();
        conn.retire_send_stream(0);
        let id = (initial - 1) * 4;
        conn.observe_request(id).unwrap();
        conn.accept_stream_data(id, 0, 64).unwrap();
        conn.accept_stream_data(id, 32, 64).unwrap();
        conn.accept_stream_data(id, 0, 64).unwrap();
        conn.spaces[APPLICATION].ack_pending = true;
        conn.spaces[APPLICATION].largest_received = Some(3);
        conn.spaces[APPLICATION].received.insert(3);
        conn.congestion_window = 0;
        conn.flush_receive_credit(&socket).unwrap();
        assert!(conn.credit_pending);
        assert_eq!(conn.unacknowledged_bytes(), 0);
        assert_eq!(conn.spaces[APPLICATION].largest_sent, None);
        assert_eq!(conn.spaces[APPLICATION].next_send, 0);
        assert_eq!(
            conn.send_stream_append(&socket, APPLICATION, 3, b"abc")
                .unwrap_err()
                .kind,
            ErrorKind::WouldBlock
        );
        assert_eq!(conn.sent_data, 0);
        assert!(conn.sent_stream_data.is_empty());
        assert!(conn.spaces[APPLICATION].ack_pending);
        assert_eq!(conn.local_max_data, 128);
        assert_eq!(conn.local_max_streams_bidi, initial);
        assert!(conn.local_stream_limits.is_empty());
        assert_eq!(conn.pending_stream_limits.get(&id), Some(&224));
        conn.congestion_window = 12_000;
        conn.flush_receive_credit(&socket).unwrap();
        assert!(!conn.credit_pending);
        assert!(!conn.spaces[APPLICATION].ack_pending);
        assert_eq!(conn.local_max_data, 224);
        assert_eq!(conn.local_max_streams_bidi, initial + 1);
        assert_eq!(conn.local_stream_limits.get(&id), Some(&224));
        assert!(conn.pending_stream_limits.is_empty());
        conn.accept_stream_data(id, 96, 1).unwrap();
        conn.flush_receive_credit(&socket).unwrap();
        assert_eq!(conn.spaces[APPLICATION].sent.len(), 3);
        assert!(conn.spaces[APPLICATION]
            .sent
            .values()
            .all(|p| p.frames.len() == 1));
        conn.accept_stream_data(id, 97, 63).unwrap();
        conn.flush_receive_credit(&socket).unwrap();
        assert_eq!(conn.local_max_data, 160 + 128);
        conn.send_stream_append(&socket, APPLICATION, 3, b"abc")
            .unwrap();
        assert_eq!(conn.sent_data, 3);
        assert_eq!(conn.sent_stream_data[&3], 3);
    }

    /// RFC 9000 §10.3.3: a packet that fails to authenticate MUST NOT
    /// close the connection — it is dropped. Regression test for the
    /// single-forged-datagram connection kill: an attacker who knows the
    /// (plaintext) destination CID can send garbage on the short header;
    /// `open` must return `Ok(None)` (drop) rather than `Err`.
    #[test]
    fn forged_packet_is_dropped_not_connection_fatal() {
        let local_cid = vec![0x11; 8];
        let transport =
            QuicTransport::client(local_cid.clone(), vec![0x22; 8], vec![0x33; 8], None).unwrap();
        let mut transport = transport;
        let mut forged = vec![0x40u8];
        forged.extend_from_slice(&local_cid);
        forged.push(0x00); // packet number 0 (1-byte length)
        forged.extend_from_slice(&[0xde; 32]); // garbage payload
        let opened = transport.open(&mut forged);
        assert!(
            matches!(opened, Ok(None)),
            "an undecryptable packet must be dropped, got {opened:?}"
        );
    }

    /// RFC 9002 §6.1.1: the packet-number loss threshold applies only to
    /// packets older than the reordering window (max(1/8·RTT, 1 ms)). A
    /// burst whose ACKs coalesce on loopback must not be declared lost
    /// the moment a later packet is acknowledged — that false loss halves
    /// cwnd and spawns the retransmit storm behind the H3 64 KiB tail.
    #[test]
    fn packet_threshold_loss_requires_reorder_window() {
        let stats = Stats::new();
        let mut conn = QuicTransport::client(
            vec![0x11; 8],
            vec![0x22; 8],
            vec![0x33; 8],
            Some(stats.clone()),
        )
        .unwrap();
        conn.smoothed_rtt = Some(Duration::from_millis(10));
        conn.latest_rtt = Some(Duration::from_millis(10));
        let reorder_window = Duration::from_micros(1250);
        conn.spaces[APPLICATION].largest_acked = Some(100);
        let now = Instant::now();
        let insert = |conn: &mut QuicTransport, pn: u64, age: Duration| {
            conn.spaces[APPLICATION].track(
                pn,
                SentPacket {
                    frames: vec![QFrame::Ping],
                    pad_initial: false,
                    sent_at: now - age,
                    retransmits: 0,
                    ack_eliciting: true,
                    size: 1200,
                    pending_resend: false,
                },
            );
        };
        insert(&mut conn, 96, reorder_window - Duration::from_micros(100));
        assert_eq!(conn.detect_lost_packets(APPLICATION, now), 0);
        conn.spaces[APPLICATION].sent.get_mut(&96).unwrap().sent_at =
            now - reorder_window - Duration::from_micros(100);
        assert_eq!(conn.unacknowledged_bytes(), 1200);
        assert_eq!(conn.detect_lost_packets(APPLICATION, now), 1);
        assert_eq!(conn.unacknowledged_bytes(), 0);
        assert_eq!(conn.detect_lost_packets(APPLICATION, now), 0);
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        conn.peer = Some(socket.local_addr().unwrap());
        conn.spaces[APPLICATION].next_send = 101;
        conn.set_application_keys(
            PacketKey::from_secret(0x1301, &[0x42; 32]).unwrap(),
            PacketKey::from_secret(0x1301, &[0x43; 32]).unwrap(),
        );
        conn.congestion_window = 0;
        conn.retransmit(&socket).unwrap();
        assert_eq!(conn.unacknowledged_bytes(), 0);
        assert!(conn.spaces[APPLICATION].sent[&96].pending_resend);
        conn.congestion_window = 12_000;
        conn.retransmit(&socket).unwrap();
        assert_eq!(stats.snapshot().h3_packets_lost, 1);
        let threshold = conn.loss_detection_threshold();
        let space = &mut conn.spaces[APPLICATION];
        assert_eq!(space.sent.len(), 1);
        let (&pn, packet) = space.sent.first_key_value().unwrap();
        assert!(pn >= 101);
        assert_eq!(packet.retransmits, 1);
        assert!(matches!(packet.frames.as_slice(), [QFrame::Ping]));
        assert_eq!(space.bytes_in_flight, packet.size);
        assert!(space.bytes_in_flight > 0);
        space.sent.get_mut(&pn).unwrap().sent_at = Instant::now() - threshold;
        conn.retransmit(&socket).unwrap();
        assert_eq!(stats.snapshot().h3_packets_lost, 2);
        let space = &mut conn.spaces[APPLICATION];
        let (&pn, packet) = space.sent.first_key_value().unwrap();
        assert_eq!(packet.retransmits, 2);
        acknowledge(space, pn, &[(0, 0)]).unwrap();
        assert_eq!(conn.unacknowledged_bytes(), 0);
    }

    /// The same guarantee at the `on_datagram` level (client role): the
    /// error must not propagate as a connection error.
    #[test]
    fn forged_packet_on_datagram_is_dropped() {
        let local_cid = vec![0x44; 8];
        let mut conn = raw_client_connection(local_cid.clone(), vec![0x55; 8], vec![0x66; 8]);
        let mut forged = vec![0x40u8];
        forged.extend_from_slice(&local_cid);
        forged.push(0x00);
        forged.extend_from_slice(&[0xde; 32]);
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let source = socket.local_addr().unwrap();
        let result = conn.on_datagram(&socket, source, &mut forged);
        assert!(
            matches!(result, Ok(())),
            "a forged datagram must not kill the connection, got {result:?}"
        );
    }

    /// RFC 9000 §5.2: an unauthenticated long-header packet (Version
    /// Negotiation / Retry candidate) that fails to parse — here an
    /// illegal DCID length — MUST be discarded during the handshake, not
    /// treated as a fatal connection error.
    #[test]
    fn malformed_version_negotiation_packet_is_dropped() {
        let local_cid = vec![0x44; 8];
        let mut conn = raw_client_connection(local_cid, vec![0x55; 8], vec![0x66; 8]);
        let mut malformed = vec![0x80, 0x00, 0x00, 0x00, 0x01, 0xff, 0x11, 0x22, 0x33, 0x44];
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let source = socket.local_addr().unwrap();
        let result = conn.on_datagram(&socket, source, &mut malformed);
        assert!(
            matches!(result, Ok(())),
            "a malformed VN/Retry packet must be dropped, got {result:?}"
        );
    }

    /// RFC 9000 §13.1: an ACK that acknowledges a packet number never
    /// sent is a protocol error, not a silent no-op. A duplicate ACK of an
    /// already-acknowledged packet is legal and must be accepted.
    #[test]
    fn ack_of_unsent_packet_is_protocol_error() {
        let mut space = PacketSpace {
            largest_sent: Some(5),
            ..Default::default()
        };
        space.track(
            5,
            SentPacket {
                frames: Vec::new(),
                pad_initial: false,
                sent_at: Instant::now(),
                retransmits: 0,
                ack_eliciting: true,
                size: 64,
                pending_resend: false,
            },
        );
        let err = acknowledge(&mut space, 99, &[(0, 0)]).expect_err("unsent ACK must be an error");
        assert!(matches!(err.kind, ErrorKind::Protocol), "got {err:?}");
        assert_eq!(acknowledge(&mut space, 5, &[(0, 0)]).unwrap().0, 64);
        assert_eq!(acknowledge(&mut space, 5, &[(0, 0)]).unwrap().0, 0);
        assert_eq!(space.bytes_in_flight, 0);
    }

    #[test]
    fn disjoint_ack_ranges_preserve_unacknowledged_packets_and_credit() {
        let mut space = PacketSpace {
            largest_sent: Some(12),
            ..Default::default()
        };
        for pn in 0..=12 {
            space.track(
                pn,
                SentPacket {
                    frames: vec![QFrame::Ping],
                    pad_initial: false,
                    sent_at: Instant::now(),
                    retransmits: 0,
                    ack_eliciting: true,
                    size: 64,
                    pending_resend: false,
                },
            );
        }
        let received = BTreeSet::from([0, 1, 4, 8, 9, 11, 12]);
        let ranges = ack_ranges(&received, 12);
        assert_eq!(ranges, [(0, 1), (0, 1), (2, 0), (1, 1)]);
        assert_eq!(acknowledge(&mut space, 12, &ranges).unwrap().0, 7 * 64);
        assert_eq!(
            space.sent.keys().copied().collect::<Vec<_>>(),
            [2, 3, 5, 6, 7, 10]
        );
        assert_eq!(space.bytes_in_flight, 6 * 64);
    }

    /// RFC 9114 §7.2.8: a graceful shutdown sends GOAWAY on the control
    /// stream before CONNECTION_CLOSE. The client advertises the first
    /// rejected push ID, zero because it does not accept pushes. The send
    /// must (a) be a no-op before the control stream exists, (b) append
    /// after SETTINGS instead of overwriting offset 0, and (c) be
    /// idempotent.
    #[test]
    fn client_sends_goaway_before_close() {
        let local_cid = vec![0x77; 8];
        let transport =
            QuicTransport::client(local_cid.clone(), vec![0x88; 8], vec![0x99; 8], None).unwrap();
        let mut conn = ClientConnection::new(
            transport,
            crate::courierust_tls::quic::QuicClient::new(
                "localhost",
                vec![b"h3".to_vec()],
                false,
                crate::courierust_tls::RootStore::new(),
                0,
                TransportParameters::default(),
                vec![0x66; 8],
            ),
            "localhost".into(),
            H3Limits {
                max_header_list: 16 * 1024,
                max_body: 16 * 1024 * 1024,
            },
        )
        .unwrap();
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        assert!(!conn.control_sent);
        conn.send_goaway(&socket).unwrap();
        assert!(!conn.goaway_sent, "GOAWAY before control stream is a no-op");
        let send_key =
            crate::courierust_quic::protection::PacketKey::from_secret(0x1301, &[0x42; 32])
                .unwrap();
        let recv_key =
            crate::courierust_quic::protection::PacketKey::from_secret(0x1301, &[0x43; 32])
                .unwrap();
        conn.transport.set_application_keys(recv_key, send_key);
        conn.control_sent = true;
        conn.transport.peer = Some(socket.local_addr().unwrap());
        conn.next_stream_index = 3;
        conn.send_goaway(&socket).unwrap();
        assert!(conn.goaway_sent);
        let advanced = conn
            .transport
            .sent_stream_data
            .get(&2)
            .copied()
            .unwrap_or(0);
        assert!(
            advanced >= 2,
            "GOAWAY advanced the control stream send offset, got {advanced}"
        );
        // Repeating the same shutdown request is idempotent.
        conn.send_goaway(&socket).unwrap();
        assert_eq!(
            conn.transport
                .sent_stream_data
                .get(&2)
                .copied()
                .unwrap_or(0),
            advanced
        );
    }

    #[test]
    fn qpack_request_round_trip_is_bounded() {
        let req = Request::<Body>::new(Method::POST, "/upload")
            .header("content-type", "application/octet-stream");
        let mut qpack = QpackConnection::new(QPACK_MAX_TABLE_CAPACITY, QPACK_BLOCKED_STREAMS);
        qpack.set_peer_capacity(QPACK_MAX_TABLE_CAPACITY);
        let wire =
            build_request_wire(req, "example.test:443", &mut qpack, 16 * 1024, 1024).unwrap();
        assert!(wire.len() < 1024);
    }

    /// RFC 9114 §6.2.3: reserved (grease) stream types — and any unknown
    /// unidirectional stream type — MUST be ignored, never rejected. The
    /// `h3` crate opens a grease stream (type 0x21) on every connection.
    #[test]
    fn unknown_unidirectional_stream_type_is_ignored() {
        let mut stream = ReceiveStream {
            id: 14, // 4th client-initiated unidirectional stream (grease)
            ..Default::default()
        };
        stream
            .reassembly
            .insert(0, &[0x21, 1, 2, 3], false, 128)
            .unwrap();
        let mut control_received = false;
        let mut peer_goaway = None;
        let mut peer_max_header_list = 0usize;
        let mut qpack = QpackConnection::new(QPACK_MAX_TABLE_CAPACITY, QPACK_BLOCKED_STREAMS);
        let limits = H3Limits {
            max_header_list: 16 * 1024,
            max_body: 16 * 1024 * 1024,
        };
        let consumed = process_unidirectional_stream(
            &mut stream,
            &mut control_received,
            &mut peer_goaway,
            &mut peer_max_header_list,
            &mut qpack,
            limits,
            false,
        )
        .unwrap();
        assert!(
            consumed.is_some(),
            "unknown uni stream must be consumed, not rejected"
        );
        assert!(
            stream.cursor == stream.reassembly.delivered.len(),
            "ignored stream data must be drained"
        );
        assert!(!control_received, "grease stream must not act as control");
        assert_eq!(stream.stream_type, Some(0x21));
    }

    /// RFC 9114 §6.2.3 requires ignoring unknown stream types even when
    /// the stream ends without further data.
    #[test]
    fn unknown_unidirectional_stream_type_tolerates_eof() {
        let mut stream = ReceiveStream {
            id: 14,
            completed: true,
            ..Default::default()
        };
        stream.reassembly.insert(0, &[0x21], true, 128).unwrap();
        let mut control_received = false;
        let mut peer_goaway = None;
        let mut peer_max_header_list = 0usize;
        let mut qpack = QpackConnection::new(QPACK_MAX_TABLE_CAPACITY, QPACK_BLOCKED_STREAMS);
        let limits = H3Limits {
            max_header_list: 16 * 1024,
            max_body: 16 * 1024 * 1024,
        };
        assert!(process_unidirectional_stream(
            &mut stream,
            &mut control_received,
            &mut peer_goaway,
            &mut peer_max_header_list,
            &mut qpack,
            limits,
            false,
        )
        .is_ok());
    }

    #[test]
    fn stream_reassembly_rejects_conflicting_ranges() {
        let mut stream = StreamReassembly::default();
        assert!(stream.insert(2, b"cd", false, 16).unwrap().is_empty());
        assert!(stream.insert(2, b"cd", false, 16).unwrap().is_empty());
        assert!(stream.insert(2, b"xx", false, 16).is_err());
        assert_eq!(stream.insert(0, b"ab", false, 16).unwrap(), b"abcd");
        assert!(stream.insert(1, b"b", false, 16).unwrap().is_empty());
        assert!(stream.insert(1, b"x", false, 16).is_err());
    }

    /// RFC 9000 §2.2: STREAM frame boundaries are not preserved across
    /// retransmission. A peer may re-send data that overlaps a buffered
    /// (out-of-order) chunk with different segmentation; this is legal as
    /// long as every overlapped offset carries identical bytes.
    #[test]
    fn stream_reassembly_merges_resegmented_retransmission() {
        let mut stream = StreamReassembly::default();
        assert!(stream.insert(5, b"fghij", false, 64).unwrap().is_empty());
        assert!(stream.insert(3, b"defghi", false, 64).unwrap().is_empty());
        // Filling the remaining gap yields the full in-order payload.
        assert_eq!(stream.insert(0, b"abc", false, 64).unwrap(), b"abcdefghij");
    }

    #[test]
    fn stream_reassembly_merges_overlap_that_extends_both_sides() {
        let mut stream = StreamReassembly::default();
        assert!(stream.insert(10, b"kl", false, 64).unwrap().is_empty());
        assert!(stream.insert(20, b"uv", false, 64).unwrap().is_empty());
        let payload = b"ijklmnopqrstuvwx";
        assert!(stream.insert(8, payload, false, 64).unwrap().is_empty());
        let stored = stream.chunks[&8].as_ptr();
        assert!(stream.insert(10, b"kl", false, 64).unwrap().is_empty());
        assert_eq!(stream.chunks[&8].as_ptr(), stored);
        assert_eq!(stream.buffered_len(), payload.len());
        // Fill the head (offsets 0..8) and read the whole stream in order.
        assert_eq!(
            stream.insert(0, b"abcdefgh", false, 64).unwrap(),
            b"abcdefghijklmnopqrstuvwx"
        );
        assert_eq!(stream.out_of_order, 0);
        assert_eq!(stream.buffered_len(), 24);
    }

    #[test]
    fn stream_reassembly_rejects_conflicting_overlap_content() {
        let mut stream = StreamReassembly::default();
        assert!(stream.insert(5, b"fghij", false, 64).unwrap().is_empty());
        // Overlaps 5..9 but with different bytes at offset 6.
        assert!(stream.insert(3, b"defXhi", false, 64).is_err());
    }

    #[test]
    fn crypto_reassembly_merges_resegmented_retransmission() {
        let mut crypto = CryptoReassembly::default();
        assert!(crypto.insert(5, b"fghij").unwrap().is_empty());
        assert!(crypto.insert(3, b"defghi").unwrap().is_empty());
        assert_eq!(crypto.insert(0, b"abc").unwrap(), b"abcdefghij");
        let mut crypto2 = CryptoReassembly::default();
        assert!(crypto2.insert(5, b"fghij").unwrap().is_empty());
        assert!(crypto2.insert(3, b"deXghi").is_err());
    }

    #[test]
    fn content_length_must_match_http3_body() {
        let mut headers = HeaderMap::new();
        headers.append(
            HeaderName::from_static("content-length"),
            HeaderValue::from_static(" 2 "),
        );
        headers.append(
            HeaderName::from_static("content-length"),
            HeaderValue::from_static("2"),
        );
        validate_content_length(&headers, Some(2)).unwrap();
        validate_content_length(&headers, None).unwrap();
        assert!(validate_content_length(&headers, Some(1)).is_err());

        headers.append(
            HeaderName::from_static("content-length"),
            HeaderValue::from_static("3"),
        );
        assert!(validate_content_length(&headers, Some(2)).is_err());
        assert!(validate_content_length(&headers, None).is_err());

        headers.insert(
            HeaderName::from_static("content-length"),
            HeaderValue::from_static("not-a-number"),
        );
        assert!(validate_content_length(&headers, Some(2)).is_err());
        assert!(validate_content_length(&headers, None).is_err());
    }

    /// RFC 9114 §4.1.2: a response that violates the message rules (here a
    /// status that forbids a body, carrying one) is a *stream* error.
    #[test]
    fn response_statuses_forbid_http3_body() {
        for status in ["200", "204", "205", "304"] {
            let fields = vec![FieldLine {
                name: ":status".into(),
                value: status.as_bytes().to_vec(),
                never_indexed: false,
            }];
            let error = response_from_fields(fields, b"body".to_vec(), None, status == "200")
                .expect_err("unexpected response content");
            assert_eq!(error.h3_stream_code(), Some(H3_MESSAGE_ERROR), "{status}");
        }
    }

    #[test]
    fn response_metadata_requires_one_leading_status_and_valid_framing() {
        let field = |name: &str, value: &str| FieldLine {
            name: name.into(),
            value: value.as_bytes().to_vec(),
            never_indexed: false,
        };
        for fields in [
            vec![],
            vec![field("x-hint", "1"), field(":status", "103")],
            vec![field(":status", "200"), field(":status", "103")],
            vec![field(":status", "200"), field(":path", "/")],
            vec![field(":status", "099")],
            vec![field(":status", "600")],
            vec![field(":status", "2a0")],
            vec![field(":status", "2000")],
            vec![field(":status", "204"), field("content-length", "0")],
        ] {
            let error = response_from_fields(fields, Vec::new(), None, false).unwrap_err();
            assert_eq!(error.h3_stream_code(), Some(H3_MESSAGE_ERROR));
        }
        for code in ["200", "204", "304"] {
            let error = response_from_fields(
                vec![field(":status", code)],
                Vec::new(),
                Some(HeaderMap::new()),
                code == "200",
            )
            .unwrap_err();
            assert_eq!(error.h3_stream_code(), Some(H3_MESSAGE_ERROR));
        }
    }

    #[test]
    fn interim_fields_are_validated_even_when_qpack_delays_them() {
        for delayed in [false, true] {
            for (status, extra, valid) in [
                ("103", "link", true),
                ("103", ":status", false),
                ("103", "connection", false),
                ("103", "content-length", false),
                ("101", "link", false),
            ] {
                let mut client = raw_client_connection(vec![1; 8], vec![2; 8], vec![3; 8]);
                let (tx, rx) = mpsc::channel();
                client.control_received = true;
                client.queue_request(
                    Request::<Body>::new(Method::GET, "/"),
                    tx,
                    Instant::now() + Duration::from_secs(5),
                );
                client.admit_requests();
                let mut encoder = QpackConnection::new(4096, 100);
                if delayed {
                    encoder.set_peer_settings(4096, 100);
                }
                let interim = encoder
                    .encode_fields(
                        [
                            (":status", status.as_bytes()),
                            (extra, b"200"),
                            ("x-hint", b"not-final"),
                        ],
                        4096,
                    )
                    .unwrap();
                let final_head = encoder
                    .encode_fields([(":status", b"200".as_slice())], 4096)
                    .unwrap();
                let mut wire = h3frame::Frame::Headers(interim).to_bytes();
                h3frame::Frame::Headers(final_head).encode(&mut wire);
                client.receive_stream(0, 0, &wire, true).unwrap();
                if delayed {
                    assert!(client.streams[&0].blocked);
                    let mut instructions = vec![H3_QPACK_ENCODER_STREAM as u8];
                    instructions.extend(encoder.take_encoder_out());
                    client.receive_stream(7, 0, &instructions, false).unwrap();
                }
                let result = rx.try_recv().unwrap();
                if valid {
                    let response = result.unwrap();
                    assert_eq!(response.status, StatusCode::OK);
                    assert!(response.headers.is_empty());
                } else {
                    assert_eq!(result.unwrap_err().h3_stream_code(), Some(H3_MESSAGE_ERROR));
                }
                assert!(client.active.is_empty());
            }
        }
    }

    /// A pooled HTTP/3 client for loopback tests. Requests go through the
    /// public `Client`, so the pool (driver thread + connection reuse) is
    /// exercised exactly as in production.
    fn h3_client(max_body: usize, timeout: Duration) -> crate::courierust_client::Client {
        use crate::courierust_client::{Client, ClientConfig, TlsSettings as ClientTls};
        Client::with_config(ClientConfig {
            http3: true,
            tls: Some(ClientTls {
                roots: crate::courierust_tls::testdata::root_store(),
                verify: true,
                alpn: vec![b"h3".to_vec()],
                now: crate::courierust_tls::testdata::NOW,
                ..Default::default()
            }),
            max_header_list: 16 * 1024,
            max_body,
            read_timeout: Some(timeout),
            ..Default::default()
        })
    }

    /// Bind the HTTP/3 test reactor on an OS-assigned UDP port and return
    /// its address. The port is probed with a UDP socket (not a TCP one)
    /// and that same socket is handed to the reactor, which guarantees
    /// two things on every platform: the port is valid for UDP (on
    /// Windows the TCP and UDP excluded-port ranges are independent —
    /// Hyper-V/WinNAT reserve ranges where a TCP-released port can still
    /// be unbindable by UDP, surfacing as WSAEACCES/10013), and no other
    /// test can steal the port between probing and binding (the socket
    /// is held open the whole time).
    fn spawn_h3_server(
        handler: Arc<dyn Handler>,
        config: ServerConfig,
    ) -> (SocketAddr, Http3Handle) {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = socket.local_addr().unwrap();
        let handle = crate::courierust_h3::runtime::spawn_server_with_socket(
            socket,
            handler,
            config,
            ServerStop::new(),
        )
        .unwrap();
        (addr, handle)
    }

    #[test]
    fn loopback_quic_tls_http3_round_trip() {
        let identity = crate::courierust_tls::testdata::server_identity();
        let tls = TlsSettings {
            identity: identity.clone(),
            alpn: vec![b"h3".to_vec()],
            ..Default::default()
        };
        let handler: Arc<dyn Handler> = Arc::new(|_request: Request<Body>| {
            Response::<Body>::with_status(StatusCode::OK).with_body(Body::from("quic-ok"))
        });
        let config = ServerConfig {
            http3: true,
            tls: Some(tls),
            max_body: 1024 * 1024,
            ..ServerConfig::default()
        };
        let (addr, _server) = spawn_h3_server(handler, config);

        let client = h3_client(1024 * 1024, Duration::from_secs(5));
        let response = client
            .get(&format!("https://localhost:{}/health", addr.port()))
            .unwrap();
        assert_eq!(response.version, Version::HTTP_3);
        assert_eq!(response.status, StatusCode::OK);
        assert_eq!(response.body.as_bytes(), Some(&b"quic-ok"[..]));
    }

    #[test]
    fn saturated_handlers_resume_and_idle_connections_expire_without_new_packets() {
        let tls = TlsSettings {
            identity: crate::courierust_tls::testdata::server_identity(),
            alpn: vec![b"h3".to_vec()],
            ..Default::default()
        };
        let stats = Stats::new();
        let config = ServerConfig {
            http3: true,
            tls: Some(tls),
            threads: 1,
            stats: Some(stats.clone()),
            idle_timeout: Some(Duration::from_millis(800)),
            ..Default::default()
        };
        // Hold the only worker until all streams have reached the server.
        // The pool must fill four connections and the reactor must retain
        // the other ten requests beyond its two outstanding handler slots.
        let progress = stats.clone();
        let handler = Arc::new(move |request: Request<Body>| {
            let deadline = Instant::now() + Duration::from_secs(4);
            while progress.snapshot().h3_streams_total < 12 {
                assert!(
                    Instant::now() < deadline,
                    "requests did not reach the reactor"
                );
                thread::sleep(Duration::from_millis(1));
            }
            Response::<Body>::with_status(StatusCode::OK)
                .with_body(Body::from(request.uri.as_str().to_owned()))
        });
        let (addr, _server) = spawn_h3_server(handler, config);
        let client = h3_client(1 << 20, Duration::from_secs(5));
        let barrier = std::sync::Barrier::new(12);
        thread::scope(|scope| {
            for index in 0..12 {
                let client = &client;
                let barrier = &barrier;
                scope.spawn(move || {
                    barrier.wait();
                    let url = format!("https://localhost:{}/{index}", addr.port());
                    assert_eq!(
                        client.get(&url).unwrap().text().unwrap(),
                        format!("/{index}")
                    );
                });
            }
        });
        let seen = stats.snapshot();
        assert_eq!(seen.h3_connections, 4);
        assert_eq!(seen.h3_streams_active_peak, 12);
        assert_eq!(seen.h3_streams_total, 12);
        let deadline = Instant::now() + Duration::from_secs(5);
        while stats.snapshot().h3_connections_active != 0 {
            assert!(
                Instant::now() < deadline,
                "server did not reap idle QUIC connections"
            );
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(stats.snapshot().connections_active, 0);
    }

    #[test]
    fn loopback_http3_connection_is_reused_across_requests() {
        let identity = crate::courierust_tls::testdata::server_identity();
        let tls = TlsSettings {
            identity,
            alpn: vec![b"h3".to_vec()],
            ..Default::default()
        };
        let handler: Arc<dyn Handler> = Arc::new(|request: Request<Body>| {
            let path = request.uri.as_str().to_string();
            Response::<Body>::with_status(StatusCode::OK).with_body(Body::from(path))
        });
        let config = ServerConfig {
            http3: true,
            tls: Some(tls),
            max_body: 1024 * 1024,
            ..ServerConfig::default()
        };
        let (addr, _server) = spawn_h3_server(handler, config);

        let client = h3_client(1024 * 1024, Duration::from_secs(5));
        for i in 0..50 {
            let path = format!("/req-{i}");
            let response = client
                .get(&format!("https://localhost:{}{path}", addr.port()))
                .unwrap();
            assert_eq!(response.status, StatusCode::OK);
            assert_eq!(response.body.as_bytes(), Some(path.as_bytes()));
        }
    }

    /// A `ClientConnection` whose TLS state is deliberately unused, for
    /// tests that drive the QUIC/H3 layer directly (`receive_stream`,
    /// `on_datagram`).
    fn raw_client_connection(
        local_cid: Vec<u8>,
        remote_cid: Vec<u8>,
        initial_dcid: Vec<u8>,
    ) -> ClientConnection {
        let transport = QuicTransport::client(local_cid, remote_cid, initial_dcid, None).unwrap();
        ClientConnection::new(
            transport,
            crate::courierust_tls::quic::QuicClient::new(
                "localhost",
                vec![b"h3".to_vec()],
                false,
                crate::courierust_tls::RootStore::new(),
                0,
                TransportParameters::default(),
                vec![0x66; 8],
            ),
            "localhost".into(),
            H3Limits {
                max_header_list: 16 * 1024,
                max_body: 16 * 1024 * 1024,
            },
        )
        .unwrap()
    }

    /// Drive a raw `ClientConnection` until the queued request's reply
    /// arrives. `send_socket` is where outbound datagrams go; `sockets`
    /// are polled for inbound datagrams (the old path is kept drained so
    /// packets sent before a migration commits are not misread as loss).
    fn drive_raw_client(
        send_socket: &std::net::UdpSocket,
        sockets: &[&std::net::UdpSocket],
        conn: &mut ClientConnection,
        reply: &std::sync::mpsc::Receiver<Result<Response<Body>>>,
    ) -> Result<Response<Body>> {
        let mut datagram = [0u8; MAX_DATAGRAM];
        let deadline = Instant::now() + Duration::from_secs(8);
        loop {
            let _ = conn.on_tick(send_socket);
            if let Ok(res) = reply.try_recv() {
                return res;
            }
            if Instant::now() > deadline {
                return Err(protocol("test driver deadline exceeded"));
            }
            let mut received = false;
            for socket in sockets {
                loop {
                    match socket.recv_from(&mut datagram) {
                        Ok((n, source)) => {
                            if n > 0 {
                                received = true;
                                conn.on_datagram(socket, source, &mut datagram[..n])?;
                            }
                        }
                        Err(error)
                            if matches!(
                                error.kind(),
                                std::io::ErrorKind::WouldBlock
                                    | std::io::ErrorKind::TimedOut
                                    | std::io::ErrorKind::ConnectionReset
                            ) =>
                        {
                            break;
                        }
                        Err(error) => return Err(io_error(error.to_string())),
                    }
                }
            }
            if !received {
                std::thread::sleep(Duration::from_millis(2));
            }
        }
    }

    /// RFC 9000 §9: a NAT rebinding changes the client's source address
    /// while the connection state (CIDs, TLS, stream state) stays put. The
    /// server must validate the new path and keep serving the connection
    /// instead of dropping the packets from the new address.
    #[test]
    fn loopback_http3_survives_client_nat_rebinding() {
        let identity = crate::courierust_tls::testdata::server_identity();
        let tls = TlsSettings {
            identity,
            alpn: vec![b"h3".to_vec()],
            ..Default::default()
        };
        let handler: Arc<dyn Handler> = Arc::new(|request: Request<Body>| {
            let path = request.uri.as_str().to_string();
            Response::<Body>::with_status(StatusCode::OK).with_body(Body::from(path))
        });
        let config = ServerConfig {
            http3: true,
            tls: Some(tls),
            max_body: 1024 * 1024,
            ..ServerConfig::default()
        };
        let (addr, _server) = spawn_h3_server(handler, config);

        let options = ClientRequestOptions {
            roots: &crate::courierust_tls::testdata::root_store(),
            verify: true,
            now: crate::courierust_tls::testdata::NOW,
            max_header_list: 16 * 1024,
            max_body: 1024 * 1024,
            stats: None,
        };
        let (socket1, mut conn) = build_client_connection(
            addr,
            "localhost",
            &format!("localhost:{}", addr.port()),
            &options,
        )
        .unwrap();
        socket1.set_nonblocking(true).unwrap();

        // First request from the original source address.
        let (tx, rx) = std::sync::mpsc::channel();
        conn.queue_request(
            Request::<Body>::new(Method::GET, "/one"),
            tx,
            Instant::now() + Duration::from_secs(8),
        );
        let response = drive_raw_client(&socket1, &[&socket1], &mut conn, &rx).unwrap();
        assert_eq!(response.body.as_bytes(), Some(&b"/one"[..]));

        // NAT rebinding: the same connection now sends from a new source
        // port. The server validates the path; the request must still
        // complete.
        let socket2 = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        socket2.set_nonblocking(true).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        conn.queue_request(
            Request::<Body>::new(Method::GET, "/two"),
            tx,
            Instant::now() + Duration::from_secs(8),
        );
        let response = drive_raw_client(&socket2, &[&socket1, &socket2], &mut conn, &rx).unwrap();
        assert_eq!(response.body.as_bytes(), Some(&b"/two"[..]));

        // The migration must have committed: a request driven only on the
        // new socket is served directly (no old-path fallback). If the
        // server had kept `peer` on the old address, this response would
        // be lost and the test would time out.
        let (tx, rx) = std::sync::mpsc::channel();
        conn.queue_request(
            Request::<Body>::new(Method::GET, "/three"),
            tx,
            Instant::now() + Duration::from_secs(8),
        );
        let response = drive_raw_client(&socket2, &[&socket2], &mut conn, &rx).unwrap();
        assert_eq!(response.body.as_bytes(), Some(&b"/three"[..]));
    }

    #[test]
    fn loopback_http3_large_response_drains_congestion_queue() {
        let identity = crate::courierust_tls::testdata::server_identity();
        let tls = TlsSettings {
            identity,
            alpn: vec![b"h3".to_vec()],
            ..Default::default()
        };
        let body = vec![b'x'; 64 * 1024];
        let expected = body.clone();
        let handler: Arc<dyn Handler> = Arc::new(move |_request: Request<Body>| {
            Response::<Body>::with_status(StatusCode::OK).with_body(Body::from(body.clone()))
        });
        let config = ServerConfig {
            http3: true,
            tls: Some(tls),
            max_body: 128 * 1024,
            ..ServerConfig::default()
        };
        let (addr, _server) = spawn_h3_server(handler, config);
        let client = h3_client(128 * 1024, Duration::from_secs(10));
        let response = client
            .get(&format!("https://localhost:{}/large", addr.port()))
            .unwrap();
        assert_eq!(response.status, StatusCode::OK);
        assert_eq!(response.body.as_bytes(), Some(expected.as_slice()));
    }

    #[test]
    fn loopback_http3_large_request_body_is_fully_delivered() {
        let identity = crate::courierust_tls::testdata::server_identity();
        let tls = TlsSettings {
            identity,
            alpn: vec![b"h3".to_vec()],
            ..Default::default()
        };
        // The request body is far larger than the initial congestion
        // window (12 KB), so it must be delivered in ACK-paced chunks.
        // This guards against regressions where a full window used to
        // abort the request instead of deferring the remaining chunks.
        let expected_len = 64 * 1024;
        let handler: Arc<dyn Handler> = Arc::new(|request: Request<Body>| {
            let received = request.body.collect().unwrap_or_default();
            let reply = format!("len={}", received.len()).into_bytes();
            Response::<Body>::with_status(StatusCode::OK).with_body(Body::from(reply))
        });
        let config = ServerConfig {
            http3: true,
            tls: Some(tls),
            max_body: 128 * 1024,
            ..ServerConfig::default()
        };
        let (addr, _server) = spawn_h3_server(handler, config);
        let client = h3_client(128 * 1024, Duration::from_secs(15));
        let body = vec![b'p'; expected_len];
        let request = Request::<Body>::new(Method::POST, "/upload").with_body(Body::from(body));
        let response = client
            .execute(
                &format!("https://localhost:{}/upload", addr.port()),
                request,
            )
            .unwrap();
        assert_eq!(response.status, StatusCode::OK);
        let reply = response
            .body
            .as_bytes()
            .and_then(|bytes| std::str::from_utf8(bytes).ok());
        assert_eq!(reply, Some(format!("len={expected_len}").as_str()));
    }

    #[test]
    fn loopback_http3_round_trip_latency() {
        // A timing harness (not a correctness gate): reports the real
        // per-request cost of the pooled HTTP/3 client once the QUIC/TLS
        // handshake is amortized over the reused connection. Run with
        // `-- --nocapture`.
        let identity = crate::courierust_tls::testdata::server_identity();
        let tls = TlsSettings {
            identity,
            alpn: vec![b"h3".to_vec()],
            ..Default::default()
        };
        let handler: Arc<dyn Handler> = Arc::new(|_request: Request<Body>| {
            Response::<Body>::with_status(StatusCode::OK).with_body(Body::from("ok"))
        });
        let config = ServerConfig {
            http3: true,
            tls: Some(tls),
            max_body: 1024 * 1024,
            ..ServerConfig::default()
        };
        let (addr, _server) = spawn_h3_server(handler, config);

        let client = h3_client(1024 * 1024, Duration::from_secs(5));
        let url = format!("https://localhost:{}/bench", addr.port());
        // Warm-up: the first requests pay the QUIC handshake and open the
        // pooled connection.
        for _ in 0..2 {
            let _ = client.get(&url).unwrap();
        }
        let runs = 20;
        let mut samples = Vec::with_capacity(runs);
        let started = Instant::now();
        for _ in 0..runs {
            let t = Instant::now();
            let response = client.get(&url).unwrap();
            assert_eq!(response.body.as_bytes(), Some(&b"ok"[..]));
            samples.push(t.elapsed());
        }
        let total = started.elapsed();
        samples.sort_unstable();
        let median = samples[runs / 2].as_micros();
        let p99 = samples[(runs as f64 * 0.99) as usize - 1].as_micros();
        println!(
            "H3 pooled round trip: n={runs} total={:?} avg={}us median={median}us p99={p99}us",
            total,
            total.as_micros() / runs as u128
        );
    }

    /// RFC 9114 §4.1: response trailers are a HEADERS frame after DATA.
    /// Regression test for the server silently dropping `response.trailers`
    /// (the client already decoded them; the server never sent them).
    #[test]
    fn loopback_http3_response_trailers_round_trip() {
        let identity = crate::courierust_tls::testdata::server_identity();
        let tls = TlsSettings {
            identity,
            alpn: vec![b"h3".to_vec()],
            ..Default::default()
        };
        let handler: Arc<dyn Handler> = Arc::new(|_request: Request<Body>| {
            let mut trailers = HeaderMap::new();
            trailers.append(
                HeaderName::from_static("checksum"),
                HeaderValue::from_static("sha256:abc123"),
            );
            let mut response =
                Response::<Body>::with_status(StatusCode::OK).with_body(Body::from("trailered"));
            response.trailers = Some(trailers);
            response
        });
        let config = ServerConfig {
            http3: true,
            tls: Some(tls),
            max_body: 1024 * 1024,
            ..ServerConfig::default()
        };
        let (addr, _server) = spawn_h3_server(handler, config);

        let client = h3_client(1024 * 1024, Duration::from_secs(5));
        let response = client
            .get(&format!("https://localhost:{}/trailers", addr.port()))
            .unwrap();
        assert_eq!(response.status, StatusCode::OK);
        assert_eq!(response.body.as_bytes(), Some(&b"trailered"[..]));
        let trailers = response
            .trailers
            .expect("response trailers must be delivered");
        assert_eq!(
            trailers.get("checksum").map(|v| v.as_bytes()),
            Some(&b"sha256:abc123"[..])
        );
    }

    /// RFC 9114 §4.1.2: a malformed *request* is a stream error, not a
    /// connection error. The mapping lives where the message is assembled
    /// from its field section, so the stream layer can tell the two apart.
    #[test]
    fn malformed_request_is_a_stream_error() {
        let fields = vec![
            FieldLine {
                name: ":method".into(),
                value: b"POST".to_vec(),
                never_indexed: false,
            },
            FieldLine {
                name: ":scheme".into(),
                value: b"https".to_vec(),
                never_indexed: false,
            },
            FieldLine {
                name: ":path".into(),
                value: b"/bad".to_vec(),
                never_indexed: false,
            },
            FieldLine {
                name: "content-length".into(),
                value: b"5".to_vec(),
                never_indexed: false,
            },
        ];
        let error = request_from_fields(fields, b"hi".to_vec())
            .expect_err("a content-length that does not match the body is malformed");
        assert_eq!(
            error.h3_stream_code(),
            Some(H3_MESSAGE_ERROR),
            "got {error:?}"
        );
    }

    /// RFC 9114 §4.1.2 (client side): a malformed response aborts only its
    /// own stream. The caller is told, the stream state is released and the
    /// abort is queued for the socket — the connection is untouched, which
    /// is the whole point of a *stream* error.
    #[test]
    fn malformed_response_aborts_only_its_stream() {
        let mut conn = raw_client_connection(vec![0x11; 8], vec![0x22; 8], vec![0x33; 8]);
        let (reply, responses) = std::sync::mpsc::channel();
        conn.active.insert(
            0,
            ActiveRequest {
                wire: MessageWire::new(vec![0u8; 62], crate::Bytes::new(), None),
                offset: 0,
                reply,
                is_head: false,
                deadline: Instant::now() + Duration::from_secs(5),
                created: Instant::now(),
                sent_at: None,
                headers_at: None,
            },
        );

        // A response whose body does not match the content-length it
        // declares — well-formed frames, malformed message.
        let mut qpack = QpackConnection::new(QPACK_MAX_TABLE_CAPACITY, QPACK_BLOCKED_STREAMS);
        let block = qpack
            .encode(
                &[
                    (":status".to_string(), b"200".to_vec()),
                    ("content-length".to_string(), b"5".to_vec()),
                ],
                16 * 1024,
            )
            .unwrap();
        let mut wire = h3frame::Frame::Headers(block).to_bytes();
        wire.extend_from_slice(&h3frame::Frame::Data(b"hi".to_vec()).to_bytes());

        let result = conn.receive_stream(0, 0, &wire, true);
        assert!(
            result.is_ok(),
            "a malformed response must not be connection-fatal: {result:?}"
        );

        let error = responses
            .try_recv()
            .expect("the caller must be told")
            .expect_err("the malformed response must not be delivered");
        assert_eq!(
            error.h3_stream_code(),
            Some(H3_MESSAGE_ERROR),
            "got {error:?}"
        );
        assert!(
            !conn.active.contains_key(&0),
            "the aborted stream must be released"
        );
        assert_eq!(conn.buffered_bytes(), 0);
        assert_eq!(conn.pending_stream_signals.len(), 1);
        let signal = &conn.pending_stream_signals[0];
        assert_eq!(signal.stream_id, 0);
        assert_eq!(signal.code, H3_MESSAGE_ERROR);
        // None of the 64 buffered bytes reached the wire.
        assert_eq!(signal.reset_final_size, Some(0));
        assert!(signal.stop_sending);
        assert!(
            conn.waiting.is_empty(),
            "unrelated work must be unaffected by the abort"
        );
    }

    /// Drive `conn` for `duration`, discarding inbound datagrams, so a peer
    /// can act on what was just written before the test's next step.
    fn drain_for(socket: &std::net::UdpSocket, conn: &mut ClientConnection, duration: Duration) {
        let mut datagram = [0u8; MAX_DATAGRAM];
        let deadline = Instant::now() + duration;
        while Instant::now() < deadline {
            let _ = conn.on_tick(socket);
            loop {
                match socket.recv_from(&mut datagram) {
                    Ok((n, source)) if n > 0 => {
                        conn.on_datagram(socket, source, &mut datagram[..n])
                            .expect("the connection must stay healthy while draining");
                    }
                    _ => break,
                }
            }
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    /// RFC 9114 §4.1.2 end to end: a server that receives a malformed
    /// request resets that stream only. The handler never sees it and the
    /// next request on the *same* connection is served normally — a
    /// connection-level reaction would have closed the connection and
    /// failed both halves of this test.
    #[test]
    fn loopback_http3_malformed_request_keeps_the_connection() {
        let identity = crate::courierust_tls::testdata::server_identity();
        let tls = TlsSettings {
            identity,
            alpn: vec![b"h3".to_vec()],
            ..Default::default()
        };
        let served: Arc<std::sync::Mutex<Vec<String>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorded = served.clone();
        let handler: Arc<dyn Handler> = Arc::new(move |request: Request<Body>| {
            let path = request.uri.as_str().to_string();
            recorded.lock().unwrap().push(path.clone());
            Response::<Body>::with_status(StatusCode::OK).with_body(Body::from(path))
        });
        let config = ServerConfig {
            http3: true,
            tls: Some(tls),
            max_body: 1024 * 1024,
            ..ServerConfig::default()
        };
        let (addr, _server) = spawn_h3_server(handler, config);

        let options = ClientRequestOptions {
            roots: &crate::courierust_tls::testdata::root_store(),
            verify: true,
            now: crate::courierust_tls::testdata::NOW,
            max_header_list: 16 * 1024,
            max_body: 1024 * 1024,
            stats: None,
        };
        let (socket, mut conn) = build_client_connection(
            addr,
            "localhost",
            &format!("localhost:{}", addr.port()),
            &options,
        )
        .unwrap();
        socket.set_nonblocking(true).unwrap();

        // Warm up: handshake, control streams, peer SETTINGS.
        let (tx, rx) = std::sync::mpsc::channel();
        conn.queue_request(
            Request::<Body>::new(Method::GET, "/warmup"),
            tx,
            Instant::now() + Duration::from_secs(8),
        );
        let response = drive_raw_client(&socket, &[&socket], &mut conn, &rx).unwrap();
        assert_eq!(response.body.as_bytes(), Some(&b"/warmup"[..]));

        // Hand-write a malformed request — content-length 5, body 2 — on the
        // stream id the client would use next, then burn that id so the next
        // real request cannot collide with it.
        let stream_id = 4 * conn.next_stream_index;
        conn.next_stream_index += 1;
        let mut qpack = QpackConnection::new(QPACK_MAX_TABLE_CAPACITY, QPACK_BLOCKED_STREAMS);
        let block = qpack
            .encode(
                &[
                    (":method".to_string(), b"POST".to_vec()),
                    (":scheme".to_string(), b"https".to_vec()),
                    (
                        ":authority".to_string(),
                        format!("localhost:{}", addr.port()).into_bytes(),
                    ),
                    (":path".to_string(), b"/bad".to_vec()),
                    ("content-length".to_string(), b"5".to_vec()),
                ],
                16 * 1024,
            )
            .unwrap();
        let mut wire = h3frame::Frame::Headers(block).to_bytes();
        wire.extend_from_slice(&h3frame::Frame::Data(b"hi".to_vec()).to_bytes());
        conn.transport
            .send_stream_chunk(&socket, APPLICATION, stream_id, 0, &wire, true)
            .unwrap();
        drain_for(&socket, &mut conn, Duration::from_millis(250));

        // Still usable afterwards — on the same connection, a new stream.
        let (tx, rx) = std::sync::mpsc::channel();
        conn.queue_request(
            Request::<Body>::new(Method::GET, "/after"),
            tx,
            Instant::now() + Duration::from_secs(8),
        );
        let response = drive_raw_client(&socket, &[&socket], &mut conn, &rx)
            .expect("a malformed request must not cost the connection");
        assert_eq!(response.body.as_bytes(), Some(&b"/after"[..]));

        let served = served.lock().unwrap().clone();
        assert!(
            served.contains(&"/after".to_string()),
            "the connection must keep serving: {served:?}"
        );
        assert!(
            !served.contains(&"/bad".to_string()),
            "a malformed request must never reach the handler: {served:?}"
        );
    }
}

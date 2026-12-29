//! gRPC over the HTTP/2 stack.
//!
//! gRPC is HTTP/2 + length-prefixed binary messages + `grpc-status`
//! metadata. This module implements the framing and status handling on
//! top of [`crate::courierust_client::Client`] (h2) and [`crate::courierust_server::Server`],
//! with unary, server-streaming, client-streaming and bidi calls on both
//! the client and the server side.
//!
//! The crate ships a batteries-included, zero-dependency protobuf +
//! gRPC code-generation chain:
//!
//! * [`proto`] — a from-scratch protobuf wire-format codec (varints,
//!   fixed widths, length-delimited, packed repeated fields, ZigZag,
//!   bounded nesting) with no third-party crates.
//! * [`generated`] — build-time codegen: `build.rs` compiles every
//!   `proto/*.proto` file into type-safe, IDE-friendly Rust structs and
//!   wire codecs (implementing [`codec::EncodeMessage`] /
//!   [`codec::DecodeMessage`]) plus typed gRPC client stubs. The
//!   canonical `proto/helloworld.proto` is shipped and exposed as
//!   `generated::helloworld`. Add your own `.proto` files and they are
//!   generated automatically.
//!
//! Existing users can of course implement the codec traits themselves or
//! wrap an external codec (e.g. prost) — the traits are the seam.
//!
//! Capabilities:
//!
//! * **Call shapes** — unary, server-streaming, client-streaming, bidi.
//! * **Deadlines** — `grpc-timeout` is sent by the client and enforced
//!   server-side (a malformed value is `INVALID_ARGUMENT`, an expired
//!   deadline is `DEADLINE_EXCEEDED`).
//! * **Metadata & interceptors** — arbitrary metadata plus a
//!   [`Interceptor`] hook on the client.
//! * **Load balancing** — `dns:///` targets round-robin over resolved
//!   addresses.
//! * **Health** — `grpc.health.v1.Health` with `Check` (unary) and
//!   `Watch` (server-streaming).
//! * [`reflection::ReflectionService`] supports v1alpha service listing
//!   and descriptor lookup by filename or symbol.
//! * **Message size** — the maximum accepted gRPC message size is
//!   configurable and enforced on both ends:
//!   [`DEFAULT_MAX_MESSAGE_SIZE`] (4 MiB, the gRPC default) via
//!   [`GrpcClientConfig::max_message_size`] and
//!   [`GrpcServer::max_message_size`]. Messages larger than the limit
//!   are rejected with an overflow error rather than buffered.
//! * **Compression** — `gzip` and `identity` message compression with
//!   full negotiation (gRPC A6): the client can compress requests via
//!   [`GrpcClientConfig::compress`]; the server compresses responses
//!   when the client's `grpc-accept-encoding` includes `gzip`. The gzip
//!   codec is implemented from scratch (`compress` module) — decompression
//!   handles any standard producer's DEFLATE (stored/fixed/dynamic),
//!   and the decompressed size is bounded by `max_message_size` on both
//!   ends, so a compressed bomb cannot bypass the size limit.
//!
//! Honest scope: the 4 MiB default is a hard per-message ceiling — set
//! it explicitly (see above) for larger payloads.

pub mod codec;
pub mod compress;
pub mod generated;
pub mod health;
pub mod proto;
pub mod reflection;
pub mod status;

use crate::courierust_body::Body;
use crate::courierust_bytes::Bytes;
use crate::courierust_client::Client;
use crate::courierust_error::{Error, Result};
use crate::courierust_h2::priority::Priority;
use crate::courierust_http::header::{HeaderMap, HeaderName, HeaderValue};
use crate::courierust_http::method::Method;
use crate::courierust_http::request::Request;
use crate::courierust_http::response::Response;
use crate::courierust_http::uri::PathAndQuery;
use crate::courierust_server::{Handler, Server, ServerConfig};
use std::net::ToSocketAddrs;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Content type marker for gRPC requests/responses.
pub const CONTENT_TYPE: &str = "application/grpc";
/// The `te` header value gRPC requires.
pub const TE_VALUE: &str = "trailers";
/// Default maximum gRPC message size (4 MiB, the gRPC default).
pub const DEFAULT_MAX_MESSAGE_SIZE: usize = 4 * 1024 * 1024;

// ---------------------------------------------------------------------
// Deadline / interceptor helpers
// ---------------------------------------------------------------------

/// Format a duration as a `grpc-timeout` value (gRPC A6: `1H`, `1M`,
/// `1S`, `100m`, `100u`, `100n`). The coarsest unit with an integer
/// count is used when exact. Otherwise, round up at the finest unit that
/// fits the eight-digit wire limit. Durations beyond that limit saturate
/// at `99999999H`.
pub fn grpc_timeout(d: Duration) -> String {
    if d.is_zero() {
        return "1n".to_string();
    }
    let nanos = d.as_nanos();
    const UNITS: [(u128, char); 6] = [
        (3_600_000_000_000, 'H'),
        (60_000_000_000, 'M'),
        (1_000_000_000, 'S'),
        (1_000_000, 'm'),
        (1_000, 'u'),
        (1, 'n'),
    ];
    for (scale, unit) in UNITS {
        if nanos % scale == 0 && nanos / scale <= 99_999_999 {
            return format!("{}{unit}", nanos / scale);
        }
    }
    for (scale, unit) in UNITS.into_iter().rev() {
        let count = nanos.div_ceil(scale);
        if count <= 99_999_999 {
            return format!("{count}{unit}");
        }
    }
    "99999999H".to_string()
}

/// A request interceptor: a hook that can inspect / mutate outgoing
/// metadata before a call is issued (auth tokens, tracing headers, ...).
pub trait Interceptor: Send + Sync + 'static {
    /// Called before issuing a call. `method` is `package.Service/Method`;
    /// `headers` may be mutated freely.
    fn intercept(&self, method: &str, headers: &mut HeaderMap);
}

impl<F> Interceptor for F
where
    F: Fn(&str, &mut HeaderMap) + Send + Sync + 'static,
{
    fn intercept(&self, method: &str, headers: &mut HeaderMap) {
        self(method, headers)
    }
}

// ---------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------

/// gRPC client configuration.
pub struct GrpcClientConfig {
    /// Base URL: `http://host:port`, `https://host:port`, or
    /// `dns:///host:port` (round-robin across all resolved addresses).
    pub base: String,
    /// Maximum accepted gRPC message size (framing rejects larger).
    pub max_message_size: usize,
    /// Optional request interceptor applied to every call.
    pub interceptor: Option<Arc<dyn Interceptor>>,
    /// Optional default `grpc-timeout` applied to every call.
    pub timeout: Option<Duration>,
    /// When true, request messages are gzip-compressed and
    /// `grpc-encoding: gzip` is negotiated (server-side decompression is
    /// always accepted via `grpc-accept-encoding: gzip, identity`).
    pub compress: bool,
    /// The HTTP/2 client to drive the transport (set this to provide TLS
    /// settings for `https://` targets).
    pub http_client: Client,
}

/// gRPC client.
#[derive(Clone)]
pub struct GrpcClient {
    /// The underlying HTTP/2 client.
    pub client: Client,
    /// Base URL (scheme://host:port) used when not round-robining.
    base: String,
    /// Resolved round-robin endpoints (for `dns:///` targets).
    addrs: Arc<Vec<String>>,
    /// Round-robin cursor.
    cursor: Arc<AtomicUsize>,
    /// Maximum accepted gRPC message size.
    max_message_size: usize,
    /// Whether request messages are gzip-compressed.
    compress: bool,
    /// Optional request interceptor.
    interceptor: Option<Arc<dyn Interceptor>>,
    /// Optional default grpc-timeout.
    timeout: Option<Duration>,
}

impl GrpcClient {
    /// Connect to a gRPC endpoint (h2c prior knowledge).
    pub fn new(base: &str) -> Result<Self> {
        Self::with_config(GrpcClientConfig {
            base: base.to_string(),
            max_message_size: DEFAULT_MAX_MESSAGE_SIZE,
            interceptor: None,
            timeout: None,
            compress: false,
            http_client: Client::with_config(crate::courierust_client::ClientConfig {
                http2: true,
                user_agent: None,
                ..Default::default()
            }),
        })
    }

    /// Connect with a custom HTTP/2 client (e.g. one with TLS settings
    /// for `https://` targets).
    pub fn new_with_client(base: &str, client: Client) -> Result<Self> {
        Self::with_config(GrpcClientConfig {
            base: base.to_string(),
            max_message_size: DEFAULT_MAX_MESSAGE_SIZE,
            interceptor: None,
            timeout: None,
            compress: false,
            http_client: client,
        })
    }

    /// Build a client from a full configuration.
    pub fn with_config(config: GrpcClientConfig) -> Result<Self> {
        let base = config.base.trim_end_matches('/').to_string();
        let (base, addrs) = if let Some(a) = resolve_dns(&base)? {
            (String::new(), Arc::new(a))
        } else {
            (base, Arc::new(Vec::new()))
        };
        Ok(Self {
            client: config.http_client,
            base,
            addrs,
            cursor: Arc::new(AtomicUsize::new(0)),
            max_message_size: config.max_message_size,
            compress: config.compress,
            interceptor: config.interceptor,
            timeout: config.timeout,
        })
    }

    /// The configured maximum message size.
    pub fn max_message_size(&self) -> usize {
        self.max_message_size
    }

    /// The effective base URL for the next call (round-robins over
    /// resolved addresses for `dns:///` targets).
    fn effective_base(&self) -> String {
        if self.addrs.is_empty() {
            self.base.clone()
        } else {
            let i = self.cursor.fetch_add(1, Ordering::Relaxed) % self.addrs.len();
            format!("http://{}", self.addrs[i])
        }
    }

    /// Perform a unary call with raw bytes. `method` is
    /// `package.Service/Method`.
    pub fn call(&self, method: &str, req: Bytes) -> Result<Bytes> {
        let mut stream = self.call_with_metadata(method, req, &HeaderMap::new())?;
        stream.single_message()
    }

    /// Perform a unary call with a typed codec.
    pub fn call_unary<Req: codec::EncodeMessage, Resp: codec::DecodeMessage>(
        &self,
        method: &str,
        req: &Req,
    ) -> Result<Resp> {
        let body = req.encode_message()?;
        let resp = self.call(method, Bytes::from(body))?;
        Resp::decode_message(&resp)
    }

    /// Perform a unary call with custom metadata.
    pub fn call_with_metadata(
        &self,
        method: &str,
        req: Bytes,
        metadata: &HeaderMap,
    ) -> Result<MessageStream> {
        let msg = frame_outbound(req, self.compress, self.max_message_size)?;
        let request = self.build_request(method, metadata, Body::Bytes(Bytes::from(msg)))?;
        let url = crate::courierust_http::uri::Url::parse(&format!(
            "{}{}",
            self.effective_base(),
            method
        ))?;
        let resp = self
            .client
            .execute_h2_raw(&url, request, Priority::default())?;
        MessageStream::new(resp, self.max_message_size)
    }

    /// Start a server-streaming call (one request, many responses).
    pub fn call_stream(&self, method: &str, req: Bytes) -> Result<MessageStream> {
        self.call_with_metadata(method, req, &HeaderMap::new())
    }

    /// Client-streaming call: send many request messages, receive one
    /// response. `reqs` yields the raw request messages; the call ends
    /// when the channel closes.
    pub fn client_stream(
        &self,
        method: &str,
        reqs: std::sync::mpsc::Receiver<Result<Bytes>>,
    ) -> Result<Bytes> {
        let mut stream = self.bidi_stream(method, reqs)?;
        stream.single_message()
    }

    /// Bidi streaming call: send many request messages, receive a stream
    /// of responses.
    pub fn bidi_stream(
        &self,
        method: &str,
        reqs: std::sync::mpsc::Receiver<Result<Bytes>>,
    ) -> Result<MessageStream> {
        // Frame each raw message and stream the frames as the request
        // body (h2 DATA frames, so the peer receives them incrementally).
        let body = frame_stream(
            reqs,
            self.max_message_size,
            self.compress,
            self.client.config().max_body,
        )?;
        let request = self.build_request(method, &HeaderMap::new(), body)?;
        let url = crate::courierust_http::uri::Url::parse(&format!(
            "{}{}",
            self.effective_base(),
            method
        ))?;
        let resp = self
            .client
            .execute_h2_stream(&url, request, Priority::default())?;
        MessageStream::new(resp, self.max_message_size)
    }

    /// Build a gRPC request with standard headers + metadata + timeout,
    /// applying the interceptor.
    fn build_request(
        &self,
        method: &str,
        metadata: &HeaderMap,
        body: Body,
    ) -> Result<Request<Body>> {
        let uri = PathAndQuery::from_bytes(method.as_bytes())?;
        let mut request = Request::new(Method::POST, uri);
        request.headers.insert(
            HeaderName::from_lowercase("content-type"),
            HeaderValue::from_static(CONTENT_TYPE),
        );
        request.headers.insert(
            HeaderName::from_lowercase("te"),
            HeaderValue::from_static(TE_VALUE),
        );
        request.headers.insert(
            HeaderName::from_lowercase("grpc-encoding"),
            if self.compress {
                HeaderValue::from_static("gzip")
            } else {
                HeaderValue::from_static("identity")
            },
        );
        request.headers.insert(
            HeaderName::from_lowercase("grpc-accept-encoding"),
            HeaderValue::from_static("gzip, identity"),
        );
        if let Some(t) = self.timeout {
            let v = grpc_timeout(t);
            request.headers.insert(
                HeaderName::from_lowercase("grpc-timeout"),
                HeaderValue::from_bytes(v.as_bytes())?,
            );
        }
        for (n, v) in metadata.iter() {
            request.headers.append(n.clone(), v.clone());
        }
        if let Some(interceptor) = &self.interceptor {
            interceptor.intercept(method, &mut request.headers);
        }
        request.body = body;
        Ok(request)
    }
}

/// Resolve a `dns:///host:port` target into concrete addresses.
/// Returns `Ok(None)` for non-dns schemes.
fn resolve_dns(base: &str) -> Result<Option<Vec<String>>> {
    let rest = base
        .strip_prefix("dns:///")
        .or_else(|| base.strip_prefix("dns://"))
        .map(|s| s.trim_start_matches('/'));
    let Some(rest) = rest else {
        return Ok(None);
    };
    let (host, port) = match rest.rsplit_once(':') {
        Some((h, p)) => (
            h.to_string(),
            p.parse::<u16>()
                .map_err(|_| Error::grpc(status::INVALID_ARGUMENT, "invalid dns:/// port"))?,
        ),
        None => (rest.to_string(), 80u16),
    };
    let mut seen = std::collections::HashSet::new();
    let mut addrs = Vec::new();
    for a in (host.as_str(), port)
        .to_socket_addrs()
        .map_err(|e| Error::grpc(status::UNAVAILABLE, format!("dns resolve: {e}")))?
    {
        if seen.insert(a) {
            addrs.push(a.to_string());
        }
    }
    if addrs.is_empty() {
        return Err(Error::grpc(
            status::UNAVAILABLE,
            format!("no addresses for {rest}"),
        ));
    }
    Ok(Some(addrs))
}

// ---------------------------------------------------------------------
// Response stream
// ---------------------------------------------------------------------

/// A stream of decoded gRPC messages (raw payloads, compressed flag
/// stripped).
pub struct MessageStream {
    /// The (possibly still streaming) response body.
    body: Body,
    /// Unconsumed suffix of the most recent HTTP/2 DATA chunk.
    pending: Bytes,
    /// A framing or transport error leaves no safe next message boundary.
    failed: bool,
    /// grpc-status extracted from trailers (fallback: headers).
    trailers: Arc<Mutex<Option<HeaderMap>>>,
    /// The response head headers (fallback for grpc-status).
    head_headers: HeaderMap,
    /// Maximum accepted message size.
    max_message_size: usize,
}

impl MessageStream {
    /// Unary results are successful only after the final status arrives.
    fn single_message(&mut self) -> Result<Bytes> {
        let message = self
            .next_message()?
            .ok_or_else(|| Error::grpc(status::INTERNAL, "missing unary response message"))?;
        if self.next_message()?.is_some() {
            return Err(Error::grpc(
                status::INTERNAL,
                "multiple unary response messages",
            ));
        }
        Ok(message)
    }

    fn new(
        resp: crate::courierust_client::h2::H2Response,
        max_message_size: usize,
    ) -> Result<Self> {
        // Verify the content type.
        let ct = resp
            .head
            .headers
            .get("content-type")
            .map(|v| v.to_str().unwrap_or(""))
            .unwrap_or("");
        if !ct.starts_with(CONTENT_TYPE) {
            return Err(Error::grpc(
                status::INTERNAL,
                format!("unexpected content-type: {ct}"),
            ));
        }
        Ok(Self {
            body: resp.body,
            pending: Bytes::new(),
            failed: false,
            trailers: resp.trailers,
            head_headers: resp.head.headers,
            max_message_size,
        })
    }

    /// Response headers (initial metadata) sent by the peer.
    pub fn response_headers(&self) -> &HeaderMap {
        &self.head_headers
    }

    /// Response trailers (populated once the body ends).
    pub fn trailers(&self) -> Option<HeaderMap> {
        crate::lock(&self.trailers).clone()
    }

    /// Pull the next raw message payload, blocking until it is available
    /// (or the stream ends). Returns `None` when the stream is exhausted
    /// and `grpc-status` is verified.
    pub fn next_message(&mut self) -> Result<Option<Bytes>> {
        if self.failed {
            return Err(Error::protocol("gRPC response stream already failed"));
        }
        let next = self.read_message();
        if next.is_err() {
            self.failed = true;
            self.body = Body::Empty;
            self.pending = Bytes::new();
        }
        next
    }

    fn read_message(&mut self) -> Result<Option<Bytes>> {
        if !self.fill()? {
            self.finish()?;
            return Ok(None);
        }
        let mut header = [0; 5];
        self.read_exact(&mut header)?;
        let (compressed, len) = read_frame_header(&header, self.max_message_size)?;
        let payload = self.read_payload(len)?;
        if compressed {
            return compress::gunzip(&payload, self.max_message_size).map(|v| Some(Bytes::from(v)));
        }
        Ok(Some(payload))
    }

    fn fill(&mut self) -> Result<bool> {
        while self.pending.is_empty() {
            let next = match &mut self.body {
                Body::Channel(rx) => rx.recv(),
                Body::Stream(stream) => stream.recv(),
                Body::Empty => return Ok(false),
                Body::Bytes(bytes) => {
                    self.pending = core::mem::take(bytes);
                    self.body = Body::Empty;
                    continue;
                }
            };
            let Ok(chunk) = next else {
                self.body = Body::Empty;
                return Ok(false);
            };
            self.pending = chunk?;
        }
        Ok(true)
    }

    fn read_exact(&mut self, mut dst: &mut [u8]) -> Result<()> {
        while !dst.is_empty() {
            if !self.fill()? {
                return Err(Error::protocol("truncated gRPC message"));
            }
            let n = dst.len().min(self.pending.len());
            dst[..n].copy_from_slice(&self.pending[..n]);
            self.pending = self.pending.slice_from(n);
            dst = &mut dst[n..];
        }
        Ok(())
    }

    fn read_payload(&mut self, len: usize) -> Result<Bytes> {
        if len == 0 {
            return Ok(Bytes::new());
        }
        if !self.fill()? {
            return Err(Error::protocol("truncated gRPC message"));
        }
        if self.pending.len() >= len {
            return Ok(self.pending.split_to(len));
        }
        // Bound speculative capacity by actual data received. A peer sending
        // only a length cannot force an allocation of max_message_size.
        // Allow up to four more chunks (one default H2 window), capped
        // independently of the peer's frame size.
        let ahead = self.pending.len().saturating_mul(4).min(64 * 1024);
        let capacity = len.min(self.pending.len().saturating_add(ahead));
        let mut data = Vec::with_capacity(capacity);
        while data.len() < len {
            if !self.fill()? {
                return Err(Error::protocol("truncated gRPC message"));
            }
            let n = self.pending.len().min(len - data.len());
            data.extend_from_slice(&self.pending[..n]);
            self.pending = self.pending.slice_from(n);
        }
        Ok(Bytes::from(data))
    }

    fn finish(&self) -> Result<()> {
        let trailers = crate::lock(&self.trailers);
        let code = trailers
            .as_ref()
            .and_then(|t| t.get("grpc-status"))
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u32>().ok())
            .or_else(|| {
                self.head_headers
                    .get("grpc-status")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.parse::<u32>().ok())
            });
        let Some(code) = code else {
            return Err(Error::grpc(
                status::UNKNOWN,
                "stream ended without a grpc-status",
            ));
        };
        if code != status::OK {
            let msg = trailers
                .as_ref()
                .and_then(|t| t.get("grpc-message"))
                .or_else(|| self.head_headers.get("grpc-message"))
                .map(|v| percent_decode(v.to_str().unwrap_or("")))
                .unwrap_or_default();
            return Err(Error::grpc(code, msg));
        }
        Ok(())
    }
}

/// Read the 5-byte gRPC frame header.
fn read_frame_header(buf: &[u8], max: usize) -> Result<(bool, usize)> {
    if buf.len() < 5 {
        return Err(Error::protocol("truncated gRPC frame header"));
    }
    // `Compressed-Flag` is 0 or 1; the spec makes anything else a protocol
    // error, and "2 means compressed" is exactly the kind of guess a
    // stricter peer would not make.
    let compressed = match buf[0] {
        0 => false,
        1 => true,
        _ => return Err(Error::protocol("invalid gRPC compressed flag")),
    };
    let len = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]) as usize;
    if len > max {
        return Err(Error::overflow("gRPC message too large"));
    }
    Ok((compressed, len))
}

/// Wrap a payload in a gRPC frame (uncompressed).
pub fn frame_message(payload: &[u8], compressed: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 5);
    append_frame(&mut out, payload, compressed);
    out
}

fn append_frame(out: &mut Vec<u8>, payload: &[u8], compressed: bool) {
    out.push(u8::from(compressed));
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
}

/// Frame a raw outbound message, gzip-compressing it first when
/// requested. Enforces the message-size cap on the *uncompressed* size
/// (compression must not be used to smuggle oversized messages).
fn frame_outbound(msg: Bytes, compress: bool, max_message_size: usize) -> Result<Vec<u8>> {
    if msg.len() > max_message_size.min(u32::MAX as usize) {
        return Err(Error::overflow("gRPC message too large"));
    }
    if compress {
        let gz = compress::gzip(&msg);
        Ok(frame_message(&gz, true))
    } else {
        Ok(frame_message(&msg, false))
    }
}

/// Wrap a stream of raw messages into a stream of gRPC frames.
fn frame_stream(
    raw: std::sync::mpsc::Receiver<Result<Bytes>>,
    max_message_size: usize,
    compress: bool,
    max_buffered: usize,
) -> Result<Body> {
    use std::sync::mpsc::TryRecvError;

    const PREFETCH_BYTES: usize = 16 * 1024;
    const PREFETCH_MESSAGES: usize = 32;
    let limit = max_buffered.min(PREFETCH_BYTES);
    let mut prefix = Vec::new();
    let mut next = None;

    // A finite burst already queued by the caller can ride in the normal
    // H2 request. Keep a small bound and never wait for a live producer.
    if !compress {
        for _ in 0..PREFETCH_MESSAGES {
            match raw.try_recv() {
                Ok(Ok(msg))
                    if msg.len() <= max_message_size
                        && msg.len().saturating_add(5) <= limit - prefix.len() =>
                {
                    append_frame(&mut prefix, &msg, false);
                }
                Ok(message) => {
                    next = Some(message);
                    break;
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => return Ok(Body::from(prefix)),
            }
        }
    }
    let (tx, body) = crate::courierust_body::channel();
    if !prefix.is_empty() {
        tx.send(Bytes::from(prefix))?;
    }
    std::thread::Builder::new()
        .name("courierust-grpc-frame".into())
        .spawn(move || {
            while let Ok(msg) = next.take().map_or_else(|| raw.recv(), Ok) {
                let frame = msg.and_then(|m| frame_outbound(m, compress, max_message_size));
                let failed = frame.is_err();
                if tx.send_result(frame.map(Bytes::from)).is_err() || failed {
                    break;
                }
            }
        })
        .map_err(|e| Error::io(e.to_string()))?;
    Ok(body)
}

/// Simple percent-decoding for grpc-message (gRPC encodes non-ASCII as
/// percent-escaped UTF-8).
pub fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            let hex = &b[i + 1..i + 3];
            if let Ok(Ok(v)) = std::str::from_utf8(hex).map(|h| u8::from_str_radix(h, 16)) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

// ---------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------

/// A unary gRPC service handler.
pub trait Service: Send + Sync + 'static {
    /// Serve one unary call. `method` is `package.Service/Method`.
    fn call(&self, method: &str, req: Bytes) -> Result<Bytes>;
}

impl<F> Service for F
where
    F: Fn(&str, Bytes) -> Result<Bytes> + Send + Sync + 'static,
{
    fn call(&self, method: &str, req: Bytes) -> Result<Bytes> {
        self(method, req)
    }
}

/// A streaming gRPC service handler (server-streaming, client-streaming
/// and bidi calls).
pub trait StreamingService: Send + Sync + 'static {
    /// Serve one call. `method` is `package.Service/Method`; `reqs`
    /// yields the decoded request messages (one for unary /
    /// server-streaming calls); send zero or more response messages to
    /// `tx`. Return `Ok(())` for `grpc-status OK`, or an error with a
    /// gRPC code for a non-OK status.
    fn serve(
        &self,
        method: &str,
        reqs: &mut dyn Iterator<Item = Result<Bytes>>,
        tx: &crate::courierust_body::BodySender,
    ) -> Result<()>;
}

impl<F> StreamingService for F
where
    F: Fn(
            &str,
            &mut dyn Iterator<Item = Result<Bytes>>,
            &crate::courierust_body::BodySender,
        ) -> Result<()>
        + Send
        + Sync
        + 'static,
{
    fn serve(
        &self,
        method: &str,
        reqs: &mut dyn Iterator<Item = Result<Bytes>>,
        tx: &crate::courierust_body::BodySender,
    ) -> Result<()> {
        self(method, reqs, tx)
    }
}

/// A gRPC server built on the HTTP server.
pub struct GrpcServer {
    server: Server,
    service: Arc<dyn StreamingService>,
    max_message_size: usize,
}

impl GrpcServer {
    /// Bind a gRPC server with a unary service.
    pub fn bind(
        addr: impl std::net::ToSocketAddrs,
        service: impl Service,
    ) -> std::io::Result<Self> {
        Self::bind_streaming(addr, UnaryAdapter(Arc::new(service)))
    }

    /// Bind a gRPC server with a streaming service.
    pub fn bind_streaming(
        addr: impl std::net::ToSocketAddrs,
        service: impl StreamingService,
    ) -> std::io::Result<Self> {
        Self::bind_streaming_with_config(addr, service, ServerConfig::default())
    }

    /// Bind a gRPC server with a streaming service over a custom HTTP
    /// server configuration (worker-pool size, timeouts, TLS, ...).
    pub fn bind_streaming_with_config(
        addr: impl std::net::ToSocketAddrs,
        service: impl StreamingService,
        http_cfg: ServerConfig,
    ) -> std::io::Result<Self> {
        let cfg = ServerConfig {
            http2: true,
            ..http_cfg
        };
        let server = Server::bind_with_config(addr, cfg)?;
        Ok(Self {
            server,
            service: Arc::new(service),
            max_message_size: DEFAULT_MAX_MESSAGE_SIZE,
        })
    }

    /// The bound address.
    pub fn local_addr(&self) -> std::io::Result<std::net::SocketAddr> {
        self.server.local_addr()
    }

    /// Set the maximum accepted gRPC message size.
    pub fn max_message_size(mut self, n: usize) -> Self {
        self.max_message_size = n.max(1);
        self
    }

    /// Serve forever (blocking).
    pub fn serve(self) -> std::io::Result<()> {
        let service = self.service;
        let server = self.server;
        let max = self.max_message_size;
        server.serve_with_config(GrpcHandler {
            service,
            max_message_size: max,
        })
    }

    /// Serve in the background.
    pub fn serve_background(self) -> std::io::Result<crate::courierust_server::ServerHandle> {
        let service = self.service;
        let server = self.server;
        let max = self.max_message_size;
        server.serve_background(GrpcHandler {
            service,
            max_message_size: max,
        })
    }
}

/// Adapt a unary service to the streaming dispatch (used by
/// [`GrpcServer::bind`]).
pub fn unary(service: impl Service) -> impl StreamingService {
    UnaryAdapter(Arc::new(service))
}

/// Adapt a unary service to the streaming dispatch.
struct UnaryAdapter(Arc<dyn Service>);

impl StreamingService for UnaryAdapter {
    fn serve(
        &self,
        method: &str,
        reqs: &mut dyn Iterator<Item = Result<Bytes>>,
        tx: &crate::courierust_body::BodySender,
    ) -> Result<()> {
        let req = reqs.next().transpose()?.unwrap_or_default();
        let resp = self.0.call(method, req)?;
        // Raw message; the handler's framing thread adds the gRPC frame.
        tx.send(resp)?;
        Ok(())
    }
}

/// Decode buffered requests. Identity messages share the collected body;
/// compressed messages own their decompressed storage. Retaining an identity
/// message also retains the body allocation until its last slice is dropped.
fn decode_messages(raw: &Bytes, max: usize) -> Result<Vec<Result<Bytes>>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < raw.len() {
        let (compressed, len) = read_frame_header(&raw[pos..], max)?;
        let start = pos + 5;
        if len > raw.len() - start {
            return Err(Error::protocol("truncated gRPC request message"));
        }
        let payload = &raw[start..start + len];
        if compressed {
            let plain = compress::gunzip(payload, max)?;
            out.push(Ok(Bytes::from(plain)));
        } else {
            out.push(Ok(raw.slice(start..start + len)));
        }
        pos = start + len;
    }
    Ok(out)
}

struct GrpcHandler {
    service: Arc<dyn StreamingService>,
    max_message_size: usize,
}

/// A parsed gRPC call deadline (`grpc-timeout`, gRPC A6). `None` means no
/// deadline was set by the client.
struct Deadline(Option<std::time::Instant>);

impl Deadline {
    /// Parse the `grpc-timeout` header. A malformed value is
    /// `INVALID_ARGUMENT`; a value of `0` units is treated as an
    /// already-expired deadline.
    fn parse(headers: &HeaderMap) -> Result<Self> {
        let Some(v) = headers.get("grpc-timeout") else {
            return Ok(Self(None));
        };
        let s = v
            .to_str()
            .map_err(|_| Error::grpc(status::INVALID_ARGUMENT, "malformed grpc-timeout value"))?;
        if s.len() < 2 || !s.is_ascii() {
            return Err(Error::grpc(
                status::INVALID_ARGUMENT,
                "grpc-timeout must be a value plus a unit",
            ));
        }
        let (num, unit) = s.split_at(s.len() - 1);
        if num.len() > 8 || !num.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(Error::grpc(
                status::INVALID_ARGUMENT,
                "grpc-timeout requires 1-8 digits",
            ));
        }
        let n: u64 = num
            .parse()
            .map_err(|_| Error::grpc(status::INVALID_ARGUMENT, "bad grpc-timeout value"))?;
        if n > 99_999_999 {
            return Err(Error::grpc(
                status::INVALID_ARGUMENT,
                "grpc-timeout value too large",
            ));
        }
        let dur = match unit {
            "H" => Duration::from_secs(n * 3600),
            "M" => Duration::from_secs(n.saturating_mul(60)),
            "S" => Duration::from_secs(n),
            "m" => Duration::from_millis(n),
            "u" => Duration::from_micros(n),
            "n" => Duration::from_nanos(n),
            _ => {
                return Err(Error::grpc(
                    status::INVALID_ARGUMENT,
                    "bad grpc-timeout unit",
                ));
            }
        };
        let deadline = std::time::Instant::now().checked_add(dur).ok_or_else(|| {
            Error::grpc(
                status::INVALID_ARGUMENT,
                "grpc-timeout exceeds the clock range",
            )
        })?;
        Ok(Self(Some(deadline)))
    }

    /// Whether the deadline has already passed.
    fn expired(&self) -> bool {
        match self.0 {
            Some(d) => std::time::Instant::now() >= d,
            None => false,
        }
    }
}

/// A request-message iterator that yields `DEADLINE_EXCEEDED` once the
/// call deadline has passed (enforced between message polls, so
/// client-streaming / bidi loops observe it naturally).
struct DeadlineIter<'a, I> {
    inner: I,
    deadline: &'a Deadline,
}

impl<'a, I: Iterator<Item = Result<Bytes>>> Iterator for DeadlineIter<'a, I> {
    type Item = Result<Bytes>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.deadline.expired() {
            return Some(Err(Error::grpc(
                status::DEADLINE_EXCEEDED,
                "deadline exceeded",
            )));
        }
        self.inner.next()
    }
}

impl Handler for GrpcHandler {
    fn handle(&self, req: Request<Body>) -> Response<Body> {
        let method = req.uri.as_str().to_string();
        let is_grpc = req
            .headers
            .get("content-type")
            .map(|v| v.to_str().unwrap_or("").starts_with(CONTENT_TYPE))
            .unwrap_or(false);
        if !is_grpc {
            let mut resp = Response::<Body>::with_status(415.into());
            resp.headers.insert(
                HeaderName::from_lowercase("content-type"),
                HeaderValue::from_static("text/plain"),
            );
            resp.body = Body::Bytes(Bytes::from_static(b"content-type must be application/grpc"));
            return resp;
        }

        let deadline = match Deadline::parse(&req.headers) {
            Ok(d) => d,
            Err(e) => {
                return grpc_error_response(
                    e.grpc_code().unwrap_or(status::INTERNAL),
                    &e.to_string(),
                );
            }
        };
        if deadline.expired() {
            return grpc_error_response(status::DEADLINE_EXCEEDED, "deadline exceeded");
        }

        let accept_gzip = req
            .headers
            .get("grpc-accept-encoding")
            .map(|v| v.to_str().unwrap_or(""))
            .map(|v| {
                v.to_ascii_lowercase()
                    .split(',')
                    .any(|c| c.trim() == "gzip")
            })
            .unwrap_or(false);

        let raw = match req.body.collect() {
            Ok(b) => b,
            Err(e) => return grpc_error_response(status::INTERNAL, &e.to_string()),
        };
        let messages = match decode_messages(&raw, self.max_message_size) {
            Ok(m) => m,
            Err(e) => {
                return grpc_error_response(
                    e.grpc_code().unwrap_or(status::INTERNAL),
                    &e.to_string(),
                )
            }
        };

        let (msg_tx, msg_rx) = std::sync::mpsc::channel();
        let msg_sender = crate::courierust_body::BodySender::from_sender(msg_tx);
        let cancel = msg_sender.cancel_flag();
        let (body_tx, body) = crate::courierust_body::channel();
        let max = self.max_message_size;
        let (started_tx, started_rx) = std::sync::mpsc::channel::<()>();
        let result = Arc::new(Mutex::new(None));
        let framing_result = result.clone();
        let service_result = result.clone();
        let deadline_instant = deadline.0;

        let started_tx2 = started_tx.clone();
        let cancel_framing = cancel.clone();
        let framing_thread = std::thread::Builder::new()
            .name("courierust-grpc-frame".into())
            .spawn(move || {
                let mut first = true;
                let mut terminal_error = None;
                loop {
                    if deadline_instant.is_some_and(|end| std::time::Instant::now() >= end) {
                        terminal_error =
                            Some((status::DEADLINE_EXCEEDED, "deadline exceeded".to_string()));
                        cancel_framing.store(true, std::sync::atomic::Ordering::Release);
                        break;
                    }
                    let poll_interval = std::time::Duration::from_millis(50);
                    let wait = deadline_instant.map_or(poll_interval, |end| {
                        end.saturating_duration_since(std::time::Instant::now())
                            .min(poll_interval)
                    });
                    let m = match msg_rx.recv_timeout(wait) {
                        Ok(m) => m,
                        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                            if cancel_framing.load(std::sync::atomic::Ordering::Acquire) {
                                break;
                            }
                            continue;
                        }
                        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                    };
                    if first {
                        let _ = started_tx2.send(());
                        first = false;
                    }
                    let frame = match m {
                        Ok(raw) => frame_outbound(raw, accept_gzip, max),
                        Err(e) => Err(e),
                    };
                    let frame = match frame {
                        Ok(frame) => frame,
                        Err(error) => {
                            terminal_error = Some((
                                error.grpc_code().unwrap_or(status::INTERNAL),
                                error.to_string(),
                            ));
                            cancel_framing.store(true, std::sync::atomic::Ordering::Release);
                            break;
                        }
                    };
                    if body_tx.send(Bytes::from(frame)).is_err() {
                        cancel_framing.store(true, std::sync::atomic::Ordering::Release);
                        break;
                    }
                }
                let outcome = terminal_error.map(Err).unwrap_or_else(|| {
                    crate::lock(&framing_result).clone().unwrap_or_else(|| {
                        Err((
                            status::UNKNOWN,
                            "service ended without a final status".to_string(),
                        ))
                    })
                });
                let (code, message) = outcome.err().unwrap_or((status::OK, String::new()));
                body_tx.set_trailers(status_metadata(code, &message));
            });
        if let Err(error) = framing_thread {
            cancel.store(true, Ordering::Release);
            return grpc_error_response(status::RESOURCE_EXHAUSTED, &error.to_string());
        }

        let service = self.service.clone();
        let method2 = method.clone();
        let started_tx3 = started_tx;
        let service_thread = std::thread::Builder::new()
            .name("courierust-grpc-serve".into())
            .spawn(move || {
                let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let mut iter = DeadlineIter {
                        inner: messages.into_iter(),
                        deadline: &deadline,
                    };
                    let r = service.serve(&method2, &mut iter, &msg_sender);
                    r.map_err(|e| (e.grpc_code().unwrap_or(status::INTERNAL), e.to_string()))
                }));
                let mapped = match outcome {
                    Ok(r) => r,
                    Err(_) => Err((status::INTERNAL, "service handler panicked".to_string())),
                };
                *crate::lock(&service_result) = Some(mapped);
                drop(started_tx3);
            });
        if let Err(error) = service_thread {
            cancel.store(true, Ordering::Release);
            return grpc_error_response(status::RESOURCE_EXHAUSTED, &error.to_string());
        }

        let wait = match deadline_instant {
            Some(d) => {
                let now = std::time::Instant::now();
                if d <= now {
                    return grpc_error_response(status::DEADLINE_EXCEEDED, "deadline exceeded");
                }
                match started_rx.recv_timeout(d - now) {
                    Ok(()) => WaitOutcome::Started,
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                        WaitOutcome::DeadlineExceeded
                    }
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => WaitOutcome::Finished,
                }
            }
            None => {
                if started_rx.recv().is_ok() {
                    WaitOutcome::Started
                } else {
                    WaitOutcome::Finished
                }
            }
        };

        let streaming_response = |body: Body| {
            let mut resp = Response::<Body>::with_status(200.into());
            resp.headers.insert(
                HeaderName::from_lowercase("content-type"),
                HeaderValue::from_static(CONTENT_TYPE),
            );
            resp.headers.insert(
                HeaderName::from_lowercase("grpc-encoding"),
                if accept_gzip {
                    HeaderValue::from_static("gzip")
                } else {
                    HeaderValue::from_static("identity")
                },
            );
            resp.body = body;
            resp
        };

        match wait {
            WaitOutcome::Started => streaming_response(body),
            WaitOutcome::Finished => match crate::lock(&result).clone() {
                Some(Ok(())) => streaming_response(body),
                Some(Err((code, msg))) => grpc_error_response(code, &msg),
                None => grpc_error_response(status::INTERNAL, "service thread exited"),
            },
            WaitOutcome::DeadlineExceeded => {
                cancel.store(true, std::sync::atomic::Ordering::Release);
                grpc_error_response(status::DEADLINE_EXCEEDED, "deadline exceeded")
            }
        }
    }
}

/// The outcome of waiting for a gRPC call to either stream its first
/// message or complete.
#[derive(Debug)]
enum WaitOutcome {
    /// The call produced its first response message: it is streaming.
    Started,
    /// The call completed without producing a message; its final status
    /// is available on the result channel.
    Finished,
    /// The call deadline elapsed before the first message.
    DeadlineExceeded,
}

/// Build a gRPC error response.
pub fn grpc_error_response(code: u32, message: &str) -> Response<Body> {
    let mut resp = Response::<Body>::with_status(200.into());
    resp.headers = status_metadata(code, message);
    resp.headers.insert(
        HeaderName::from_static("content-type"),
        HeaderValue::from_static(CONTENT_TYPE),
    );
    resp.body = Body::Empty;
    resp
}

fn status_metadata(code: u32, message: &str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    let mut encoded = String::new();
    for byte in message.bytes() {
        if (0x20..=0x7e).contains(&byte) && byte != b'%' {
            encoded.push(byte as char);
        } else {
            use std::fmt::Write;
            write!(&mut encoded, "%{byte:02X}").expect("writing to a String");
        }
    }
    headers.insert(
        HeaderName::from_lowercase("grpc-status"),
        HeaderValue::from_bytes(code.to_string().as_bytes())
            .unwrap_or_else(|_| HeaderValue::from_static("13")),
    );
    headers.insert(
        HeaderName::from_lowercase("grpc-message"),
        HeaderValue::from_bytes(encoded.as_bytes())
            .unwrap_or_else(|_| HeaderValue::from_static("")),
    );
    headers
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response_stream(
        parts: impl IntoIterator<Item = Result<Bytes>>,
        limit: usize,
    ) -> MessageStream {
        let (tx, rx) = std::sync::mpsc::channel();
        for part in parts {
            tx.send(part).unwrap();
        }
        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_static("grpc-status"),
            HeaderValue::from_static("0"),
        );
        MessageStream {
            body: Body::Channel(rx),
            pending: Bytes::new(),
            failed: false,
            trailers: Arc::new(Mutex::new(Some(headers))),
            head_headers: HeaderMap::new(),
            max_message_size: limit,
        }
    }

    #[test]
    fn response_frames_share_contiguous_data_and_preserve_the_next_header() {
        let wire = Bytes::from_static(b"\0\0\0\0\x03abc\0\0\0\0\0\0\0\0\0\x02de");
        let mut stream = response_stream([Ok(wire.clone())], 3);
        let first = stream.next_message().unwrap().unwrap();
        assert_eq!(first.as_ptr(), wire[5..].as_ptr());
        assert!(stream.next_message().unwrap().unwrap().is_empty());
        assert_eq!(&*stream.next_message().unwrap().unwrap(), b"de");
        assert!(stream.next_message().unwrap().is_none());
        assert_eq!(&*first, b"abc");
    }

    #[test]
    fn fragmented_responses_handle_split_headers_payloads_and_gzip() {
        let data = vec![0x57; 65_540];
        let mut wire = frame_message(&data, false);
        append_frame(&mut wire, &compress::gzip(b"two"), true);
        for width in [1, 3, 5, 16_384, 65_535, 65_546] {
            let mut stream = response_stream(
                wire.chunks(width).map(|part| Ok(Bytes::from(part))),
                data.len(),
            );
            assert_eq!(&*stream.next_message().unwrap().unwrap(), &data);
            assert_eq!(&*stream.next_message().unwrap().unwrap(), b"two");
            assert!(stream.next_message().unwrap().is_none());
        }
    }

    #[test]
    fn response_errors_cannot_turn_into_a_successful_final_status() {
        for wire in [
            b"\0\0".as_slice(),
            b"\0\0\0\0\x02a",
            b"\0\xff\xff\xff\xff",
            b"\x02\0\0\0\0",
        ] {
            let mut stream = response_stream([Ok(Bytes::from(wire))], 1024);
            assert!(stream.next_message().is_err());
            assert!(stream.next_message().is_err());
        }
        let mut stream = response_stream(
            [
                Ok(Bytes::from_static(b"\0\0")),
                Err(Error::canceled("reset")),
            ],
            10,
        );
        assert!(stream.next_message().is_err());
        assert!(stream.next_message().is_err());
    }

    #[test]
    fn outbound_prefetch_preserves_order_and_live_producer_progress() {
        let (send, raw) = std::sync::mpsc::channel();
        send.send(Ok(Bytes::from_static(b"one"))).unwrap();
        send.send(Ok(Bytes::from_static(b"two"))).unwrap();
        drop(send);
        let Body::Bytes(bytes) = frame_stream(raw, 1024, false, 1024).unwrap() else {
            panic!("completed small upload should be buffered");
        };
        assert_eq!(bytes.as_ref(), b"\0\0\0\0\x03one\0\0\0\0\x03two");

        let (send, raw) = std::sync::mpsc::channel();
        send.send(Ok(Bytes::from_static(b"one"))).unwrap();
        let Body::Stream(stream) = frame_stream(raw, 1024, false, 1024).unwrap() else {
            panic!("a live producer must be streamed");
        };
        let wait = Duration::from_secs(3);
        assert_eq!(
            stream.recv_timeout(wait).unwrap().unwrap().as_ref(),
            b"\0\0\0\0\x03one"
        );
        send.send(Ok(Bytes::from_static(b"two"))).unwrap();
        assert_eq!(
            stream.recv_timeout(wait).unwrap().unwrap().as_ref(),
            b"\0\0\0\0\x03two"
        );
        drop(send);
        assert!(matches!(
            stream.recv_timeout(wait),
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected)
        ));
    }

    #[test]
    fn buffered_identity_requests_share_storage_and_outlive_the_body() {
        let raw = Bytes::from_static(b"\0\0\0\0\x03abc\0\0\0\0\x02de\0\0\0\0\0");
        let messages = decode_messages(&raw, 3)
            .unwrap()
            .into_iter()
            .collect::<Result<Vec<_>>>()
            .unwrap();
        assert_eq!(messages[0].as_ptr(), raw[5..].as_ptr());
        assert_eq!(messages[1].as_ptr(), raw[13..].as_ptr());
        drop(raw);
        assert_eq!(&*messages[0], b"abc");
        assert_eq!(&*messages[1], b"de");
        assert!(messages[2].is_empty());
    }

    #[test]
    fn buffered_requests_reject_truncation_oversize_and_invalid_flags() {
        for raw in [
            &b"\0\0\0\0"[..],
            &b"\0\0\0\0\x03ab"[..],
            &b"\0\xff\xff\xff\xff"[..],
            &b"\x02\0\0\0\0"[..],
        ] {
            assert!(decode_messages(&Bytes::from(raw), 3).is_err());
        }
    }

    #[test]
    fn a_failed_request_producer_cannot_complete_a_unary_call() {
        let server =
            GrpcServer::bind("127.0.0.1:0", |_method: &str, bytes: Bytes| Ok(bytes)).unwrap();
        let address = server.local_addr().unwrap();
        let _server = server.serve_background().unwrap();
        let client = GrpcClient::new(&format!("http://{address}")).unwrap();
        let (send, receive) = std::sync::mpsc::channel();
        send.send(Ok(Bytes::from_static(b"valid prefix"))).unwrap();
        send.send(Err(Error::grpc(
            status::DATA_LOSS,
            "request producer failed",
        )))
        .unwrap();
        drop(send);
        let error = client
            .client_stream("/test.Echo/Unary", receive)
            .unwrap_err();
        assert_eq!(error.grpc_code(), Some(status::DATA_LOSS));
        assert_eq!(
            &*client
                .call("/test.Echo/Unary", Bytes::from_static(b"next call"))
                .unwrap(),
            b"next call"
        );
    }

    #[test]
    fn a_streaming_service_error_reaches_the_final_trailers() {
        let server = GrpcServer::bind_streaming(
            "127.0.0.1:0",
            |_: &str,
             _: &mut dyn Iterator<Item = Result<Bytes>>,
             sender: &crate::courierust_body::BodySender| {
                sender.send_bytes(b"first")?;
                Err(Error::grpc(
                    status::DATA_LOSS,
                    "failure after first message",
                ))
            },
        )
        .unwrap();
        let address = server.local_addr().unwrap();
        let _handle = server.serve_background().unwrap();
        let client = GrpcClient::new(&format!("http://{address}")).unwrap();
        let mut stream = client.call_stream("/test/stream", Bytes::new()).unwrap();
        assert_eq!(&*stream.next_message().unwrap().unwrap(), b"first");
        assert_eq!(
            stream.next_message().unwrap_err().grpc_code(),
            Some(status::DATA_LOSS)
        );
    }

    #[test]
    fn deadlines_remain_active_after_the_first_stream_message() {
        let server = GrpcServer::bind_streaming(
            "127.0.0.1:0",
            |_: &str,
             _: &mut dyn Iterator<Item = Result<Bytes>>,
             sender: &crate::courierust_body::BodySender| {
                sender.send_bytes(b"first")?;
                let limit = std::time::Instant::now() + Duration::from_secs(3);
                while !sender.is_cancelled() && std::time::Instant::now() < limit {
                    std::thread::sleep(Duration::from_millis(1));
                }
                Ok(())
            },
        )
        .unwrap();
        let address = server.local_addr().unwrap();
        let _handle = server.serve_background().unwrap();
        let client = GrpcClient::new(&format!("http://{address}")).unwrap();
        let metadata = deadline_header("200m");
        let mut stream = client
            .call_with_metadata("/test/stream", Bytes::new(), &metadata)
            .unwrap();
        assert_eq!(&*stream.next_message().unwrap().unwrap(), b"first");
        assert_eq!(
            stream.next_message().unwrap_err().grpc_code(),
            Some(status::DEADLINE_EXCEEDED)
        );
    }

    #[test]
    fn grpc_error_messages_use_percent_encoded_utf8() {
        let message = "失败\n100%";
        let response = grpc_error_response(status::INTERNAL, message);
        let encoded = response
            .headers
            .get("grpc-message")
            .unwrap()
            .to_str()
            .unwrap();
        assert!(encoded.is_ascii());
        assert!(!encoded.contains('\n'));
        assert_eq!(percent_decode(encoded), message);
    }

    fn deadline_header(value: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_static("grpc-timeout"),
            HeaderValue::from_bytes(value.as_bytes()).unwrap(),
        );
        headers
    }

    #[test]
    fn grpc_hour_deadlines_are_hours_not_seconds() {
        let before = std::time::Instant::now();
        let deadline = Deadline::parse(&deadline_header("1H")).unwrap().0.unwrap();
        assert!(deadline.duration_since(before) >= Duration::from_secs(3600));
        assert!(deadline.duration_since(std::time::Instant::now()) <= Duration::from_secs(3600));
    }

    #[test]
    fn grpc_timeout_preserves_fractional_units_and_bounds_wire_digits() {
        assert_eq!(grpc_timeout(Duration::from_millis(1500)), "1500m");
        assert_eq!(grpc_timeout(Duration::from_secs(3661)), "3661S");
        assert_eq!(grpc_timeout(Duration::from_nanos(100_000_001)), "100001u");
        assert_eq!(grpc_timeout(Duration::MAX), "99999999H");
    }

    #[test]
    fn grpc_deadlines_reject_noncanonical_numeric_syntax() {
        for value in ["+1S", "000000001S", "-1S", "1.5S", "S", "1µ"] {
            assert!(Deadline::parse(&deadline_header(value)).is_err(), "{value}");
        }
    }

    #[test]
    fn unary_waits_for_status_and_rejects_extra_messages() {
        let server = Server::bind_with_config("127.0.0.1:0", ServerConfig::default()).unwrap();
        let address = server.local_addr().unwrap();
        let _handle = server
            .serve_background(|request: Request<Body>| {
                let mut bytes = frame_message(b"payload", false);
                if request.uri.as_str() == "/extra" {
                    bytes.extend_from_slice(&frame_message(b"unexpected", false));
                }
                let mut response =
                    Response::<Body>::with_status(200.into()).with_body(Body::from(bytes));
                response.headers.insert(
                    HeaderName::from_static("content-type"),
                    HeaderValue::from_static(CONTENT_TYPE),
                );
                let mut trailers = HeaderMap::new();
                trailers.insert(
                    HeaderName::from_static("grpc-status"),
                    HeaderValue::from_static(if request.uri.as_str() == "/fail" {
                        "13"
                    } else {
                        "0"
                    }),
                );
                response.trailers = Some(trailers);
                response
            })
            .unwrap();
        let client = GrpcClient::new(&format!("http://{address}")).unwrap();
        assert_eq!(
            client.call("/fail", Bytes::new()).unwrap_err().grpc_code(),
            Some(status::INTERNAL)
        );
        assert!(client.call("/extra", Bytes::new()).is_err());
        assert_eq!(&*client.call("/ok", Bytes::new()).unwrap(), b"payload");
    }

    /// `Compressed-Flag` is 0 or 1; a peer that sends anything else is
    /// malformed rather than "compressed", and the length cap must hold
    /// before a single byte is allocated for the payload.
    #[test]
    fn frame_header_bounds_and_flag() {
        assert!(matches!(
            read_frame_header(&[0, 0, 0, 0, 4], 16),
            Ok((false, 4))
        ));
        assert!(matches!(
            read_frame_header(&[1, 0, 0, 0, 4], 16),
            Ok((true, 4))
        ));
        assert!(read_frame_header(&[2, 0, 0, 0, 4], 16).is_err());
        assert!(read_frame_header(&[0xff, 0, 0, 0, 4], 16).is_err());
        assert!(read_frame_header(&[0, 0, 0, 0, 17], 16).is_err());
        assert!(read_frame_header(&[0, 0, 0, 0], 16).is_err());
    }
}

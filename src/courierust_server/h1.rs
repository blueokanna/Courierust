//! HTTP/1.1 connection serving.

use crate::courierust_body::{Body, ChannelStream};
use crate::courierust_bytes::Bytes;
use crate::courierust_error::{Error, Result};
use crate::courierust_h1;
use crate::courierust_http::header::{HeaderMap, HeaderName, HeaderValue};
use crate::courierust_http::request::Request;
use crate::courierust_http::response::Response;
use crate::courierust_http::status::StatusCode;
use crate::courierust_http::version::Version;
use crate::courierust_io::{BufReader, BufWriter, Scratch};
use crate::courierust_net::ConnStream;
use crate::courierust_server::{ws, Handler, ServerConfig};
use std::sync::mpsc::RecvTimeoutError;
use std::sync::Arc;
use std::time::Instant;

/// Bytes of unread request data a refusal is willing to drain before the
/// socket closes (`linger_close`), and how long it is willing to wait.
///
pub(crate) const LINGER_BUDGET: usize = 64 * 1024;
pub(crate) const LINGER_DEADLINE: std::time::Duration = std::time::Duration::from_millis(250);

pub(super) fn trace_enabled() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| std::env::var_os("COURIERUST_H1_TRACE").is_some())
}

pub(super) struct ResponseTiming {
    read: Instant,
    parsed: Instant,
    handler_start: Instant,
    handler_end: Instant,
    head_ready: Instant,
    queue: Option<std::time::Duration>,
    pub(super) streaming: bool,
}

impl ResponseTiming {
    pub(super) fn start(
        request: Option<(Instant, Instant)>,
        queue: Option<std::time::Duration>,
    ) -> Option<Self> {
        request.map(|(read, parsed)| {
            let now = Instant::now();
            Self {
                read,
                parsed,
                handler_start: now,
                handler_end: now,
                head_ready: now,
                queue,
                streaming: false,
            }
        })
    }

    pub(super) fn handled(&mut self) {
        self.handler_end = Instant::now();
    }

    pub(super) fn built(&mut self, streaming: bool) {
        self.head_ready = Instant::now();
        self.streaming = streaming;
    }

    pub(super) fn written(&self, driver: &str, peer: std::net::SocketAddr) {
        let done = Instant::now();
        let queue = self.queue.map(|d| d.as_nanos());
        let queue = queue.map_or_else(|| "na".into(), |n| n.to_string());
        eprintln!(
            "H1SEG|event=response_written|driver={driver}|peer={peer}|worker_queue_ns={queue}|read_to_parse_ns={}|parse_to_handler_ns={}|handler_ns={}|build_ns={}|write_ns={}|read_to_written_ns={}",
            self.parsed.duration_since(self.read).as_nanos(),
            self.handler_start.duration_since(self.parsed).as_nanos(),
            self.handler_end.duration_since(self.handler_start).as_nanos(),
            self.head_ready.duration_since(self.handler_end).as_nanos(),
            done.duration_since(self.head_ready).as_nanos(),
            done.duration_since(self.read).as_nanos(),
        );
    }
}

/// Serve HTTP/1.1 requests on `stream` until the connection closes.
pub(crate) fn serve(
    stream: &Arc<ConnStream>,
    handler: &dyn Handler,
    config: &ServerConfig,
) -> Result<()> {
    let mut reader = BufReader::new(stream.clone(), 16 * 1024);
    let mut writer = BufWriter::new(stream.clone(), 16 * 1024);
    let mut scratch = Scratch::new();
    let trace = trace_enabled();
    let connection_info = crate::courierust_server::ConnectionInfo {
        peer: stream.peer_addr(),
        secure: stream.is_tls(),
    };
    loop {
        let header_deadline = config
            .request_header_timeout
            .and_then(|timeout| Instant::now().checked_add(timeout));
        let mut before_header_read = || set_header_read_deadline(stream, header_deadline);

        let line = scratch.line();
        let mut first_read = None;
        let line_result = (|| {
            if trace {
                if reader.buffered() == 0 {
                    before_header_read()?;
                }
                if reader.fill_buf()?.is_empty() {
                    return Err(Error::eof());
                }
                first_read = Some(Instant::now());
            }
            reader.read_until_into_with(b'\n', 16 * 1024, line, &mut before_header_read)
        })();
        match line_result {
            Err(Error {
                kind: crate::courierust_error::ErrorKind::UnexpectedEof,
                ..
            }) => return Ok(()),
            Err(Error {
                kind: crate::courierust_error::ErrorKind::Timeout,
                ..
            }) => return write_header_timeout(&mut writer, stream),
            Err(e) => return Err(e),
            Ok(()) => {}
        }
        let rl = match courierust_h1::parse_request_line(line) {
            Ok(rl) => rl,
            Err(e) => {
                refuse(&mut writer, stream, &e)?;
                return Err(e);
            }
        };
        let headers = match courierust_h1::read_headers_scratch_with_limit(
            &mut reader,
            &mut scratch,
            config.max_header_list,
            &mut before_header_read,
        ) {
            Ok(headers) => headers,
            Err(Error {
                kind: crate::courierust_error::ErrorKind::Timeout,
                ..
            }) => return write_header_timeout(&mut writer, stream),
            Err(e) if e.kind == crate::courierust_error::ErrorKind::Overflow => {
                write_early_error(&mut writer, 431, "request header fields too large")?;
                let _ = writer.flush();
                stream.linger_close(LINGER_BUDGET, LINGER_DEADLINE);
                return Err(e);
            }
            Err(e) => return Err(e),
        };
        stream.set_deadline(config.read_timeout)?;

        let mut early = courierust_h1::host_header_error(rl.version, &headers)
            .map(|reason| error_response(400, reason));
        let refuses_early = early.is_some();
        let upgrade =
            config.http2 && !connection_info.secure && early.is_none() && is_h2c_upgrade(&headers);
        let body = if early.is_some() {
            Body::Empty
        } else {
            let framed = match courierust_h1::body_length(&headers, Some(&rl.method), None) {
                Ok(framed) => framed,
                Err(e) => {
                    refuse(&mut writer, stream, &e)?;
                    return Err(e);
                }
            };
            let read = match framed {
                courierust_h1::BodyLen::None => Ok(Body::Empty),
                courierust_h1::BodyLen::Length(n) => courierust_h1::read_body_fixed_scratch(
                    &mut reader,
                    n,
                    config.max_body,
                    &mut scratch,
                )
                .map(Body::Bytes),
                courierust_h1::BodyLen::Chunked => courierust_h1::read_body_chunked_scratch(
                    &mut reader,
                    config.max_body,
                    &mut scratch,
                )
                .map(Body::Bytes),
            };
            match read {
                Ok(body) => body,
                Err(e) => {
                    refuse(&mut writer, stream, &e)?;
                    return Err(e);
                }
            }
        };
        let request_close = !courierust_h1::keep_alive_requested(rl.version, &headers);
        let req = Request {
            method: rl.method,
            uri: rl.target,
            version: rl.version,
            headers,
            body,
        };
        let parsed = first_read.map(|read| (read, Instant::now()));

        if early.is_none()
            && config.websocket.enabled
            && crate::courierust_ws::is_websocket_upgrade(&req.headers)
        {
            let accepted = match handler.websocket(&req) {
                ws::WsUpgradeReply::Pass => None,
                ws::WsUpgradeReply::Refuse(resp) => {
                    early = Some(resp);
                    None
                }
                ws::WsUpgradeReply::Accept(service) => Some((service, None)),
                ws::WsUpgradeReply::AcceptWith { service, protocol } => {
                    Some((service, Some(protocol)))
                }
            };
            if let Some((service, protocol)) = accepted {
                let peer = stream.peer_addr().ip();
                let tls_active = config.tls.is_some();
                match ws::plan(&req, peer, tls_active, &config.websocket) {
                    Ok(mut plan) => {
                        let applied = match protocol {
                            Some(protocol) => plan.override_protocol(protocol.as_deref()),
                            None => Ok(()),
                        };
                        if let Err(refusal) = applied {
                            early = Some(refusal.response());
                        } else {
                            let mut head = HeaderMap::with_capacity(6);
                            for (n, v) in plan.accept_headers()?.iter() {
                                head.append(n.clone(), v.clone());
                            }
                            let bytes = scratch.body();
                            courierust_h1::write_response_head(
                                bytes,
                                StatusCode::SWITCHING_PROTOCOLS,
                                Version::HTTP_11,
                                &head,
                            )?;
                            writer.write_all(bytes)?;
                            writer.flush()?;
                            let mut reader = reader;
                            reader.ensure_capacity(config.websocket.read_buffer);
                            return ws::serve_blocking(
                                stream.clone(),
                                reader,
                                plan,
                                service,
                                &config.websocket,
                            );
                        }
                    }
                    Err(refusal) => early = Some(refusal.response()),
                }
            }
        }

        if early.is_none() {
            match handler.tunnel(&req) {
                crate::courierust_server::TunnelReply::Pass => {}
                crate::courierust_server::TunnelReply::Refuse(resp) => early = Some(resp),
                crate::courierust_server::TunnelReply::Accept(plan) => {
                    let head = scratch.body();
                    courierust_h1::write_response_head(
                        head,
                        plan.status,
                        Version::HTTP_11,
                        &plan.headers,
                    )?;
                    writer.write_all(head)?;
                    writer.flush()?;
                    drop(writer);
                    let secure = config.tls.is_some();
                    let conn =
                        crate::courierust_server::TunnelConn::new(stream.clone(), reader, secure);
                    plan.service.run(conn);
                    return Ok(());
                }
            }
        }

        let is_head = req.method == crate::courierust_http::method::Method::HEAD;
        let mut timing = None;
        let resp = match early {
            Some(resp) => resp,
            None => {
                timing = ResponseTiming::start(parsed, None);
                let response = handler.handle_connected(&connection_info, req);
                if let Some(timing) = &mut timing {
                    timing.handled();
                }
                response
            }
        };

        if upgrade {
            let out =
                b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n";
            writer.write_all(out)?;
            writer.flush()?;
            drop(writer);
            drop(reader);
            return crate::courierust_server::h2::serve_upgraded(
                stream.as_ref(),
                handler,
                config,
                resp,
                is_head,
            );
        }

        let head = scratch.body();
        let keep_alive = response_wire_head(&resp, request_close, head)?;
        if let Some(timing) = &mut timing {
            timing.built(!is_head && resp.body.is_stream());
        }
        writer.write_all(head)?;
        match resp.body {
            _ if is_head => {}
            Body::Empty => {}
            Body::Bytes(b) => {
                writer.write_all(&b)?;
            }
            Body::Channel(rx) => {
                stream_response(&mut writer, ChannelStream::raw(rx), config.read_timeout)?;
            }
            Body::Stream(stream) => {
                stream_response(&mut writer, stream, config.read_timeout)?;
            }
        }
        writer.flush()?;
        if let Some(timing) = timing {
            timing.written("blocking", connection_info.peer);
        }
        if refuses_early {
            stream.linger_close(LINGER_BUDGET, LINGER_DEADLINE);
        }

        if !keep_alive {
            break;
        }
    }
    Ok(())
}

/// Set the underlying socket deadline to the budget remaining before a
/// request header must be complete. This runs before every transport
/// read, so receiving individual bytes never refreshes the budget.
fn set_header_read_deadline(stream: &ConnStream, deadline: Option<Instant>) -> Result<()> {
    let Some(deadline) = deadline else {
        return Ok(());
    };
    let remaining = deadline
        .checked_duration_since(Instant::now())
        .filter(|remaining| !remaining.is_zero())
        .ok_or_else(|| Error::timeout("request header timeout"))?;
    stream.set_deadline(Some(remaining))
}

/// Respond to an HTTP/1.x request-head deadline with the RFC 9110 status
/// instead of silently closing the connection.
fn write_header_timeout(
    writer: &mut BufWriter<Arc<ConnStream>>,
    stream: &ConnStream,
) -> Result<()> {
    write_early_error(writer, 408, "request header timeout")?;
    let _ = writer.flush();
    stream.linger_close(LINGER_BUDGET, LINGER_DEADLINE);
    Err(Error::timeout("request header timeout"))
}

/// Write the wire head of an HTTP/1.1 response and report how the
/// connection continues.
///
/// Hop-by-hop fields are dropped, framing fields are added, the keep-alive
/// decision is made, and the head is serialized into `out` (the caller's
/// buffer, so a steady state allocates nothing).
///
/// The *body* stays the caller's business — the blocking pool writes it
/// through a `BufWriter`, the event loop appends it and parks on a channel
/// — but what the head announces is decided here, once. A streamed body
/// announced as `content-length`, or a close-delimited one announced as
/// keep-alive, is a framing bug that would otherwise only appear on the
/// driver that was not tested.
pub(crate) fn response_wire_head(
    resp: &Response<Body>,
    request_close: bool,
    out: &mut Vec<u8>,
) -> Result<bool> {
    let keep_alive = !request_close
        && courierust_h1::keep_alive_requested(resp.version, &resp.headers)
        && resp.version != Version::HTTP_10;

    let length = match &resp.body {
        Body::Bytes(bytes) => Some(bytes.len()),
        Body::Empty
            if !(resp.status.is_informational()
                || resp.status == StatusCode::NO_CONTENT
                || resp.status == StatusCode::NOT_MODIFIED) =>
        {
            Some(0)
        }
        _ => None,
    }
    .map(courierust_h1::IToA::new);
    let streaming = resp.body.is_stream();
    let fields = resp.headers.iter().filter_map(|(name, value)| {
        let name = name.as_str();
        if courierust_h1::is_hop_by_hop(name)
            || (name == "content-length" && (length.is_some() || streaming))
        {
            return None;
        }
        Some((name, value.as_bytes()))
    });
    let framing = if streaming {
        Some(("transfer-encoding", b"chunked".as_slice()))
    } else {
        length
            .as_ref()
            .map(|len| ("content-length", len.as_slice()))
    };
    let connection = if keep_alive {
        b"keep-alive".as_slice()
    } else {
        b"close".as_slice()
    };
    courierust_h1::write_response_fields(
        out,
        resp.status,
        Version::HTTP_11,
        fields
            .chain(framing)
            .chain(core::iter::once(("connection", connection))),
    )?;
    Ok(keep_alive)
}

/// RFC 9112 §3.2: an HTTP/1.1 request carries exactly one `Host` field,
/// and it is not empty. HTTP/1.0 (and older) may omit it.
/// A small, fully-framed error response (`Connection: close`), used for
/// requests refused before a handler sees them (the `Host` rule, a
/// malformed request line).
pub(crate) fn error_response(status: u16, message: &str) -> Response<Body> {
    let mut resp: Response<Body> = Response::with_status(StatusCode::from_u16(status));
    resp.headers.insert(
        HeaderName::from_lowercase("content-type"),
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    resp.headers.insert(
        HeaderName::from_lowercase("connection"),
        HeaderValue::from_static("close"),
    );
    resp.body = Body::Bytes(Bytes::from(alloc::format!("{message}\n")));
    resp
}

/// The status a malformed request deserves, or `None` when the failure is
/// not the client's to fix (and the connection is simply closed).
///
/// The status is the honest one: a protocol error is a `400`, a header
/// block or request line over the limit is a `431`, and a body over the
/// limit is a `413`. Both drivers use this mapping — which one runs
/// depends on `ServerConfig::event_driven`, and a client must not be able
/// to tell the difference by the *absence* of a `400`.
pub(crate) fn refusal_status(e: &Error) -> Option<u16> {
    use crate::courierust_error::ErrorKind;
    match e.kind {
        ErrorKind::Timeout => Some(408),
        ErrorKind::Protocol => Some(400),
        ErrorKind::Overflow => {
            let header = e
                .message
                .as_deref()
                .map(|m| m.contains("header") || m.contains("line"))
                .unwrap_or(false);
            Some(if header { 431 } else { 413 })
        }
        _ => None,
    }
}

/// Answer a request that could not be parsed, then linger briefly before
/// the connection is dropped, and hand the error back for the caller to
/// propagate.
///
/// A silent close is indistinguishable from a network failure, so a peer
/// that sent something malformed is told; what it is *not* given is the
/// chance to have the unread tail of its bytes parsed as a second request
/// — the response says `Connection: close` and the connection is gone.
fn refuse(
    writer: &mut BufWriter<Arc<ConnStream>>,
    stream: &Arc<ConnStream>,
    error: &Error,
) -> Result<()> {
    if let Some(status) = refusal_status(error) {
        let message = if status == 408 {
            "request timeout"
        } else {
            "bad request"
        };
        write_early_error(writer, status, message)?;
        let _ = writer.flush();
        stream.linger_close(LINGER_BUDGET, LINGER_DEADLINE);
    }
    Ok(())
}

/// Write an error response for a request that failed to parse, where the
/// normal response path (which needs a parsed `Request`) cannot be used.
///
/// Fully framed (`Content-Length` + `Connection: close`) so the peer
/// knows exactly where the message ends even though this is the last
/// thing it will get.
fn write_early_error(
    writer: &mut BufWriter<Arc<ConnStream>>,
    status: u16,
    message: &str,
) -> Result<()> {
    let body = alloc::format!("{message}\n");
    let mut headers = HeaderMap::with_capacity(3);
    headers.insert(
        HeaderName::from_lowercase("content-type"),
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    headers.insert(
        HeaderName::from_lowercase("content-length"),
        HeaderValue::from_bytes(courierust_h1::IToA::new(body.len()).as_slice())?,
    );
    headers.insert(
        HeaderName::from_lowercase("connection"),
        HeaderValue::from_static("close"),
    );
    let mut scratch = Scratch::new();
    let head = scratch.body();
    courierust_h1::write_response_head(
        head,
        StatusCode::from_u16(status),
        Version::HTTP_11,
        &headers,
    )?;
    writer.write_all(head)?;
    writer.write_all(body.as_bytes())?;
    Ok(())
}

/// RFC 7540 §3.2.1 requires one HTTP2-Settings field and both
/// hop-by-hop field names in the Connection token list.
fn is_h2c_upgrade(headers: &HeaderMap) -> bool {
    if !headers
        .get("upgrade")
        .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"h2c"))
        || headers.get_all("http2-settings").count() != 1
    {
        return false;
    }
    let mut upgrade = false;
    let mut settings = false;
    for token in courierust_h1::connection_tokens(headers) {
        if token.eq_ignore_ascii_case("close") {
            return false;
        }
        upgrade |= token.eq_ignore_ascii_case("upgrade");
        settings |= token.eq_ignore_ascii_case("http2-settings");
    }
    upgrade && settings
}

/// Stream a channel body as chunked encoding.
fn stream_response(
    writer: &mut BufWriter<Arc<ConnStream>>,
    rx: ChannelStream,
    timeout: Option<std::time::Duration>,
) -> Result<()> {
    let mut buf = Vec::new();
    loop {
        let chunk = match timeout {
            Some(t) => match rx.recv_timeout(t) {
                Ok(c) => c?,
                Err(RecvTimeoutError::Timeout) => {
                    return Err(Error::timeout("body stream timed out"));
                }
                Err(RecvTimeoutError::Disconnected) => break,
            },
            None => match rx.recv() {
                Ok(c) => c?,
                Err(_) => break,
            },
        };
        if chunk.is_empty() {
            continue;
        }
        buf.clear();
        courierust_h1::encode_chunk(&chunk, &mut buf);
        writer.write_all(&buf)?;
    }
    writer.write_all(courierust_h1::CHUNKED_END)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn response_writer_keeps_field_order_and_one_framing_mode() {
        let (_sender, stream) = crate::courierust_body::channel();
        let mut response = Response::<Body>::with_status(StatusCode::OK).with_body(stream);
        for (name, value) in [
            ("set-cookie", "a=1"),
            ("content-length", "50"),
            ("set-cookie", "b=2"),
            ("transfer-encoding", "gzip"),
            ("connection", "close"),
        ] {
            response.headers.append(
                HeaderName::from_static(name),
                HeaderValue::from_static(value),
            );
        }
        let mut wire = Vec::new();
        assert!(!response_wire_head(&response, false, &mut wire).unwrap());
        assert_eq!(wire, b"HTTP/1.1 200 OK\r\nset-cookie: a=1\r\nset-cookie: b=2\r\ntransfer-encoding: chunked\r\nconnection: close\r\n\r\n");
    }

    #[test]
    fn upgrade_combines_connection_tokens_and_requires_exactly_one_settings_field() {
        use crate::courierust_http::header::{HeaderName, HeaderValue};
        let mut fields = HeaderMap::new();
        let append = |headers: &mut HeaderMap, name, value| {
            headers.append(
                HeaderName::from_static(name),
                HeaderValue::from_static(value),
            );
        };
        append(&mut fields, "upgrade", "h2c");
        append(&mut fields, "connection", "keep-alive, Upgrade");
        append(&mut fields, "http2-settings", "AAMAAABk");
        assert!(!is_h2c_upgrade(&fields));
        append(&mut fields, "connection", "HTTP2-Settings");
        assert!(is_h2c_upgrade(&fields));
        let mut closing = fields.clone();
        append(&mut closing, "connection", "CLOSE");
        assert!(!is_h2c_upgrade(&closing));
        append(&mut fields, "http2-settings", "AAMAAABk");
        assert!(!is_h2c_upgrade(&fields));
    }

    /// The header budget must be armed with **deadline** semantics.
    ///
    /// Windows reports an expired read as `WSAETIMEDOUT`, which the
    /// transport maps to `Timeout` however the socket was armed, so a
    /// Windows-only run cannot observe the difference. POSIX reports
    /// `EAGAIN` — the code for "nothing yet" — so a poll-armed budget
    /// reaches the driver's error mapping as `WouldBlock`, which is not
    /// the arm that answers `408`: the peer gets a silent close instead
    /// of the answer it is owed.
    #[test]
    fn the_header_budget_is_armed_as_a_deadline() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client = std::net::TcpStream::connect(addr).unwrap();
        let (_peer, _) = listener.accept().unwrap();
        let stream = ConnStream::plain(client);

        set_header_read_deadline(&stream, Some(Instant::now() + Duration::from_secs(1)))
            .expect("a live budget arms the transport");
        assert!(
            stream.deadline_is_armed(),
            "the header phase must classify its expiry as a timeout"
        );
    }
}

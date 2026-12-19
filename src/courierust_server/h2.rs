//! HTTP/2 connection serving (prior knowledge / h2c).
//!
//! Requests are decoded from HEADERS+DATA and handed to the handler;
//! responses stream back with flow-control-aware backpressure: channel
//! bodies are only drained when the connection accepts more data.

use crate::courierust_body::{Body, ChannelStream};
use crate::courierust_bytes::Bytes;
use crate::courierust_error::{Error, Result};
use crate::courierust_h2::connection::{Config as H2Config, Connection, Event};
use crate::courierust_h2::driver::{watch_body, Readiness};
use crate::courierust_h2::error::ErrorCode;
use crate::courierust_hpack::HeaderField;
use crate::courierust_http::header::{HeaderMap, HeaderName, HeaderValue};
use crate::courierust_http::request::Request;
use crate::courierust_http::response::Response;
use crate::courierust_http::version::Version;
use crate::courierust_net::stats::{ActiveH2Streams, Counting, Stats};
use crate::courierust_net::ConnStream;
use crate::courierust_server::{Handler, ServerConfig};
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::TryRecvError;
use std::sync::Arc;

/// A response body waiting for flow-control room.
struct Deferred {
    rx: ChannelStream,
    pending_chunk: Option<Bytes>,
    ending: bool,
    /// Trailing header block to send once the body ends (HTTP/2).
    trailers: Option<Vec<HeaderField>>,
}

impl Drop for Deferred {
    fn drop(&mut self) {
        self.rx.clear_wake();
    }
}

/// Consume and verify the 24-byte HTTP/2 client connection preface.
fn read_preface(stream: &ConnStream) -> Result<()> {
    let mut br = crate::courierust_io::BufReader::new(stream, 24);
    let mut preface = [0u8; 24];
    br.read_exact_into(&mut preface)?;
    if !crate::courierust_h2::connection::is_preface(&preface) {
        return Err(Error::protocol("invalid h2 client preface"));
    }
    Ok(())
}

/// Select non-blocking plain I/O or bounded TLS record reads.
fn configure_transport(stream: &ConnStream) -> Result<()> {
    stream.configure_h2(STREAMING_READ_TIMEOUT)
}

const STREAMING_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(5);
const QUIET_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(250);

/// Serve HTTP/2 after protocol selection by ALPN or a non-consuming peek.
pub(crate) fn serve(
    stream: &ConnStream,
    handler: &dyn Handler,
    config: &ServerConfig,
) -> Result<()> {
    read_preface(stream)?;
    serve_after_preface(stream, handler, config)
}

/// The caller has consumed and verified the entire client preface.
pub(super) fn serve_after_preface(
    stream: &ConnStream,
    handler: &dyn Handler,
    config: &ServerConfig,
) -> Result<()> {
    configure_transport(stream)?;
    let stats = config.stats.clone();
    let stats = stats.as_deref();
    if let Some(s) = stats {
        s.h2_connections.fetch_add(1, Ordering::Relaxed);
        s.h2_connections_active.fetch_add(1, Ordering::Relaxed);
    }
    let result = serve_inner(stream, handler, config, None, false, stats);
    if let Some(s) = stats {
        Stats::decrement(&s.h2_connections_active, 1);
    }
    result
}

/// Serve the HTTP/2 side of an RFC 7540 §3.2 `h2c` Upgrade. `is_head`
/// is the upgrade request's own method: the response to that request is
/// delivered on stream 1 and obeys the same no-content rule as any other.
pub(crate) fn serve_upgraded(
    stream: &ConnStream,
    handler: &dyn Handler,
    config: &ServerConfig,
    resp: Response<Body>,
    is_head: bool,
) -> Result<()> {
    read_preface(stream)?;
    configure_transport(stream)?;
    let stats = config.stats.clone();
    let stats = stats.as_deref();
    if let Some(s) = stats {
        s.h2_connections.fetch_add(1, Ordering::Relaxed);
        s.h2_connections_active.fetch_add(1, Ordering::Relaxed);
    }
    let result = serve_inner(stream, handler, config, Some(resp), is_head, stats);
    if let Some(s) = stats {
        Stats::decrement(&s.h2_connections_active, 1);
    }
    result
}

/// Shared h2 serve body: builds the counting-wrapped connection, sends
/// the upgrade response when present, then runs the event loop.
fn serve_inner(
    stream: &ConnStream,
    handler: &dyn Handler,
    config: &ServerConfig,
    upgrade_resp: Option<Response<Body>>,
    upgrade_is_head: bool,
    stats: Option<&Stats>,
) -> Result<()> {
    // Transport call counters: real ones when stats are attached, inert
    // dummies otherwise, so the connection type is uniform.
    let (reads, writes) = match stats {
        Some(s) => (s.h2_read_syscalls.clone(), s.h2_write_syscalls.clone()),
        None => (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0))),
    };
    let mut conn = Connection::new(
        Counting::new(stream, reads.clone(), writes.clone()),
        Counting::new(stream, reads, writes),
        server_config(config),
    );
    if let Some(resp) = upgrade_resp {
        conn.register_upgrade_stream()?;
        let mut req_bodies: HashMap<u32, RequestBuilder> = HashMap::new();
        let mut deferred: HashMap<u32, Deferred> = HashMap::new();
        send_response(&mut conn, 1, resp, upgrade_is_head, &mut deferred)?;
        return serve_loop(
            &mut conn,
            stream,
            handler,
            config,
            &mut req_bodies,
            &mut deferred,
            stats,
        );
    }
    let mut req_bodies: HashMap<u32, RequestBuilder> = HashMap::new();
    let mut deferred: HashMap<u32, Deferred> = HashMap::new();
    serve_loop(
        &mut conn,
        stream,
        handler,
        config,
        &mut req_bodies,
        &mut deferred,
        stats,
    )
}

/// The shared h2 event loop
fn serve_loop(
    conn: &mut Connection<Counting<&ConnStream>, Counting<&ConnStream>>,
    stream: &ConnStream,
    handler: &dyn Handler,
    config: &ServerConfig,
    req_bodies: &mut HashMap<u32, RequestBuilder>,
    deferred: &mut HashMap<u32, Deferred>,
    stats: Option<&Stats>,
) -> Result<()> {
    let mut peer_goaway = false;
    // Fixed for the connection's lifetime, so a handler that asks for it
    // does not cost a syscall per request.
    let connection_info = crate::courierust_server::ConnectionInfo {
        peer: stream.peer_addr(),
        secure: stream.is_tls(),
    };

    let started = std::time::Instant::now();
    let mut last_rx = started;
    let mut last_ping: Option<std::time::Instant> = None;
    let mut readiness = Readiness::new(stream)?;
    let wake = readiness.notifier();
    let mut stream_stats = ActiveH2Streams::new(stats);

    loop {
        for body in deferred.values() {
            if !body.rx.has_wake() {
                watch_body(&body.rx, &wake);
            }
        }
        flush_deferred(conn, deferred)?;
        let mut wait = if deferred.values().any(|body| !body.rx.has_wake()) {
            STREAMING_READ_TIMEOUT
        } else {
            QUIET_READ_TIMEOUT
        };
        let now = std::time::Instant::now();
        for (base, interval) in [
            (
                started,
                config
                    .h2_settings_timeout
                    .filter(|_| conn.settings_ack_pending()),
            ),
            (
                last_rx,
                config
                    .h2_idle_timeout
                    .filter(|_| req_bodies.is_empty() && deferred.is_empty()),
            ),
            (
                last_rx,
                config.h2_ping_interval.filter(|_| last_ping.is_none()),
            ),
            (
                last_ping.unwrap_or(now),
                config.h2_ping_timeout.filter(|_| last_ping.is_some()),
            ),
        ] {
            if let Some(deadline) = interval.and_then(|interval| base.checked_add(interval)) {
                wait = wait.min(deadline.saturating_duration_since(now));
            }
        }

        match readiness.poll(conn, stream, wait) {
            Ok(true) => last_rx = std::time::Instant::now(),
            Ok(false) => {}
            Err(e) => return Err(e),
        }

        while let Some(ev) = conn.next_event() {
            match ev {
                Event::Headers {
                    stream_id,
                    headers,
                    end_stream,
                    ..
                } => {
                    if let Some(s) = stats {
                        s.h2_streams_total.fetch_add(1, Ordering::Relaxed);
                    }
                    if end_stream {
                        let request = build_request(&headers, Body::Empty)?;
                        let is_head =
                            request.method == crate::courierust_http::method::Method::HEAD;
                        let resp = handler.handle_connected(&connection_info, request);
                        send_response(conn, stream_id, resp, is_head, deferred)?;
                    } else {
                        req_bodies.insert(
                            stream_id,
                            RequestBuilder {
                                headers,
                                body: Vec::new(),
                            },
                        );
                    }
                }
                Event::Data {
                    stream_id,
                    data,
                    end_stream,
                } => {
                    if let Some(rb) = req_bodies.get_mut(&stream_id) {
                        rb.body.extend_from_slice(&data);
                        if rb.body.len() > config.max_body {
                            conn.send_rst(stream_id, ErrorCode::EnhanceYourCalm);
                            req_bodies.remove(&stream_id);
                            continue;
                        }
                        if end_stream {
                            if let Some(rb) = req_bodies.remove(&stream_id) {
                                let body = if rb.body.is_empty() {
                                    Body::Empty
                                } else {
                                    Body::Bytes(Bytes::from(rb.body))
                                };
                                let request = build_request(&rb.headers, body)?;
                                let is_head =
                                    request.method == crate::courierust_http::method::Method::HEAD;
                                let resp = handler.handle_connected(&connection_info, request);
                                send_response(conn, stream_id, resp, is_head, deferred)?;
                            }
                        }
                    }
                }
                Event::Rst { stream_id, .. } => {
                    req_bodies.remove(&stream_id);
                    deferred.remove(&stream_id);
                }
                Event::StreamError { stream_id, .. } => {
                    req_bodies.remove(&stream_id);
                    deferred.remove(&stream_id);
                }
                Event::GoAway { .. } => {
                    peer_goaway = true;
                }
                _ => {}
            }
        }

        // Count the connection's actual open stream table. This includes
        // response streams and avoids conflating request-body buffering with
        // HTTP/2 multiplexing.
        stream_stats.set(conn.open_stream_count());

        if conn.is_closed() {
            break;
        }
        if !apply_liveness(
            conn,
            config,
            started,
            &mut last_rx,
            &mut last_ping,
            !req_bodies.is_empty() || !deferred.is_empty(),
        ) {
            break;
        }
        if peer_goaway && req_bodies.is_empty() && deferred.is_empty() {
            break;
        }
    }
    Ok(())
}

/// Apply connection liveness policies between polls (server side):
///
/// 1. **SETTINGS_TIMEOUT** — if the peer never ACKs our SETTINGS within
///    [`ServerConfig::h2_settings_timeout`], drop the connection.
/// 2. **Idle reaping** — a connection with no in-flight requests that has
///    seen no inbound traffic for [`ServerConfig::h2_idle_timeout`] is
///    closed, releasing the worker thread it occupied (so a pile of idle
///    h2 keep-alive connections cannot exhaust the pool).
/// 3. **Keepalive PING** — after [`ServerConfig::h2_ping_interval`] of
///    inbound silence a PING is sent; if no frame at all arrives within
///    [`ServerConfig::h2_ping_timeout`] the peer is presumed dead.
///
/// Returns `false` when the serve loop should exit.
fn apply_liveness(
    conn: &mut Connection<Counting<&ConnStream>, Counting<&ConnStream>>,
    config: &ServerConfig,
    started: std::time::Instant,
    last_rx: &mut std::time::Instant,
    last_ping: &mut Option<std::time::Instant>,
    has_work: bool,
) -> bool {
    let now = std::time::Instant::now();

    if let Some(t) = config.h2_settings_timeout {
        if conn.settings_ack_pending() && now.duration_since(started) >= t {
            conn.send_goaway(ErrorCode::SettingsTimeout, b"peer did not ACK SETTINGS");
            return false;
        }
    }

    if !has_work {
        if let Some(t) = config.h2_idle_timeout {
            if now.duration_since(*last_rx) >= t {
                conn.send_goaway(ErrorCode::NoError, b"idle timeout");
                return false;
            }
        }
    }

    if let Some(interval) = config.h2_ping_interval {
        if now.duration_since(*last_rx) >= interval {
            match *last_ping {
                None => {
                    let nanos = now.duration_since(started).as_nanos() as u64;
                    conn.send_ping(nanos.to_be_bytes());
                    *last_ping = Some(now);
                }
                Some(sent) => {
                    if *last_rx < sent {
                        if let Some(pt) = config.h2_ping_timeout {
                            if now.duration_since(sent) >= pt {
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

fn server_config(config: &ServerConfig) -> H2Config {
    let mut c = H2Config {
        client: false,
        auto_release_credit: config.auto_release_credit,
        ..Default::default()
    };
    c.local_settings.max_header_list_size = config.max_header_list as u32;
    c.local_settings.max_concurrent_streams = config.h2_max_concurrent_streams;
    if c.local_settings.initial_window_size < 256 * 1024 {
        c.local_settings.initial_window_size = 256 * 1024;
    }
    c
}

/// A request head waiting for its body.
struct RequestBuilder {
    headers: Vec<HeaderField>,
    body: Vec<u8>,
}

/// Convert an h2 header block into a request.
pub fn build_request(headers: &[HeaderField], body: Body) -> Result<Request<Body>> {
    let mut method: Option<crate::courierust_bytes::Bytes> = None;
    let mut uri: Option<crate::courierust_bytes::Bytes> = None;
    let mut authority: Option<crate::courierust_bytes::Bytes> = None;
    let mut map = HeaderMap::new();
    for f in headers {
        match f.name.as_str() {
            ":method" => method = Some(Bytes::from(f.value.as_bytes())),
            ":path" => uri = Some(Bytes::from(f.value.as_bytes())),
            ":authority" => authority = Some(Bytes::from(f.value.as_bytes())),
            _ => {
                if !f.name.is_pseudo() {
                    map.append(f.name.clone(), f.value.clone());
                }
            }
        }
    }
    let method = method.ok_or_else(|| Error::protocol("request missing :method"))?;
    let method = crate::courierust_http::method::Method::from_bytes(method.as_slice())?;
    let uri = uri.ok_or_else(|| Error::protocol("request missing :path"))?;
    let uri = crate::courierust_http::uri::PathAndQuery::from_bytes(uri.as_slice())?;
    if let Some(a) = authority {
        if !map.contains_key("host") {
            map.insert(
                HeaderName::from_lowercase("host"),
                HeaderValue::from_bytes(a.as_slice())?,
            );
        }
    }
    Ok(Request {
        method,
        uri,
        version: Version::HTTP_2,
        headers: map,
        body,
    })
}

/// Convert a response into HPACK fields and send it.
fn send_response(
    conn: &mut Connection<Counting<&ConnStream>, Counting<&ConnStream>>,
    sid: u32,
    resp: Response<Body>,
    is_head: bool,
    deferred: &mut HashMap<u32, Deferred>,
) -> Result<()> {
    let fields = response_fields(&resp);
    let trailers = resp.trailers.as_ref().map(trailer_fields);
    enum K {
        Empty,
        Bytes(Bytes),
        Channel(ChannelStream),
    }
    let kind = match resp.body {
        // RFC 9113 §8.1: a response to HEAD has the header fields a GET
        // would and no content, so the stream ends at the header block.
        _ if is_head => K::Empty,
        Body::Empty => K::Empty,
        Body::Bytes(b) if b.is_empty() => K::Empty,
        Body::Bytes(b) => K::Bytes(b),
        Body::Channel(rx) => K::Channel(ChannelStream::raw(rx)),
        Body::Stream(stream) => K::Channel(stream),
    };
    let has_trailers = trailers.is_some();
    match kind {
        K::Empty => {
            conn.send_headers(sid, &fields, !has_trailers)?;
            if let Some(t) = trailers {
                conn.send_trailers(sid, &t)?;
            }
        }
        K::Bytes(b) => {
            conn.send_headers(sid, &fields, false)?;
            conn.send_data(sid, b, !has_trailers)?;
            if let Some(t) = trailers {
                conn.send_trailers(sid, &t)?;
            }
        }
        K::Channel(rx) => {
            conn.send_headers(sid, &fields, false)?;
            deferred.insert(
                sid,
                Deferred {
                    rx,
                    pending_chunk: None,
                    ending: false,
                    trailers,
                },
            );
        }
    }
    Ok(())
}

/// Convert a trailer header map into HPACK fields (pseudo-headers are
/// never legal in trailers and are dropped defensively).
fn trailer_fields(t: &crate::courierust_http::header::HeaderMap) -> Vec<HeaderField> {
    let mut fields = Vec::with_capacity(t.len());
    for (n, v) in t.iter() {
        if !n.is_pseudo() {
            fields.push(HeaderField::new(n.clone(), v.clone()));
        }
    }
    fields
}

/// Build the HPACK response block.
pub fn response_fields(resp: &Response<Body>) -> Vec<HeaderField> {
    let mut fields = Vec::with_capacity(resp.headers.len() + 2);
    fields.push(HeaderField::new(
        HeaderName::from_lowercase(":status"),
        HeaderValue::from_bytes(resp.status.as_u16().to_string().as_bytes())
            .unwrap_or_else(|_| HeaderValue::from_static("200")),
    ));
    for (n, v) in resp.headers.iter() {
        if !n.is_pseudo() {
            fields.push(HeaderField::new(n.clone(), v.clone()));
        }
    }
    fields
}

/// Drain deferred (channel) bodies into the connection as room allows.
fn flush_deferred<R: crate::courierust_io::Read, W: crate::courierust_io::Write>(
    conn: &mut Connection<R, W>,
    deferred: &mut HashMap<u32, Deferred>,
) -> Result<()> {
    let mut done: Vec<u32> = Vec::new();
    for (sid, d) in deferred.iter_mut() {
        for _ in 0..64 {
            if let Some(chunk) = d.pending_chunk.as_mut() {
                if conn.send_body_chunk(*sid, chunk).is_err() {
                    conn.send_rst(*sid, ErrorCode::InternalError);
                    done.push(*sid);
                    break;
                }
                if !chunk.is_empty() {
                    break;
                }
                d.pending_chunk = None;
            }
            if d.ending {
                let res = match &d.trailers {
                    Some(t) => conn.send_trailers(*sid, t),
                    None => conn.send_data(*sid, Bytes::new(), true).map(|_| ()),
                };
                match res {
                    Ok(_) => {
                        done.push(*sid);
                        break;
                    }
                    Err(_) => {
                        conn.send_rst(*sid, ErrorCode::InternalError);
                        done.push(*sid);
                        break;
                    }
                }
            }
            match d.rx.try_recv() {
                Ok(Ok(b)) if !b.is_empty() => d.pending_chunk = Some(b),
                Ok(Err(_e)) => {
                    conn.send_rst(*sid, ErrorCode::InternalError);
                    done.push(*sid);
                    break;
                }
                Ok(Ok(_)) => continue,
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    if let Some(trailers) = d.rx.terminal_trailers() {
                        d.trailers = Some(trailer_fields(&trailers));
                    }
                    d.ending = true;
                    continue;
                }
            }
        }
    }
    for sid in done {
        deferred.remove(&sid);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::courierust_h2::priority::Priority;
    use crate::courierust_io::{SliceReader, VecWriter};

    #[test]
    fn deferred_body_keeps_oversized_chunks_and_orders_trailers_after_data() {
        let mut wire = VecWriter(Vec::new());
        let mut conn = Connection::new(
            SliceReader::new(&[]),
            &mut wire,
            H2Config {
                max_send_buffer: 3,
                ..H2Config::default()
            },
        );
        let sid = conn.open_request(Priority::default()).unwrap();
        let fields = vec![
            HeaderField::new(
                HeaderName::from_lowercase(":method"),
                HeaderValue::from_static("POST"),
            ),
            HeaderField::new(
                HeaderName::from_lowercase(":scheme"),
                HeaderValue::from_static("http"),
            ),
            HeaderField::new(
                HeaderName::from_lowercase(":path"),
                HeaderValue::from_static("/"),
            ),
        ];
        conn.send_headers(sid, &fields, false).unwrap();
        conn.flush().unwrap();
        let (tx, body) = crate::courierust_body::channel();
        tx.send(Bytes::from_static(b"abcdefgh")).unwrap();
        tx.send(Bytes::from_static(b"ijklm")).unwrap();
        drop(tx);
        let Body::Stream(rx) = body else {
            panic!("expected stream")
        };
        let mut deferred = HashMap::from([(
            sid,
            Deferred {
                rx,
                pending_chunk: None,
                ending: false,
                trailers: Some(vec![HeaderField::new(
                    HeaderName::from_lowercase("grpc-status"),
                    HeaderValue::from_static("0"),
                )]),
            },
        )]);
        flush_deferred(&mut conn, &mut deferred).unwrap();
        assert_eq!(
            deferred[&sid].pending_chunk.as_ref().unwrap().as_slice(),
            b"defgh"
        );
        // Repeated drains with a full buffer must neither consume nor lose data.
        flush_deferred(&mut conn, &mut deferred).unwrap();
        assert_eq!(
            deferred[&sid].pending_chunk.as_ref().unwrap().as_slice(),
            b"defgh"
        );
        for _ in 0..8 {
            conn.flush().unwrap();
            flush_deferred(&mut conn, &mut deferred).unwrap();
        }
        assert!(deferred.is_empty());
        conn.flush().unwrap();
        drop(conn);
        assert!(crate::courierust_h2::connection::is_preface(&wire.0[..24]));
        let mut offset = 24;
        let mut data = Vec::new();
        let mut ended = false;
        while offset < wire.0.len() {
            let header = &wire.0[offset..offset + 9];
            let len =
                ((header[0] as usize) << 16) | ((header[1] as usize) << 8) | header[2] as usize;
            let payload = &wire.0[offset + 9..offset + 9 + len];
            assert!(!ended, "frame after END_STREAM");
            if header[3] == 0 {
                data.extend_from_slice(payload);
            }
            if header[4] & 1 != 0 && (header[3] == 0 || header[3] == 1) {
                assert_eq!(header[3], 1, "trailers must end the stream");
                assert_eq!(data, b"abcdefghijklm");
                ended = true;
            }
            offset += 9 + len;
        }
        assert!(ended);
    }
}

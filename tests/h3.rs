//! HTTP/3 (QUIC v1 + TLS 1.3) integration tests through the public API:
//! the pooled H3 client against the H3 server over real UDP sockets.
//!
//! Unlike the protocol unit tests in `courierust_h3::runtime`, these go
//! through `Client`/`Server`, so they exercise the same path a caller
//! uses: Retry address validation, the QUIC/TLS handshake, the
//! per-authority connection pool, and stream multiplexing.

mod common;

use courierust::courierust_body::Body;
use courierust::courierust_bytes::Bytes;
use courierust::courierust_client::{Client, ClientConfig, TlsSettings as ClientTls};
use courierust::courierust_http::request::Request;
use courierust::courierust_http::version::Version;
use courierust::courierust_net::stats::Stats;
use courierust::courierust_server::{
    ConnectionInfo, Handler, Server, ServerConfig, ServerHandle, ServerStop,
    TlsSettings as ServerTls,
};
use courierust::courierust_tls::TlsVersion;
use std::time::{Duration, Instant};

struct TestServer {
    url: String,
    handle: Option<ServerHandle>,
}

impl std::fmt::Display for TestServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.url)
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        let handle = self.handle.take().unwrap();
        handle.stop();
        handle.join().unwrap();
    }
}

/// Keep the server alive until the test has dropped its clients.
fn spawn_h3_server(
    handler: impl Fn(Request<Body>) -> courierust::courierust_http::response::Response<Body>
        + Send
        + Sync
        + 'static,
) -> TestServer {
    spawn_h3_server_with_identity(common::server_identity(), handler)
}

/// Spin up an H3 server with an explicit TLS identity (used by the
/// expired / wrong-chain / hostname-mismatch security tests).
fn spawn_h3_server_with_identity(
    identity: courierust::courierust_tls::Identity,
    handler: impl Fn(Request<Body>) -> courierust::courierust_http::response::Response<Body>
        + Send
        + Sync
        + 'static,
) -> TestServer {
    let server = Server::bind_with_config(
        "127.0.0.1:0",
        ServerConfig {
            http3: true,
            tls: Some(ServerTls {
                identity,
                alpn: vec![b"h3".to_vec()],
                ..Default::default()
            }),
            ..Default::default()
        },
    )
    .unwrap();
    let addr = server.local_addr().unwrap();
    let handle = server.serve_background(handler).unwrap();
    TestServer {
        url: format!("https://{addr}"),
        handle: Some(handle),
    }
}

/// A pooled H3 client pinned to one QUIC connection per authority.
fn h3_client(max_body: usize, read_timeout: Duration) -> Client {
    Client::with_config(ClientConfig {
        http3: true,
        max_connections_per_host: 1,
        stats: Some(Stats::new()),
        read_timeout: Some(read_timeout),
        max_body,
        tls: Some(ClientTls {
            roots: common::root_store(),
            verify: true,
            alpn: vec![b"h3".to_vec()],
            now: common::NOW,
            ..Default::default()
        }),
        ..Default::default()
    })
}

/// Echo the request body; an empty body echoes the request path.
fn echo_handler(req: Request<Body>) -> courierust::courierust_http::response::Response<Body> {
    let body = req.body.collect().unwrap_or_default();
    let payload = if body.is_empty() {
        Bytes::from(req.uri.as_str().as_bytes().to_vec())
    } else {
        body
    };
    courierust::courierust_http::response::Response::<Body>::with_status(200.into())
        .with_body(Body::Bytes(payload))
}

#[test]
fn h3_get_roundtrip() {
    let base = spawn_h3_server(echo_handler);
    let client = h3_client(1 << 20, Duration::from_secs(5));

    let resp = client.get(&format!("{base}/hello")).unwrap();
    assert_eq!(resp.status.as_u16(), 200);
    assert_eq!(resp.version, Version::HTTP_3, "response must be HTTP/3");
    assert_eq!(resp.body.collect().unwrap().to_str().unwrap(), "/hello");
}

fn shared_port_config(event_driven: bool) -> ServerConfig {
    ServerConfig {
        http3: true,
        event_driven,
        event_workers: 1,
        threads: 2,
        read_timeout: Some(Duration::from_secs(5)),
        h2_idle_timeout: Some(Duration::from_secs(5)),
        tls: Some(ServerTls {
            identity: common::server_identity(),
            alpn: vec![b"h3".to_vec(), b"h2".to_vec(), b"http/1.1".to_vec()],
            ..Default::default()
        }),
        ..Default::default()
    }
}

#[test]
fn https_and_quic_share_the_port_and_report_the_authenticated_transport() {
    use courierust::courierust_http::Response;

    struct Transport;
    impl Handler for Transport {
        fn handle(&self, _req: Request<Body>) -> Response<Body> {
            Response::with_status(500.into())
        }

        fn handle_connected(&self, info: &ConnectionInfo, req: Request<Body>) -> Response<Body> {
            assert!(info.secure);
            assert!(info.peer.ip().is_loopback());
            assert_ne!(info.peer.port(), 0);
            Response::<Body>::with_status(200.into()).with_body(Body::from(req.version.as_str()))
        }
    }

    for event_driven in [true, false] {
        let server =
            Server::bind_with_config("127.0.0.1:0", shared_port_config(event_driven)).unwrap();
        let addr = server.local_addr().unwrap();
        let handle = server.serve_background(Transport).unwrap();
        let url = format!("https://{addr}/protocol");
        let clients = [
            (Version::HTTP_11, b"http/1.1".as_slice()),
            (Version::HTTP_2, b"h2".as_slice()),
            (Version::HTTP_3, b"h3".as_slice()),
        ]
        .map(|(version, protocol)| {
            let client = Client::with_config(ClientConfig {
                http2: version == Version::HTTP_2,
                http3: version == Version::HTTP_3,
                read_timeout: Some(Duration::from_secs(5)),
                tls: Some(ClientTls {
                    roots: common::root_store(),
                    alpn: vec![protocol.to_vec()],
                    now: common::NOW,
                    ..Default::default()
                }),
                ..Default::default()
            });
            (version, client)
        });
        for _ in 0..2 {
            for (version, client) in &clients {
                let response = client.get(&url).unwrap();
                assert_eq!(response.status.as_u16(), 200);
                assert_eq!(response.version, *version);
                assert_eq!(response.text().unwrap(), version.as_str());
            }
        }
        drop(clients);
        handle.stop();
        handle.join().unwrap();
    }
}

#[test]
fn http3_requires_tls13_on_both_endpoints() {
    let mut config = shared_port_config(true);
    config.tls.as_mut().unwrap().max_version = TlsVersion::Tls12;
    let server = Server::bind_with_config("127.0.0.1:0", config).unwrap();
    let error = server.serve_background(echo_handler).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    assert!(error.to_string().contains("TLS 1.3"));

    let client = Client::with_config(ClientConfig {
        http3: true,
        tls: Some(ClientTls {
            max_version: TlsVersion::Tls12,
            ..Default::default()
        }),
        ..Default::default()
    });
    let error = client.get("https://127.0.0.1:1/").unwrap_err();
    assert_eq!(error.kind, courierust::ErrorKind::Protocol);
    assert!(error.to_string().contains("TLS 1.3"));
}

#[test]
fn a_stop_requested_before_startup_needs_no_client_to_unblock_accept() {
    for event_driven in [true, false] {
        let config = shared_port_config(event_driven);
        let server = Server::bind_with_config("127.0.0.1:0", config.clone()).unwrap();
        let addr = server.local_addr().unwrap();
        let signal = ServerStop::new();
        signal.request();
        let stop = signal.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        let thread = std::thread::spawn(move || {
            tx.send(server.serve_with_stop(echo_handler, stop)).unwrap()
        });
        rx.recv_timeout(Duration::from_secs(5)).unwrap().unwrap();
        thread.join().unwrap();
        let _replacement = Server::bind_with_config(addr, config).unwrap();
        assert!(signal.is_requested());
    }
}

#[test]
fn h3_large_qpack_instructions_cross_datagrams_in_both_directions() {
    let base = spawn_h3_server(|req| {
        let value = req.headers.get("x-large").unwrap().clone();
        echo_handler(req).header("x-echo", value)
    });
    let client = h3_client(1 << 20, Duration::from_secs(5));
    let value = "abc123".repeat(500);
    for _ in 0..2 {
        let response = client
            .request(
                &format!("{base}/large"),
                courierust::courierust_http::Method::GET,
            )
            .header("x-large", value.as_str())
            .send()
            .unwrap();
        assert_eq!(
            response.headers.get("x-echo").unwrap().as_bytes(),
            value.as_bytes()
        );
        assert_eq!(response.text().unwrap(), "/large");
    }
}

#[test]
fn h3_post_body_roundtrip() {
    let base = spawn_h3_server(echo_handler);
    let client = h3_client(1 << 20, Duration::from_secs(5));

    let body: Vec<u8> = (0..(64 * 1024)).map(|i| (i % 251) as u8).collect();
    let resp = client.post(&format!("{base}/echo"), body.clone()).unwrap();
    assert_eq!(resp.status.as_u16(), 200);
    assert_eq!(&resp.body.collect().unwrap()[..], &body[..]);
}

/// The pooled connection must be reused across sequential requests: each
/// request rides a fresh QUIC stream on the same connection, so the
/// QUIC/TLS handshake is paid once.
#[test]
fn h3_connection_reuse_across_requests() {
    let base = spawn_h3_server(echo_handler);
    let client = h3_client(1 << 20, Duration::from_secs(5));

    for i in 0..30 {
        let path = format!("/reuse/{i}");
        let resp = client.get(&format!("{base}{path}")).unwrap();
        assert_eq!(resp.status.as_u16(), 200, "status {i}");
        assert_eq!(
            resp.body.collect().unwrap().to_str().unwrap(),
            path,
            "path echo {i}"
        );
    }
}

/// A single pooled connection must survive far more requests than `MAX_H3_STREAMS` (1024)
#[test]
fn h3_pooled_connection_survives_many_requests() {
    const REQUESTS: usize = 1024 + 128;
    let base = spawn_h3_server(echo_handler);
    let client = h3_client(1 << 20, Duration::from_secs(60));

    for i in 0..REQUESTS {
        let path = format!("/many/{i}");
        let resp = client.get(&format!("{base}{path}")).unwrap();
        assert_eq!(resp.status.as_u16(), 200, "status {i}");
        assert_eq!(
            resp.body.collect().unwrap().to_str().unwrap(),
            path,
            "path echo {i}"
        );
    }
    let counts = client.config().stats.as_ref().unwrap().snapshot();
    assert_eq!(counts.h3_connections, 1);
    assert_eq!(counts.h3_streams_total, REQUESTS);
    assert_eq!(counts.h3_streams_active, 0);
}

/// A request body far larger than the initial congestion window
/// (12 KiB) must be delivered in ACK-paced chunks, never truncated.
#[test]
fn h3_large_request_body_flow_control() {
    let base = spawn_h3_server(echo_handler);
    // CI runs every test in parallel on small runners; the deadline is a
    // deadlock tripwire, not a performance bound — a healthy 256 KiB
    // transfer completes in well under a second.
    let client = h3_client(1 << 20, Duration::from_secs(60));

    let body: Vec<u8> = (0..(256 * 1024)).map(|i| (i % 253) as u8).collect();
    let resp = client
        .post(&format!("{base}/big-upload"), body.clone())
        .unwrap();
    assert_eq!(resp.status.as_u16(), 200);
    assert_eq!(&resp.body.collect().unwrap()[..], &body[..]);
}

/// A response body larger than the congestion window must stream back
/// intact (the server's queued-stream path defers on a full window and
/// resumes once ACKs free credit).
#[test]
fn h3_large_response_body_flow_control() {
    let body: Vec<u8> = (0..(256 * 1024)).map(|i| (i % 239) as u8).collect();
    let expected = body.clone();
    let base = spawn_h3_server(move |_req: Request<Body>| {
        courierust::courierust_http::response::Response::<Body>::with_status(200.into())
            .with_body(Body::Bytes(Bytes::from(expected.clone())))
    });
    let client = h3_client(1 << 20, Duration::from_secs(60));

    let resp = client.get(&format!("{base}/big-download")).unwrap();
    assert_eq!(resp.status.as_u16(), 200);
    assert_eq!(&resp.body.collect().unwrap()[..], &body[..]);
}

#[test]
fn h3_stalled_upload_expires_without_blocking_the_pooled_driver() {
    let base = spawn_h3_server(echo_handler);
    let base = &base.url;
    let client = h3_client(1 << 20, Duration::from_secs(5));
    assert_eq!(
        client.get(&format!("{base}/warm")).unwrap().text().unwrap(),
        "/warm"
    );
    let (sender, body) = courierust::courierust_body::channel();
    sender.send_bytes(b"prefix").unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let result = client
                .request(
                    &format!("{base}/upload"),
                    courierust::courierust_http::Method::POST,
                )
                .timeout(Duration::from_millis(600))
                .body(body)
                .send();
            let _ = tx.send(result);
        });
        std::thread::sleep(Duration::from_millis(100));
        let fast = client
            .request(
                &format!("{base}/fast"),
                courierust::courierust_http::Method::GET,
            )
            .timeout(Duration::from_millis(350))
            .send();
        let result = rx.recv_timeout(Duration::from_secs(2));
        drop(sender);
        assert_eq!(
            result.unwrap().unwrap_err().kind,
            courierust::ErrorKind::Timeout
        );
        assert_eq!(fast.unwrap().text().unwrap(), "/fast");
    });
    let counts = client.config().stats.as_ref().unwrap().snapshot();
    assert_eq!(counts.h3_connections, 1);
    assert_eq!(counts.h3_streams_total, 2);
    assert_eq!(counts.h3_streams_active, 0);
}

#[test]
fn h3_the_opening_request_does_not_set_the_pool_timeout() {
    let base = spawn_h3_server(|req| {
        if req.uri.as_str() == "/slow" {
            std::thread::sleep(Duration::from_millis(700));
        }
        echo_handler(req)
    });
    let client = h3_client(1 << 20, Duration::from_millis(250));
    let warm = client
        .request(
            &format!("{base}/warm"),
            courierust::courierust_http::Method::GET,
        )
        .timeout(Duration::from_secs(5))
        .send()
        .unwrap();
    assert_eq!(warm.text().unwrap(), "/warm");
    let err = client.get(&format!("{base}/slow")).unwrap_err();
    assert_eq!(err.kind, courierust::ErrorKind::Timeout);
}

/// Concurrent requests must multiplex over the single pooled QUIC
/// connection without cross-wiring paths.
#[test]
fn h3_concurrent_multiplex() {
    let base = spawn_h3_server(echo_handler);
    let client = h3_client(1 << 20, Duration::from_secs(60));

    let mut handles = Vec::new();
    for i in 0..16 {
        let client = client.clone();
        let url = format!("{base}/mux/{i}");
        handles.push(
            std::thread::Builder::new()
                .stack_size(8 * 1024 * 1024)
                .spawn(move || {
                    let resp = client.get(&url).unwrap();
                    assert_eq!(resp.status.as_u16(), 200);
                    resp.body.collect().unwrap().to_str().unwrap().to_string()
                })
                .unwrap(),
        );
    }
    for (i, handle) in handles.into_iter().enumerate() {
        assert_eq!(handle.join().unwrap(), format!("/mux/{i}"));
    }
    let counts = client.config().stats.as_ref().unwrap().snapshot();
    assert_eq!(counts.h3_connections, 1);
    assert_eq!(counts.h3_streams_total, 16);
    assert_eq!(counts.h3_streams_active, 0);
}

#[test]
fn shutdown_releases_both_listeners_while_an_http3_worker_is_busy() {
    use std::sync::mpsc;
    let wait = Duration::from_secs(5);
    for event_driven in [true, false] {
        let stats = Stats::new();
        let config = ServerConfig {
            threads: 1,
            stats: Some(stats.clone()),
            ..shared_port_config(event_driven)
        };
        let server = Server::bind_with_config("127.0.0.1:0", config.clone()).unwrap();
        let addr = server.local_addr().unwrap();
        let (started, ready) = mpsc::channel();
        let (release, resume) = mpsc::channel();
        let resume = std::sync::Mutex::new(resume);
        let (returned, finished) = mpsc::channel();
        let handle = server
            .serve_background(move |req: Request<Body>| {
                started.send(()).unwrap();
                resume.lock().unwrap().recv_timeout(3 * wait).unwrap();
                returned.send(()).unwrap();
                echo_handler(req)
            })
            .unwrap();
        let signal = handle.stop_signal();
        let client = h3_client(1 << 20, wait * 2);
        let pending = std::thread::spawn(move || client.get(&format!("https://{addr}/held")));
        ready.recv_timeout(wait).unwrap();
        assert_eq!(stats.snapshot().h3_streams_active, 1);
        handle.stop();
        signal.request();
        let (joined, done) = mpsc::channel();
        let waiter = std::thread::spawn(move || joined.send(handle.join()).unwrap());
        done.recv_timeout(wait).unwrap().unwrap();
        waiter.join().unwrap();
        let counts = stats.snapshot();
        assert_eq!(counts.h3_streams_active, 0);
        assert_eq!(counts.h3_connections_active, 0);
        assert_eq!(counts.connections_active, 0);
        // A retained stop signal and an active handler must hold neither port.
        let replacement = Server::bind_with_config(addr, config).unwrap();
        assert!(signal.is_requested());
        release.send(()).unwrap();
        finished.recv_timeout(wait).unwrap();
        assert!(pending.join().unwrap().is_err());
        assert_eq!(stats.snapshot().h3_streams_active, 0);
        drop(replacement);
    }
}

/// Security: a client that does not trust the server certificate must
/// fail the QUIC/TLS handshake, not silently proceed.
#[test]
fn h3_rejects_untrusted_certificate() {
    let base = spawn_h3_server(echo_handler);
    let client = Client::with_config(ClientConfig {
        http3: true,
        read_timeout: Some(Duration::from_secs(5)),
        tls: Some(ClientTls {
            roots: courierust::courierust_tls::RootStore::new(),
            verify: true,
            alpn: vec![b"h3".to_vec()],
            now: common::NOW,
            ..Default::default()
        }),
        ..Default::default()
    });

    let err = client
        .get(&format!("{base}/untrusted"))
        .map(|_| ())
        .expect_err("untrusted self-signed H3 server must be rejected");
    assert!(
        !err.to_string().is_empty(),
        "rejection error must carry a message"
    );
}

/// A per-request deadline must be honored: a handler that outlives
/// `read_timeout` yields a Timeout error instead of hanging the caller.
#[test]
fn h3_request_timeout() {
    let base = spawn_h3_server(|_req: Request<Body>| {
        std::thread::sleep(Duration::from_millis(1500));
        courierust::courierust_http::response::Response::<Body>::with_status(200.into())
    });
    let client = h3_client(1 << 20, Duration::from_millis(100));

    let t0 = Instant::now();
    let err = client
        .get(&format!("{base}/slow"))
        .map(|_| ())
        .expect_err("a request that outlives read_timeout must time out");
    assert_eq!(err.kind, courierust::ErrorKind::Timeout);
    assert!(
        t0.elapsed() < Duration::from_secs(5),
        "timeout took too long: {:?}",
        t0.elapsed()
    );
}

/// Security: an expired H3 server certificate must fail the QUIC/TLS
/// handshake even when the client explicitly trusts it (validity window).
#[test]
fn h3_rejects_expired_certificate() {
    let expired_identity = courierust::courierust_tls::Identity::from_der(
        vec![include_bytes!("certs/expired_cert.der").to_vec()],
        include_bytes!("certs/expired_key.der").to_vec(),
    )
    .expect("valid test identity");
    let base = spawn_h3_server_with_identity(expired_identity, echo_handler);
    let mut roots = courierust::courierust_tls::RootStore::new();
    roots.add_der(include_bytes!("certs/expired_cert.der").to_vec());
    let client = Client::with_config(ClientConfig {
        http3: true,
        read_timeout: Some(Duration::from_secs(5)),
        tls: Some(ClientTls {
            roots,
            verify: true,
            alpn: vec![b"h3".to_vec()],
            now: common::NOW, // 2027: far outside the 2020..2021 window
            ..Default::default()
        }),
        ..Default::default()
    });

    let err = client
        .get(&format!("{base}/expired"))
        .map(|_| ())
        .expect_err("an expired H3 certificate must be rejected");
    assert!(!err.to_string().is_empty());
}

/// Security: an H3 server presenting a chain to an untrusted CA must be
/// rejected (the chain does not anchor to any trusted root).
#[test]
fn h3_rejects_wrong_certificate_chain() {
    let wrong_chain_identity = courierust::courierust_tls::Identity::from_der(
        vec![
            include_bytes!("certs/wrong_chain_cert.der").to_vec(),
            include_bytes!("certs/ca_other_cert.der").to_vec(),
        ],
        include_bytes!("certs/wrong_chain_key.der").to_vec(),
    )
    .expect("valid test identity");
    let base = spawn_h3_server_with_identity(wrong_chain_identity, echo_handler);
    let client = h3_client(1 << 20, Duration::from_secs(5)); // trusts only the real root

    let err = client
        .get(&format!("{base}/wrong-chain"))
        .map(|_| ())
        .expect_err("a chain to an untrusted CA must be rejected over H3");
    assert!(!err.to_string().is_empty());
}

/// Security: over H3, the certificate's SAN must cover the hostname the
/// client connects to (RFC 6125). The server presents a self-signed cert
/// whose SAN is only `wrong.example`; the client connects to `127.0.0.1`,
/// so the hostname check must reject the handshake.
#[test]
fn h3_rejects_hostname_mismatch() {
    let mismatch_identity = courierust::courierust_tls::Identity::from_der(
        vec![include_bytes!("certs/mismatch_cert.der").to_vec()],
        include_bytes!("certs/mismatch_key.der").to_vec(),
    )
    .expect("valid test identity");
    let base = spawn_h3_server_with_identity(mismatch_identity, echo_handler);
    let mut roots = courierust::courierust_tls::RootStore::new();
    roots.add_der(include_bytes!("certs/mismatch_cert.der").to_vec());
    let client = Client::with_config(ClientConfig {
        http3: true,
        read_timeout: Some(Duration::from_secs(5)),
        tls: Some(ClientTls {
            roots,
            verify: true,
            alpn: vec![b"h3".to_vec()],
            now: common::NOW,
            ..Default::default()
        }),
        ..Default::default()
    });

    let err = client
        .get(&format!("{base}/mismatch"))
        .map(|_| ())
        .expect_err("a hostname not covered by the certificate SAN must be rejected");
    assert!(!err.to_string().is_empty());
}

/// Keep the producer alive until the response arrives. Draining the body
/// would block a worker and prevent the response from ever reaching us.
#[test]
fn h3_bodyless_statuses_release_the_producer_before_replying() {
    let (send, producers) = std::sync::mpsc::channel();
    let base = spawn_h3_server(move |req| {
        let status = req.uri.as_str()[1..].parse::<u16>().unwrap();
        let (producer, body) = courierust::courierust_body::channel();
        producer.send_bytes(b"ignored").unwrap();
        send.send(producer).unwrap();
        let mut response =
            courierust::courierust_http::Response::<Body>::with_status(status.into())
                .header("content-length", "4096")
                .with_body(body);
        let mut trailers = courierust::courierust_http::header::HeaderMap::new();
        trailers.append("x-end".into(), "ignored".into());
        response.trailers = Some(trailers);
        response
    });
    let client = h3_client(1024, Duration::from_secs(5));
    for status in [304, 204, 205] {
        let resp = client.get(&format!("{base}/{status}")).unwrap();
        assert_eq!(resp.status.as_u16(), status);
        let length = resp.headers.get("content-length").map(|v| v.as_bytes());
        assert_eq!(length, (status == 304).then_some(b"4096".as_slice()));
        assert!(resp.trailers.is_none());
        assert!(resp.body.collect().unwrap().is_empty());
        assert!(producers.try_recv().unwrap().send_bytes(b"late").is_err());
    }
    assert_eq!(
        client
            .config()
            .stats
            .as_ref()
            .unwrap()
            .snapshot()
            .h3_connections,
        1
    );
}

#[test]
fn h3_head_response_does_not_wait_for_a_streaming_body() {
    let (send, producers) = std::sync::mpsc::channel();
    let base = spawn_h3_server(move |req: Request<Body>| {
        let (tx, body) = courierust::courierust_body::channel();
        tx.send_bytes(b"chunk").unwrap();
        send.send(tx).unwrap();
        let mut resp =
            courierust::courierust_http::response::Response::<Body>::with_status(200.into());
        resp.headers.insert(
            courierust::courierust_http::header::HeaderName::from_lowercase("x-method"),
            courierust::courierust_http::header::HeaderValue::from_bytes(
                req.method.as_str().as_bytes(),
            )
            .unwrap(),
        );
        resp = resp.header("content-length", "9");
        resp.body = body;
        resp
    });
    let client = h3_client(1 << 20, Duration::from_secs(5));

    let resp = client
        .head(&format!("{base}/stream"))
        .expect("a HEAD response must not wait for the body");
    assert_eq!(resp.status.as_u16(), 200);
    assert_eq!(resp.headers.get("x-method").unwrap().as_bytes(), b"HEAD");
    assert_eq!(resp.headers.get("content-length").unwrap().as_bytes(), b"9");
    assert!(producers.try_recv().unwrap().send_bytes(b"late").is_err());
    assert!(
        resp.body.collect().unwrap().is_empty(),
        "a HEAD response has no content"
    );
}

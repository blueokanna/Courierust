//! Loopback protocol checks with hyper, hyper-util, reqwest, rustls, Quinn/h3
//! and Courierust peers. Run with `cargo bench --manifest-path
//! benches/Cargo.toml --bench interop`. Any failed case exits non-zero.

use courierust::courierust_body::Body;
use courierust::courierust_bytes::Bytes;
use courierust::courierust_client::{Client, ClientConfig, TlsSettings as ClientTls};
use courierust::courierust_http::header::{HeaderName, HeaderValue};
use courierust::courierust_http::method::Method;
use courierust::courierust_http::request::Request;
use courierust::courierust_http::response::Response;
use courierust::courierust_net::stats::Stats;
use courierust::courierust_server::{ServerConfig, TlsSettings as ServerTls};
use courierust_benchmark::listener::{CancellableListener, Peer};

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

// ---------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------

static FAILURES: AtomicUsize = AtomicUsize::new(0);

/// Run one interop case, catching panics so every case is attempted and
/// reported even when an earlier one failed. A watchdog aborts the
/// process if a case neither finishes nor panics within 90 s, so a
/// regression that hangs (instead of failing) still fails CI fast.
fn case(name: &str, f: impl FnOnce()) {
    let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
    let wname = name.to_string();
    std::thread::spawn(
        move || match done_rx.recv_timeout(Duration::from_secs(90)) {
            Ok(()) | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                eprintln!("INTEROP|case={wname}|TIMEOUT after 90s");
                std::process::abort();
            }
        },
    );
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
    let _ = done_tx.send(());
    match r {
        Ok(()) => println!("INTEROP|case={name}|ok"),
        Err(e) => {
            FAILURES.fetch_add(1, Ordering::SeqCst);
            let msg = e
                .downcast_ref::<&str>()
                .map(|s| s.to_string())
                .or_else(|| e.downcast_ref::<String>().cloned())
                .unwrap_or_else(|| "unknown panic".to_string());
            println!("INTEROP|case={name}|FAILED|{msg}");
        }
    }
    std::io::Write::flush(&mut std::io::stdout()).ok();
}

fn fail(name: &str, msg: &str) -> ! {
    std::panic::panic_any(format!("{name}: {msg}"));
}

/// The full error chain of a foreign error.
///
/// `reqwest`'s `Display` is a headline ("error sending request for url …")
/// and the reason — a refused connection, a protocol error, a TLS failure —
/// lives in `source()`. A CI failure is only actionable with the reason
/// attached, so every foreign-stack failure is reported through here.
fn chain(error: &dyn std::error::Error) -> String {
    let mut text = error.to_string();
    let mut cause = error.source();
    while let Some(current) = cause {
        text.push_str(": ");
        text.push_str(&current.to_string());
        cause = current.source();
    }
    text
}

// ---------------------------------------------------------------------------
// Peer servers
// ---------------------------------------------------------------------------

/// A hyper server that echoes the request body, or the request path when
/// the body is empty. Serving h1 (`http2 = false`) or h2 (`http2 = true`).
fn hyper_server(http2: bool) -> Peer {
    Peer::hyper(http2, |path, body| {
        if body.is_empty() {
            bytes::Bytes::copy_from_slice(path.as_bytes())
        } else {
            body
        }
    })
}

fn echo(req: Request<Body>) -> Response<Body> {
    let body = req.body.collect().expect("complete request body");
    let payload = if body.is_empty() {
        Bytes::from(req.uri.as_str().as_bytes().to_vec())
    } else {
        body
    };
    Response::<Body>::with_status(200.into()).with_body(Body::Bytes(payload))
}

/// A Courierust server echoing the request body, or the request path when
/// the body is empty. Serves h1 only, or h1+h2 on the same port.
fn courierust_server(http2: bool) -> (Peer, std::sync::Arc<Stats>) {
    let stats = Stats::new();
    let peer = Peer::courierust(
        ServerConfig {
            http2,
            stats: Some(stats.clone()),
            ..Default::default()
        },
        echo,
    );
    (peer, stats)
}

fn courierust_client(http2: bool) -> Client {
    let cfg = ClientConfig {
        http2,
        max_connections_per_host: 1,
        stats: Some(Stats::new()),
        ..Default::default()
    };
    Client::with_config(cfg)
}

// ---------------------------------------------------------------------------
// TLS helpers (self-signed identity, CN=localhost, SAN DNS:localhost +
// IP:127.0.0.1)
// ---------------------------------------------------------------------------

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

const SERVER_CERT_DER: &[u8] = include_bytes!("../../tests/certs/server_cert.der");
const SERVER_KEY_DER: &[u8] = include_bytes!("../../tests/certs/server_key.der");

fn load_test_identity() -> (
    courierust::courierust_tls::Identity,
    courierust::courierust_tls::RootStore,
) {
    let identity = courierust::courierust_tls::Identity::from_der(
        vec![SERVER_CERT_DER.to_vec()],
        SERVER_KEY_DER.to_vec(),
    )
    .expect("valid test identity");
    let mut roots = courierust::courierust_tls::RootStore::new();
    roots.add_der(SERVER_CERT_DER.to_vec());
    (identity, roots)
}

/// A Courierust HTTPS server echoing the request path; `alpn` is offered
/// verbatim (so a test can force an h1-only or h2-only server).
fn courierust_tls_server(alpn: Vec<Vec<u8>>) -> Peer {
    let (identity, _) = load_test_identity();
    let http2 = alpn.iter().any(|p| p == b"h2");
    Peer::courierust(
        ServerConfig {
            http2,
            tls: Some(ServerTls {
                identity,
                alpn,
                ..Default::default()
            }),
            ..Default::default()
        },
        echo,
    )
}

/// A Courierust HTTPS client. `verify` toggles certificate/hostname
/// validation; `alpn` is offered verbatim.
fn courierust_tls_client(
    http2: bool,
    roots: courierust::courierust_tls::RootStore,
    verify: bool,
    alpn: Vec<Vec<u8>>,
) -> Client {
    Client::with_config(ClientConfig {
        http2,
        max_connections_per_host: 1,
        connect_timeout: Some(Duration::from_secs(3)),
        tls: Some(ClientTls {
            roots,
            verify,
            alpn,
            now: unix_now(),
            ..Default::default()
        }),
        ..Default::default()
    })
}

fn rustls_server_config(alpn: &[u8]) -> rustls::ServerConfig {
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![rustls::pki_types::CertificateDer::from(SERVER_CERT_DER)],
            rustls::pki_types::PrivateKeyDer::try_from(SERVER_KEY_DER).unwrap(),
        )
        .unwrap();
    tls.alpn_protocols = vec![alpn.to_vec()];
    tls
}

fn tls_socket(socket: TcpStream) -> TcpStream {
    let limit = Some(Duration::from_secs(5));
    socket.set_read_timeout(limit).unwrap();
    socket.set_write_timeout(limit).unwrap();
    socket
}

fn check_handshake(state: &rustls::CommonState, resumed: bool) {
    assert_eq!(
        state.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_3)
    );
    assert_eq!(state.alpn_protocol(), Some(b"http/1.1".as_slice()));
    let kind = state.handshake_kind().expect("completed TLS handshake");
    assert_eq!(kind == rustls::HandshakeKind::Resumed, resumed, "{kind:?}");
}

fn read_start_line_and_headers(reader: &mut impl BufRead) -> String {
    let mut first = String::new();
    reader.read_line(&mut first).unwrap();
    let mut line = String::new();
    loop {
        line.clear();
        assert_ne!(
            reader.read_line(&mut line).unwrap(),
            0,
            "truncated HTTP head"
        );
        if line == "\r\n" {
            return first;
        }
    }
}

/// Both sides exchange a complete HTTP message on each distinct socket.
/// Check the handshake kind at the independent peer in either direction.
fn courierust_resumes_with_rustls() {
    let config = Arc::new(rustls_server_config(b"http/1.1"));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (mut listener, stop) = CancellableListener::new(listener).unwrap();
    std::thread::scope(|scope| {
        let server = scope.spawn(move || {
            for n in 0..2 {
                let Some(socket) = listener.accept().unwrap() else {
                    return;
                };
                let conn = rustls::ServerConnection::new(config.clone()).unwrap();
                let mut stream = rustls::StreamOwned::new(conn, tls_socket(socket));
                let line = read_start_line_and_headers(&mut BufReader::new(&mut stream));
                assert_eq!(line, format!("GET /{n} HTTP/1.1\r\n"));
                check_handshake(&stream.conn, n == 1);
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n/{n}"
                )
                .unwrap();
                stream.conn.send_close_notify();
                stream.flush().unwrap();
            }
        });
        let _stop = stop;
        let (_, roots) = load_test_identity();
        let client = courierust_tls_client(false, roots, true, vec![b"http/1.1".to_vec()]);
        for n in 0..2 {
            let response = client.get(&format!("https://{addr}/{n}")).unwrap();
            assert_eq!(response.status.as_u16(), 200);
            assert_eq!(
                response.body.collect().unwrap().as_ref(),
                format!("/{n}").as_bytes()
            );
        }
        server.join().unwrap();
    });
}

fn rustls_resumes_with_courierust() {
    let identity = courierust::courierust_tls::Identity::from_der(
        vec![include_bytes!("../certs/h3_server.der").to_vec()],
        include_bytes!("../certs/h3_server_key.der").to_vec(),
    )
    .unwrap();
    let peer = Peer::courierust(
        ServerConfig {
            tls: Some(ServerTls {
                identity,
                alpn: vec![b"http/1.1".to_vec()],
                ..Default::default()
            }),
            ..Default::default()
        },
        echo,
    );
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from(
            &include_bytes!("../certs/h3_ca.der")[..],
        ))
        .unwrap();
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let config = Arc::new(config);
    for n in 0..2 {
        let socket = tls_socket(TcpStream::connect(peer.address).unwrap());
        let conn =
            rustls::ClientConnection::new(config.clone(), "localhost".try_into().unwrap()).unwrap();
        let mut stream = rustls::StreamOwned::new(conn, socket);
        write!(
            stream,
            "GET /{n} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
            peer.address
        )
        .unwrap();
        stream.flush().unwrap();
        let mut reader = BufReader::new(&mut stream);
        let line = read_start_line_and_headers(&mut reader);
        assert!(line.starts_with("HTTP/1.1 200 "), "{line}");
        let mut body = [0; 2];
        reader.read_exact(&mut body).unwrap();
        assert_eq!(&body, format!("/{n}").as_bytes());
        check_handshake(&stream.conn, n == 1);
    }
}

// ---------------------------------------------------------------------------
// Cases
// ---------------------------------------------------------------------------

/// Courierust h1 client against a real hyper h1 server: GET path echo,
/// POST body echo, keep-alive reuse, large body integrity.
fn courierust_client_h1_to_hyper_h1() {
    let peer = hyper_server(false);
    let addr = peer.address;
    let client = courierust_client(false);

    let url = format!("http://{addr}/alpha");
    let resp = client
        .get(&url)
        .map_err(|e| format!("GET failed: {e}"))
        .unwrap();
    assert_eq!(resp.status.as_u16(), 200, "GET status");
    let body = resp.body.collect().unwrap();
    assert_eq!(&body[..], b"/alpha", "GET path echo");

    // POST with a body is echoed by the foreign server.
    let resp = client
        .post(&format!("http://{addr}/echo"), b"hello world".as_slice())
        .map_err(|e| format!("POST failed: {e}"))
        .unwrap();
    assert_eq!(resp.status.as_u16(), 200, "POST status");
    let body = resp.body.collect().unwrap();
    assert_eq!(&body[..], b"hello world", "POST body echo");

    for i in 0..25 {
        let url = format!("http://{addr}/keepalive-{i}");
        let resp = client
            .get(&url)
            .map_err(|e| format!("keep-alive GET {i} failed: {e}"))
            .unwrap();
        let body = resp.body.collect().unwrap();
        assert_eq!(
            body.as_ref(),
            format!("/keepalive-{i}").as_bytes(),
            "keep-alive echo {i}"
        );
    }

    let big: Vec<u8> = (0..(256 * 1024)).map(|i| (i % 251) as u8).collect();
    let resp = client
        .post(&format!("http://{addr}/big"), big.clone())
        .map_err(|e| format!("big POST failed: {e}"))
        .unwrap();
    let body = resp.body.collect().unwrap();
    assert_eq!(&body[..], &big[..], "large body echo");
}

/// Courierust h2c client against a real hyper h2 server: path echo,
/// POST echo, and multiplexing (concurrent requests with distinct paths
/// must not be cross-wired).
fn courierust_client_h2c_to_hyper_h2() {
    let peer = hyper_server(true);
    let addr = peer.address;
    let client = courierust_client(true);

    let url = format!("http://{addr}/h2-alpha");
    let resp = client
        .get(&url)
        .map_err(|e| format!("h2 GET failed: {e}"))
        .unwrap();
    assert_eq!(resp.status.as_u16(), 200, "h2 GET status");
    let body = resp.body.collect().unwrap();
    assert_eq!(&body[..], b"/h2-alpha", "h2 GET path echo");

    let resp = client
        .post(&format!("http://{addr}/h2-echo"), b"payload".as_slice())
        .map_err(|e| format!("h2 POST failed: {e}"))
        .unwrap();
    let body = resp.body.collect().unwrap();
    assert_eq!(&body[..], b"payload", "h2 POST body echo");

    let mut handles = Vec::new();
    for t in 0..8u32 {
        let client = client.clone();
        let base = addr.to_string();
        handles.push(std::thread::spawn(move || {
            for i in 0..30u32 {
                let tag = format!("mx-{t}-{i}");
                let url = format!("http://{base}/{tag}");
                let resp = client
                    .get(&url)
                    .unwrap_or_else(|e| fail("h2 multiplex", &format!("GET {tag}: {e}")));
                let body = resp.body.collect().unwrap();
                let expect = format!("/{tag}");
                assert_eq!(
                    body.as_ref(),
                    expect.as_bytes(),
                    "h2 multiplex cross-wire on {tag}"
                );
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    let counts = client.config().stats.as_ref().unwrap().snapshot();
    assert_eq!(counts.h2_connections, 1);
    assert_eq!(counts.h2_streams_total, 2 + 8 * 30);
}

/// A real hyper-util h1 client against the Courierust h1 server.
fn hyper_client_h1_to_courierust_h1() {
    use http_body_util::Empty;
    use hyper::body::Bytes as HBytes;

    let (peer, _) = courierust_server(false);
    let addr = peer.address;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let client = hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
        .http2_only(false)
        .build_http();

    for i in 0..20 {
        let uri = format!("http://{addr}/from-hyper-h1-{i}");
        let req = hyper::Request::builder()
            .uri(uri)
            .body(Empty::<HBytes>::new())
            .unwrap();
        let resp = rt
            .block_on(client.request(req))
            .unwrap_or_else(|e| fail("hyper->courierust h1", &e.to_string()));
        assert_eq!(resp.status().as_u16(), 200, "hyper h1 status");
        let body = rt.block_on(async {
            http_body_util::BodyExt::collect(resp.into_body())
                .await
                .unwrap()
                .to_bytes()
        });
        let expect = format!("/from-hyper-h1-{i}");
        assert_eq!(&body[..], expect.as_bytes(), "hyper h1 path echo {i}");
    }

    let body = HBytes::from_static(b"hello from hyper");
    let req = hyper::Request::builder()
        .method(hyper::Method::POST)
        .uri(format!("http://{addr}/post"))
        .body(http_body_util::Full::new(body))
        .unwrap();
    let post_client =
        hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
            .http2_only(false)
            .build_http();
    let resp = rt
        .block_on(post_client.request(req))
        .unwrap_or_else(|e| fail("hyper->courierust h1 POST", &e.to_string()));
    let body = rt.block_on(async {
        http_body_util::BodyExt::collect(resp.into_body())
            .await
            .unwrap()
            .to_bytes()
    });
    assert_eq!(&body[..], b"hello from hyper", "hyper h1 POST echo");
}

/// A real hyper-util h2c client against the Courierust h2 server, with
/// concurrent requests to exercise the server's multiplexing.
fn hyper_client_h2c_to_courierust_h2() {
    use http_body_util::Empty;
    use hyper::body::Bytes as HBytes;

    let (peer, stats) = courierust_server(true);
    let addr = peer.address;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let client = hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
        .http2_only(true)
        .build_http();
    let get = |tag: String| {
        let client = client.clone();
        async move {
            let req = hyper::Request::builder()
                .uri(format!("http://{addr}/{tag}"))
                .body(Empty::<HBytes>::new())
                .unwrap();
            let resp = client.request(req).await.unwrap();
            assert_eq!(resp.version(), http::Version::HTTP_2);
            assert_eq!(resp.status().as_u16(), 200, "hyper h2c status {tag}");
            let body = http_body_util::BodyExt::collect(resp.into_body())
                .await
                .unwrap()
                .to_bytes();
            assert_eq!(
                &body[..],
                format!("/{tag}").as_bytes(),
                "hyper h2c path echo {tag}"
            );
        }
    };
    rt.block_on(async {
        get("warmup".into()).await;
        for batch in 0..15 {
            let mut requests = tokio::task::JoinSet::new();
            for worker in 0..4 {
                requests.spawn(get(format!("hx-{worker}-{batch}")));
            }
            while let Some(result) = requests.join_next().await {
                result.unwrap();
            }
        }
    });
    let counts = stats.snapshot();
    assert_eq!(counts.h2_connections, 1);
    assert_eq!(counts.h2_streams_total, 1 + 4 * 15);
}

/// reqwest (blocking, h1) against the Courierust server.
fn reqwest_h1_to_courierust_h1() {
    let (peer, stats) = courierust_server(false);
    let addr = peer.address;
    let client = courierust_benchmark::reqwest_loopback_blocking()
        .build()
        .unwrap();
    for i in 0..10 {
        let resp = client
            .get(format!("http://{addr}/rw-h1-{i}"))
            .send()
            .unwrap_or_else(|e| fail("reqwest h1", &e.to_string()));
        assert_eq!(resp.status().as_u16(), 200, "reqwest h1 status {i}");
        let body = resp.text().unwrap();
        assert_eq!(body, format!("/rw-h1-{i}"), "reqwest h1 path echo {i}");
    }
    let resp = client
        .post(format!("http://{addr}/rw-post"))
        .body("reqwest-body")
        .send()
        .unwrap_or_else(|e| fail("reqwest h1 POST", &e.to_string()));
    assert_eq!(resp.text().unwrap(), "reqwest-body", "reqwest h1 POST echo");
    assert_eq!(stats.snapshot().connections_accepted, 1);
}

/// reqwest (blocking, h2c prior knowledge) against the Courierust h2
/// server, with concurrent threads exercising multiplexing.
fn reqwest_h2c_to_courierust_h2() {
    let (peer, stats) = courierust_server(true);
    let addr = peer.address;
    let client = courierust_benchmark::reqwest_loopback_blocking()
        .http2_prior_knowledge()
        .build()
        .unwrap();
    let mut handles = Vec::new();
    for t in 0..4u32 {
        let client = client.clone();
        let base = addr.to_string();
        handles.push(std::thread::spawn(move || {
            for i in 0..15u32 {
                let tag = format!("rw-h2-{t}-{i}");
                let resp = client
                    .get(format!("http://{base}/{tag}"))
                    .send()
                    .unwrap_or_else(|e| fail("reqwest h2c", &chain(&e)));
                assert_eq!(resp.status().as_u16(), 200, "reqwest h2c status {tag}");
                let body = resp.text().unwrap();
                assert_eq!(body, format!("/{tag}"), "reqwest h2c path echo {tag}");
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(stats.snapshot().h2_streams_total, 4 * 15);
}

/// 1 MiB POST over h2c against a real hyper h2 server: verifies
/// flow-control window management and frame assembly against a foreign
/// peer (the classic place multiplexing stacks break).
fn courierust_h2c_large_body_to_hyper_h2() {
    let peer = hyper_server(true);
    let addr = peer.address;
    let client = courierust_client(true);
    let big: Vec<u8> = (0..(1024 * 1024)).map(|i| (i % 253) as u8).collect();
    let resp = client
        .post(&format!("http://{addr}/h2-big"), big.clone())
        .map_err(|e| format!("h2 big POST failed: {e}"))
        .unwrap();
    assert_eq!(resp.status.as_u16(), 200, "h2 big status");
    let body = resp.body.collect().unwrap();
    assert_eq!(&body[..], &big[..], "h2 big body echo");
}

/// Courierust h1 client with a slow trickle against the hyper h1 server
/// (a slow-sender sanity check against a foreign peer).
fn courierust_h1_slow_reader_to_hyper_h1() {
    let peer = hyper_server(false);
    let addr = peer.address;
    let client = courierust_client(false);
    let big: Vec<u8> = (0..(64 * 1024)).map(|i| (i % 239) as u8).collect();
    let resp = client
        .post(&format!("http://{addr}/slow"), big.clone())
        .map_err(|e| format!("slow POST failed: {e}"))
        .unwrap();
    let body = resp.body.collect().unwrap();
    assert_eq!(&body[..], &big[..], "slow body echo");
}

// ---------------------------------------------------------------------------
// TLS / ALPN / connection-lifecycle interop cases
// ---------------------------------------------------------------------------

/// A self-signed server certificate that the client does not trust must
/// be rejected at the handshake (failed-cert case).
fn tls_rejects_untrusted_certificate() {
    let peer = courierust_tls_server(vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
    let addr = peer.address;
    // Empty trust store + verify=true: nothing is trusted.
    let client = courierust_tls_client(
        true,
        courierust::courierust_tls::RootStore::new(),
        true,
        vec![b"h2".to_vec(), b"http/1.1".to_vec()],
    );
    let err = client
        .get(&format!("https://{addr}/untrusted"))
        .map(|_| ())
        .expect_err("untrusted self-signed certificate must be rejected");
    assert!(
        !err.to_string().is_empty(),
        "rejection error must carry a message"
    );
    println!(
        "TLSVERIFY|case=failed_certificate|protocol=https+h2|cert_verified=false|hostname_verified=not_evaluated|negotiated_alpn=none|session_resumption=n/a|error={}",
        err.to_string().replace('|', "/")
    );
}

/// A certificate valid but issued for `localhost` / `127.0.0.1` must be
/// rejected when the peer's hostname does not match (hostname-mismatch
/// case, RFC 6125).
fn tls_rejects_hostname_mismatch() {
    let peer = courierust_tls_server(vec![b"http/1.1".to_vec()]);
    let addr = peer.address;
    let (_, roots) = load_test_identity();
    let stream = std::net::TcpStream::connect(addr).expect("tcp connect for hostname test");
    let connector =
        courierust::courierust_tls::TlsConnector::new(courierust::courierust_tls::ClientConfig {
            roots,
            verify: true,
            alpn: vec![b"http/1.1".to_vec()],
            now: unix_now(),
            ..Default::default()
        });
    let err = connector
        .connect("not-localhost.invalid", &stream, &stream)
        .map(|_| ())
        .expect_err("hostname mismatch must be rejected");
    assert!(
        !err.to_string().is_empty(),
        "hostname rejection must carry a message"
    );
    println!(
        "TLSVERIFY|case=hostname_mismatch|protocol=https+h1|cert_verified=true|hostname_verified=false|negotiated_alpn=none|session_resumption=n/a|error={}",
        err.to_string().replace('|', "/")
    );
}

/// A client that only offers `http/1.1` must negotiate it (ALPN
/// downgrade) and complete the request over HTTP/1.1.
fn tls_alpn_downgrade_to_h1() {
    let peer = courierust_tls_server(vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
    let addr = peer.address;
    let (_, roots) = load_test_identity();
    let client = courierust_tls_client(false, roots, true, vec![b"http/1.1".to_vec()]);
    let resp = client
        .get(&format!("https://{addr}/downgrade"))
        .expect("http/1.1 over TLS must succeed");
    assert_eq!(resp.status.as_u16(), 200, "downgrade status");
    assert_eq!(
        resp.body.collect().unwrap().as_ref(),
        b"/downgrade",
        "downgrade path echo"
    );
    println!(
        "TLSVERIFY|case=alpn_downgrade|protocol=https+h1|cert_verified=true|hostname_verified=true|negotiated_alpn=http/1.1|session_resumption=n/a|error=-"
    );
}

/// A client configured for HTTP/2 against a server that does not offer
/// h2 must fail (ALPN rejection) instead of silently speaking h2.
fn tls_h2_alpn_rejected() {
    let peer = courierust_tls_server(vec![b"http/1.1".to_vec()]);
    let addr = peer.address;
    let (_, roots) = load_test_identity();
    let client = courierust_tls_client(true, roots, true, vec![b"h2".to_vec()]);
    let err = client
        .get(&format!("https://{addr}/h2"))
        .map(|_| ())
        .expect_err("h2 over an http/1.1-only server must fail");
    assert!(
        !err.to_string().is_empty(),
        "ALPN rejection must carry a message"
    );
    println!(
        "TLSVERIFY|case=alpn_rejected|protocol=https+h2|cert_verified=not_evaluated|hostname_verified=not_evaluated|negotiated_alpn=none|session_resumption=n/a|error={}",
        err.to_string().replace('|', "/")
    );
}

/// `Connection: close` must be honored: the server closes the connection
/// after the response and the client still reads it completely; a later
/// request on the same client works on a fresh connection.
fn h1_connection_close_honored() {
    let (peer, stats) = courierust_server(false);
    let addr = peer.address;
    let client = courierust_client(false);
    let mut req = Request::new(Method::GET, "/close");
    req.headers.insert(
        HeaderName::from_lowercase("connection"),
        HeaderValue::from_static("close"),
    );
    let resp = client
        .execute(&format!("http://{addr}/close"), req)
        .expect("connection-close request must complete");
    assert_eq!(resp.status.as_u16(), 200, "close request status");
    assert!(courierust::courierust_h1::wants_close(&resp.headers));
    assert_eq!(resp.body.collect().unwrap().as_ref(), b"/close");

    let resp = client
        .get(&format!("http://{addr}/after-close"))
        .expect("client must recover on a fresh connection");
    assert_eq!(
        resp.body.collect().unwrap().as_ref(),
        b"/after-close",
        "post-close request"
    );
    assert_eq!(stats.snapshot().connections_accepted, 2);
}

/// Replace a connection after GOAWAY without changing the origin or client.
/// Closing the listener after the second GOAWAY also checks failure handling.
fn courierust_h2_client_survives_peer_goaway() {
    use http_body_util::Full;
    use hyper::body::{Bytes as HBytes, Incoming};
    use hyper::service::service_fn;
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use hyper_util::server::conn::auto::Builder as AutoBuilder;
    use std::convert::Infallible;

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let listener = rt
        .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let client = courierust_client(true);
    let base = format!("http://{addr}/goaway");
    let mut listener = listener;
    for expected in [b"initial".as_slice(), b"recovered"] {
        let (shutdown, stopped) = tokio::sync::oneshot::channel();
        let peer = rt.spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let service = service_fn(move |_: hyper::Request<Incoming>| async move {
                Ok::<_, Infallible>(hyper::Response::new(Full::new(HBytes::from_static(
                    expected,
                ))))
            });
            let builder = AutoBuilder::new(TokioExecutor::new()).http2_only();
            let conn = builder.serve_connection(TokioIo::new(stream), service);
            tokio::pin!(conn);
            tokio::select! {
                _ = &mut conn => panic!("connection closed before GOAWAY"),
                _ = stopped => conn.as_mut().graceful_shutdown(),
            }
            // The client may close TCP as soon as it processes GOAWAY.
            let _ = conn.await;
            listener
        });
        let resp = client.get(&base).unwrap();
        assert_eq!(resp.status.as_u16(), 200);
        assert_eq!(resp.body.collect().unwrap().as_ref(), expected);
        shutdown.send(()).unwrap();
        listener = rt.block_on(peer).unwrap();
    }
    assert_eq!(
        client
            .config()
            .stats
            .as_ref()
            .unwrap()
            .snapshot()
            .h2_connections,
        2
    );
    drop(listener);
    assert!(
        client.get(&base).is_err(),
        "closed peer still accepted a request"
    );
}

// ---------------------------------------------------------------------------
// HTTP/3 over QUIC v1 and TLS 1.3
// ---------------------------------------------------------------------------

/// A Courierust HTTP/3 server echoing the request body (or the request
/// path when the body is empty), over QUIC v1 + TLS 1.3.
fn courierust_h3_server() -> Peer {
    let (identity, _) = load_test_identity();
    Peer::courierust(
        ServerConfig {
            http3: true,
            tls: Some(ServerTls {
                identity,
                alpn: vec![b"h3".to_vec()],
                ..Default::default()
            }),
            ..Default::default()
        },
        echo,
    )
}

fn h3_loopback(name: &str, run: impl FnOnce(std::net::SocketAddr, Client)) {
    case(name, || {
        let server = courierust_h3_server();
        let client = courierust_h3_client();
        let stats = client.config().stats.clone().unwrap();
        run(server.address, client);
        drop(server);
        let counts = stats.snapshot();
        assert_eq!(counts.h3_connections, 1);
        assert_eq!(counts.h3_streams_active, 0);
    });
}

/// A Courierust HTTP/3 client pinned to one pooled QUIC connection per
/// authority (the reuse / multiplexing path under test).
fn courierust_h3_client() -> Client {
    let (_, roots) = load_test_identity();
    Client::with_config(ClientConfig {
        http3: true,
        max_connections_per_host: 1,
        stats: Some(Stats::new()),
        connect_timeout: Some(Duration::from_secs(3)),
        read_timeout: Some(Duration::from_secs(10)),
        tls: Some(ClientTls {
            roots,
            verify: true,
            alpn: vec![b"h3".to_vec()],
            now: unix_now(),
            ..Default::default()
        }),
        ..Default::default()
    })
}

/// Accept exactly one QUIC connection. A second request can only succeed
/// when the client reuses it. Keep the HTTP/3 connection alive until the
/// client has read the final response, including its last UDP datagram.
fn courierust_h3_client_to_quinn() {
    use bytes::Buf;

    let tls = rustls_server_config(b"h3");
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
    let config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let _entered = runtime.enter();
    let endpoint = quinn::Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = endpoint.local_addr().unwrap();
    let peer = runtime.spawn(async move {
        let conn = endpoint.accept().await.unwrap().await.unwrap();
        let mut h3 = h3::server::builder()
            .build::<_, bytes::Bytes>(h3_quinn::Connection::new(conn))
            .await
            .unwrap();
        for (method, path, size) in [
            (http::Method::GET, "/path", 0),
            (http::Method::POST, "/echo", 65536),
        ] {
            let request = h3.accept().await.unwrap().unwrap();
            let (head, mut stream) = request.resolve_request().await.unwrap();
            assert_eq!(head.method(), method);
            assert_eq!(head.uri().path(), path);
            let mut body = Vec::with_capacity(size);
            while let Some(mut data) = stream.recv_data().await.unwrap() {
                let n = data.remaining();
                assert!(n <= size - body.len());
                body.extend_from_slice(&data.copy_to_bytes(n));
            }
            assert_eq!(body.len(), size);
            if body.is_empty() {
                body.extend_from_slice(path.as_bytes());
            }
            stream.send_response(http::Response::new(())).await.unwrap();
            stream.send_data(body.into()).await.unwrap();
            stream.finish().await.unwrap();
        }
        (endpoint, h3)
    });
    let client = courierust_h3_client();
    let data: Vec<_> = (0..65536).map(|i| (i % 251) as u8).collect();
    for (path, expected) in [("/path", &b"/path"[..]), ("/echo", data.as_slice())] {
        let url = format!("https://{addr}{path}");
        let response = if path == "/path" {
            client.get(&url)
        } else {
            client.post(&url, data.clone())
        }
        .unwrap();
        assert_eq!(
            response.version,
            courierust::courierust_http::Version::HTTP_3
        );
        assert_eq!(response.status.as_u16(), 200);
        assert_eq!(&response.body.collect().unwrap()[..], expected);
    }
    let _peer = runtime.block_on(peer).unwrap();
}

/// GET path echo and POST body echo over HTTP/3.
fn h3_self_roundtrip(addr: std::net::SocketAddr, client: Client) {
    let resp = client
        .get(&format!("https://{addr}/h3hello"))
        .map_err(|e| format!("h3 GET failed: {e}"))
        .unwrap();
    assert_eq!(resp.status.as_u16(), 200, "h3 GET status");
    assert_eq!(
        resp.body.collect().unwrap().to_str().unwrap(),
        "/h3hello",
        "h3 GET path echo"
    );

    let big: Vec<u8> = (0..4096).map(|i| (i % 251) as u8).collect();
    let resp = client
        .post(&format!("https://{addr}/h3echo"), big.clone())
        .map_err(|e| format!("h3 POST failed: {e}"))
        .unwrap();
    assert_eq!(resp.status.as_u16(), 200, "h3 POST status");
    assert_eq!(
        &resp.body.collect().unwrap()[..],
        &big[..],
        "h3 POST body echo"
    );
}

/// Sequential requests over the pooled H3 connection: the QUIC/TLS
/// handshake is paid once, and every later request rides a fresh stream
/// on the same connection.
fn h3_self_connection_reuse(addr: std::net::SocketAddr, client: Client) {
    for i in 0..20 {
        let path = format!("/reuse/{i}");
        let resp = client
            .get(&format!("https://{addr}{path}"))
            .map_err(|e| format!("h3 reuse request {i} failed: {e}"))
            .unwrap();
        assert_eq!(resp.status.as_u16(), 200, "h3 reuse status {i}");
        assert_eq!(
            resp.body.collect().unwrap().to_str().unwrap(),
            path,
            "h3 reuse path echo {i}"
        );
    }
}

/// A 256 KiB POST body and 256 KiB response over a fresh H3 connection:
/// the body is far larger than the initial congestion window (12 KiB),
/// so it must be delivered in ACK-paced chunks in both directions (the
/// classic place QUIC stacks break).
fn h3_self_large_body_flow_control(addr: std::net::SocketAddr, client: Client) {
    let big: Vec<u8> = (0..(256 * 1024)).map(|i| (i % 253) as u8).collect();
    let resp = client
        .post(&format!("https://{addr}/h3-big"), big.clone())
        .map_err(|e| format!("h3 big POST failed: {e}"))
        .unwrap();
    assert_eq!(resp.status.as_u16(), 200, "h3 big status");
    let body = resp.body.collect().unwrap();
    assert_eq!(
        &body[..],
        &big[..],
        "h3 256 KiB body echo (flow control both directions)"
    );
}

/// Concurrent requests multiplexed over one pooled H3 connection (the
/// QUIC analog of h2's stream multiplexing).
fn h3_self_multiplex_concurrent(addr: std::net::SocketAddr, client: Client) {
    let mut handles = Vec::new();
    for i in 0..16 {
        let client = client.clone();
        let url = format!("https://{addr}/mux/{i}");
        handles.push(std::thread::spawn(move || {
            let resp = client
                .get(&url)
                .map_err(|e| format!("h3 mux request {i} failed: {e}"))
                .unwrap();
            assert_eq!(resp.status.as_u16(), 200, "h3 mux status {i}");
            resp.body.collect().unwrap().to_str().unwrap().to_string()
        }));
    }
    for (i, handle) in handles.into_iter().enumerate() {
        let body = handle.join().unwrap();
        assert_eq!(body, format!("/mux/{i}"), "h3 mux path echo {i}");
    }
}

fn main() {
    println!("courierust vs mainstream HTTP stack — interop validation");
    case(
        "courierust_client_h1_to_hyper_h1",
        courierust_client_h1_to_hyper_h1,
    );
    case(
        "courierust_client_h2c_to_hyper_h2",
        courierust_client_h2c_to_hyper_h2,
    );
    case(
        "hyper_client_h1_to_courierust_h1",
        hyper_client_h1_to_courierust_h1,
    );
    case(
        "hyper_client_h2c_to_courierust_h2",
        hyper_client_h2c_to_courierust_h2,
    );
    case("reqwest_h1_to_courierust_h1", reqwest_h1_to_courierust_h1);
    case("reqwest_h2c_to_courierust_h2", reqwest_h2c_to_courierust_h2);
    case(
        "courierust_h2c_large_body_to_hyper_h2",
        courierust_h2c_large_body_to_hyper_h2,
    );
    case(
        "courierust_h1_slow_reader_to_hyper_h1",
        courierust_h1_slow_reader_to_hyper_h1,
    );
    case(
        "tls_rejects_untrusted_certificate",
        tls_rejects_untrusted_certificate,
    );
    case(
        "tls_rejects_hostname_mismatch",
        tls_rejects_hostname_mismatch,
    );
    case("tls_alpn_downgrade_to_h1", tls_alpn_downgrade_to_h1);
    case("tls_h2_alpn_rejected", tls_h2_alpn_rejected);
    case(
        "courierust_resumes_with_rustls",
        courierust_resumes_with_rustls,
    );
    case(
        "rustls_resumes_with_courierust",
        rustls_resumes_with_courierust,
    );
    case("h1_connection_close_honored", h1_connection_close_honored);
    case(
        "courierust_h2_client_survives_peer_goaway",
        courierust_h2_client_survives_peer_goaway,
    );
    case(
        "courierust_h3_client_to_quinn",
        courierust_h3_client_to_quinn,
    );
    h3_loopback("h3_self_roundtrip", h3_self_roundtrip);
    h3_loopback("h3_self_connection_reuse", h3_self_connection_reuse);
    h3_loopback(
        "h3_self_large_body_flow_control",
        h3_self_large_body_flow_control,
    );
    h3_loopback("h3_self_multiplex_concurrent", h3_self_multiplex_concurrent);

    let failures = FAILURES.load(Ordering::SeqCst);
    if failures == 0 {
        println!("INTEROP|all_cases_passed");
    } else {
        println!("INTEROP|{failures} case(s) FAILED");
        std::process::exit(1);
    }
}

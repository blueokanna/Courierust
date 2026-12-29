//! HTTP/2 admission, per-stream deadlines and receive-window conservation.

use courierust::courierust_body::{channel, Body, BodySender};
use courierust::courierust_client::{Client, ClientConfig};
use courierust::courierust_http::{Method, Request, Response};
use courierust::courierust_net::stats::Stats;
use courierust::courierust_server::{Server, ServerConfig, ServerHandle};
use courierust::{Bytes, ErrorKind};
use std::sync::{mpsc, Arc};
use std::time::Duration;

const WAIT: Duration = Duration::from_secs(5);

struct Peer {
    base: String,
    held: mpsc::Receiver<BodySender>,
    server: Option<ServerHandle>,
}

impl Peer {
    fn new(limit: u32) -> Self {
        let server = Server::bind_with_config(
            "127.0.0.1:0",
            ServerConfig {
                http2: true,
                event_driven: false,
                threads: 4,
                h2_max_concurrent_streams: limit,
                ..Default::default()
            },
        )
        .unwrap();
        let base = format!("http://{}", server.local_addr().unwrap());
        let (tx, held) = mpsc::channel();
        let handle = server
            .serve_background(move |req: Request<Body>| {
                let mut response = Response::<Body>::with_status(200.into());
                response.body = match req.uri.as_str() {
                    "/hold" => {
                        let (sender, body) = channel();
                        tx.send(sender).unwrap();
                        body
                    }
                    "/large" => Body::Bytes(Bytes::from(vec![42; 2 * 1024 * 1024])),
                    "/partial" => Body::Bytes(Bytes::from(vec![37; 192 * 1024])),
                    _ => Body::from("ok"),
                };
                response
            })
            .unwrap();
        Self {
            base,
            held,
            server: Some(handle),
        }
    }

    fn client(&self, cap: usize, timeout: Duration) -> (Client, Arc<Stats>) {
        let stats = Stats::new();
        let client = Client::with_config(ClientConfig {
            http2: true,
            max_connections_per_host: cap,
            read_timeout: Some(timeout),
            stats: Some(stats.clone()),
            ..Default::default()
        });
        (client, stats)
    }

    fn hold(&self, client: &Client, timeout: Duration) -> (Body, BodySender) {
        let response = client
            .request(&format!("{}/hold", self.base), Method::GET)
            .timeout(timeout)
            .send()
            .unwrap();
        (response.body, self.held.recv_timeout(WAIT).unwrap())
    }

    fn fast(&self, client: &Client) {
        assert_eq!(
            client
                .get(&format!("{}/fast", self.base))
                .unwrap()
                .text()
                .unwrap(),
            "ok"
        );
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        let server = self.server.take().unwrap();
        server.stop();
        server.join().unwrap();
    }
}

#[test]
fn a_response_head_does_not_free_a_stream_slot() {
    for (limit, connections) in [(1, 2), (2, 1)] {
        let peer = Peer::new(limit);
        let (client, stats) = peer.client(2, WAIT);
        let (body, sender) = peer.hold(&client, WAIT);
        peer.fast(&client);
        let counts = stats.snapshot();
        assert_eq!(counts.h2_connections, connections);
        assert_eq!(counts.h2_streams_active_peak, 2);
        assert_eq!(counts.h2_streams_per_connection_peak, limit as usize);
        sender.send_bytes(b"end").unwrap();
        drop(sender);
        assert_eq!(&*body.collect().unwrap(), b"end");
    }
}

#[test]
fn a_dropped_idle_response_cancels_without_waiting_for_more_data() {
    let peer = Peer::new(1);
    let (client, stats) = peer.client(1, WAIT);
    let (body, _sender) = peer.hold(&client, Duration::from_secs(30));
    drop(body);
    peer.fast(&client);
    assert_eq!(stats.snapshot().h2_connections, 1);
    assert_eq!(stats.snapshot().h2_streams_timed_out, 0);
}

#[test]
fn queue_time_counts_towards_headers_and_expires_only_the_waiter() {
    let peer = Peer::new(1);
    let (client, stats) = peer.client(1, WAIT);
    let (body, sender) = peer.hold(&client, WAIT);
    let error = client
        .request(&format!("{}/fast", peer.base), Method::GET)
        .timeout(Duration::from_millis(120))
        .send()
        .unwrap_err();
    assert_eq!(error.kind, ErrorKind::Timeout);
    assert_eq!(stats.snapshot().h2_streams_total, 1);
    sender.send_bytes(b"original").unwrap();
    drop(sender);
    assert_eq!(&*body.collect().unwrap(), b"original");
    peer.fast(&client);
    assert_eq!(stats.snapshot().h2_connections, 1);
}

#[test]
fn a_waiter_gets_the_full_read_interval_after_admission() {
    let peer = Peer::new(1);
    let (client, stats) = peer.client(1, WAIT);
    let (original, sender) = peer.hold(&client, WAIT);
    let interval = Duration::from_millis(1200);
    std::thread::scope(|scope| {
        let queued = scope.spawn(|| {
            client
                .request(&format!("{}/hold", peer.base), Method::GET)
                .timeout(interval)
                .send()
                .unwrap()
        });
        std::thread::sleep(Duration::from_millis(750));
        assert!(!queued.is_finished());
        drop(sender);
        original.collect().unwrap();
        let response = queued.join().unwrap();
        let sender = peer.held.recv_timeout(WAIT).unwrap();
        std::thread::sleep(Duration::from_millis(750));
        sender.send_bytes(b"complete").unwrap();
        drop(sender);
        assert_eq!(response.text().unwrap(), "complete");
    });
    assert_eq!(stats.snapshot().h2_connections, 1);
}

#[test]
fn explicit_close_bypasses_upgrade_and_preserves_the_existing_h2c_connection() {
    use courierust::courierust_http::Version;
    let peer = Peer::new(4);
    let stats = Stats::new();
    let client = Client::with_config(ClientConfig {
        http2: true,
        h2c_upgrade: true,
        max_connections_per_host: 1,
        read_timeout: Some(WAIT),
        stats: Some(stats.clone()),
        ..Default::default()
    });
    let url = format!("{}/fast", peer.base);
    for close in [true, false, true, false] {
        let response = if close {
            client
                .request(&url, Method::GET)
                .header("connection", "close")
                .send()
        } else {
            client.get(&url)
        }
        .unwrap();
        if close {
            assert_eq!(response.version, Version::HTTP_11);
            assert!(courierust::courierust_h1::wants_close(&response.headers));
        } else {
            assert_eq!(response.version, Version::HTTP_2);
        }
        assert_eq!(response.text().unwrap(), "ok");
    }
    let counts = stats.snapshot();
    assert_eq!(counts.h2_connections, 1);
    assert_eq!(counts.h2_streams_total, 2);
}

#[test]
fn declined_upgrade_keeps_the_request_timeout_for_the_http1_body() {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    let peer = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket.set_read_timeout(Some(WAIT)).unwrap();
        let mut reader = BufReader::new(&socket);
        let mut fields = Vec::new();
        for line in reader.by_ref().lines() {
            let line = line.unwrap();
            if line.is_empty() {
                break;
            }
            fields.push(line.to_ascii_lowercase());
        }
        assert!(fields.iter().any(|line| line == "upgrade: h2c"));
        assert_eq!(
            fields
                .iter()
                .filter(|line| line.starts_with("content-length:"))
                .count(),
            1
        );
        let mut body = [0; 3];
        reader.read_exact(&mut body).unwrap();
        assert_eq!(&body, b"abc");
        socket
            .write_all(
                b"HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\no",
            )
            .unwrap();
        // Hold back the last byte until the request times out. Bound the
        // wait independently so a reset to the pool timeout fails the test.
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let _ = socket.read(&mut [0]);
    });
    let client = Client::with_config(ClientConfig {
        http2: true,
        h2c_upgrade: true,
        read_timeout: Some(WAIT),
        ..Default::default()
    });
    let result = client
        .request(&url, Method::PUT)
        .header("content-length", "3")
        .body("abc")
        .timeout(Duration::from_millis(250))
        .send();
    peer.join().unwrap();
    assert_eq!(result.unwrap_err().kind, ErrorKind::Timeout);
}

#[test]
fn h2c_upgrade_stream_one_obeys_the_request_interval() {
    let peer = Peer::new(1);
    let client = Client::with_config(ClientConfig {
        http2: true,
        h2c_upgrade: true,
        max_connections_per_host: 1,
        read_timeout: Some(WAIT),
        ..Default::default()
    });
    let (body, _sender) = peer.hold(&client, Duration::from_millis(250));
    let stream = body.into_stream().unwrap();
    assert_eq!(
        stream
            .recv_timeout(Duration::from_secs(2))
            .unwrap()
            .unwrap_err()
            .kind,
        ErrorKind::Timeout
    );
    peer.fast(&client);
}

#[test]
fn progress_uses_the_request_timeout_after_headers_and_data() {
    let peer = Peer::new(1);
    let short = Duration::from_millis(250);
    let (client, stats) = peer.client(1, WAIT);
    let (body, sender) = peer.hold(&client, short);
    sender.send_bytes(b"start").unwrap();
    let stream = body.into_stream().unwrap();
    assert_eq!(&*stream.recv_timeout(WAIT).unwrap().unwrap(), b"start");
    let error = stream
        .recv_timeout(Duration::from_secs(2))
        .unwrap()
        .unwrap_err();
    assert_eq!(error.kind, ErrorKind::Timeout);
    assert_eq!(stats.snapshot().h2_streams_timed_out, 1);
    peer.fast(&client);

    let (client, _) = peer.client(1, short);
    let (body, sender) = peer.hold(&client, WAIT);
    std::thread::sleep(short * 2);
    sender.send_bytes(b"still open").unwrap();
    drop(sender);
    assert_eq!(&*body.collect().unwrap(), b"still open");
}

#[test]
fn an_unread_body_is_flow_controlled_while_another_download_completes() {
    let peer = Peer::new(2);
    let (client, stats) = peer.client(1, WAIT);
    let url = format!("{}/large", peer.base);
    let slow = client.get(&url).unwrap();
    let fast = client.get(&url).unwrap().bytes().unwrap();
    assert_eq!(fast.len(), 2 * 1024 * 1024);
    assert_eq!(stats.snapshot().h2_streams_active, 1);
    assert_eq!(slow.bytes().unwrap(), fast);
    assert_eq!(stats.snapshot().h2_connections, 1);
}

#[test]
fn completed_unread_responses_hold_connection_credit_until_consumed_or_dropped() {
    let peer = Peer::new(8);
    let (client, stats) = peer.client(1, WAIT);
    let mut responses = Vec::new();
    for _ in 0..6 {
        responses.push(client.get(&format!("{}/partial", peer.base)).unwrap());
    }
    // Six bodies exceed the connection budget even though each fits the
    // stream window. At least one stream must still be waiting for credit.
    assert!(stats.snapshot().h2_streams_active >= 1);
    let last = responses.pop().unwrap();
    drop(responses);
    assert_eq!(&*last.bytes().unwrap(), &vec![37; 192 * 1024]);
    peer.fast(&client);
    assert_eq!(stats.snapshot().h2_connections, 1);
}

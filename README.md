# Courierust - [中文文档](https://github.com/blueokanna/Courierust/blob/main/README_CN.md)

<p align="center">
  <img src="https://raw.githubusercontent.com/blueokanna/Courierust/main/assets/Courierust.png" alt="High-performance, self-contained Rust networking stack" width="20%">
</p>

> Courierust is a Rust networking stack for HTTP/1.1, HTTP/2, HTTP/3, WebSocket and gRPC with no third-party dependencies.

> The [wiki](https://github.com/blueokanna/Courierust/wiki) contains guides in English and Chinese.

The protocol core builds with `no_std + alloc`. The default `std` feature adds a work-stealing thread pool, TCP and UDP transports, TLS 1.2 and 1.3, streaming bodies, the client and server runtimes, WebSocket upgrade and gRPC.

## Architecture

- The protocol core provides codecs, compression tables, stream state and flow control. Applications supply an allocator and can drive these components with their own transport.
- The default TCP server parks idle and incomplete plain HTTP/1 requests on a readiness poller. A server worker drives each HTTP/2 connection and multiplexes its streams. Streams share connection credit and socket bandwidth.
- A client and its clones share pools. Each HTTP/2 or HTTP/3 connection has one driver that owns its protocol state. The HTTP/3 server routes UDP datagrams by connection ID and dispatches completed requests to a worker pool.

## Features

### Protocol core (`no_std + alloc`)

- **HTTP/1.1** uses `courierust_http` for messages and `courierust_h1` for parsing and serialization. It supports persistent connections, chunked transfer and `100-continue`.
- **HTTP/2** (RFC 9113) provides frame codecs, stream state transitions, connection and stream windows, and batched credit updates. The scheduler accepts the RFC 9218 `Priority` field and `PRIORITY_UPDATE` frames.
- **HTTP/3 and QPACK** (RFC 9114 and RFC 9204) include framing, stream roles, static and dynamic tables, encoder and decoder instructions, and blocked field sections through `courierust_h3::QpackConnection`.
- **HPACK** (RFC 7541) uses a 61-entry static table and a dynamic table per direction. HPACK and QPACK share read-only Huffman tables generated at compile time. Each symbol requires one to four lookups. Tests include Appendix C.2–C.6.
- **Fingerprint profiles** describe TLS ClientHello parameters, JA3 and JA4 values, HTTP/2 SETTINGS, the initial `WINDOW_UPDATE` and field order.

### std networking layer

- **Work queues** (`courierust_pool`). `WorkQueue<T, N>` stores jobs inline. `PermitPool` shares a capacity limit for jobs, connections or bytes. Both work without `std`, including on targets without pointer atomics. With `std`, `ThreadPool` sends external jobs to a FIFO and keeps nested jobs local. Idle workers take the oldest job from peers. `try_spawn` reserves capacity until completion and returns rejected closures intact. `join()` waits for nested work.
- **Client** (`courierust_client`) pools persistent HTTP/1.1 connections by authority and transport.
  - HTTP/2 stream admission follows the peer's `SETTINGS_MAX_CONCURRENT_STREAMS`. HTTP/3 uses pooled QUIC connections for HTTPS when `http3` is enabled.
  - Configurable redirects, transport retries, timeouts and default headers. A 303 selects GET. A 301 or 302 changes POST to GET.
- **Server** (`courierust_server`) classifies incoming TCP connections and dispatches ready HTTP/1.1 connections in batches. TLS and HTTP/2 connections run on the blocking worker pool. HTTP/3 uses a UDP event loop.
- **WebSocket** supports HTTP/1.1 Upgrade, RFC 6455 framing, `permessage-deflate`, Origin and subprotocol checks, Ping/Pong and a bounded send queue. See the [WebSocket guide](https://github.com/blueokanna/Courierust/blob/main/src/courierust_ws/README.md) and [benchmarks](https://github.com/blueokanna/Courierust/blob/main/benches/WS_BENCHMARK.md).
- **gRPC** (`courierust_grpc`) supports unary, client-streaming, server-streaming and bidirectional calls over HTTP/2. The module includes a protobuf codec, code generation, gzip negotiation, deadlines, metadata, interceptors, round-robin DNS targets and the `grpc.health.v1.Health` service.
- **Streaming bodies** (`courierust_body`) support producer notifications through `Body::Stream` and raw receivers through `Body::Channel`.

## Scheduling and resource limits

### WUCS — Weighted-Urgency Calendar Scheduler (RFC 9218)

The HTTP/2 scheduler assigns a byte quantum to each of the eight RFC 9218 urgency levels. Each level serves incremental streams in round-robin order and non-incremental streams in enqueue order. It alternates between the two classes when both have data. Selecting the next stream takes a constant number of bucket scans.

A `Priority { urgency, incremental }` can be parsed from the `Priority` header / `PRIORITY_UPDATE` frame, or passed directly via `Client::execute_priority`.

### HTTP/2 client admission and flow control

`max_connections_per_host` applies separately to each authority and transport. It limits cached idle HTTP/1 connections and counts both established and opening HTTP/2 or HTTP/3 connections available to the pool. A value of zero disables HTTP/1 caching and allows one connection per multiplexed pool. Cleartext HTTP/2 and TLS use separate pools.

The HTTP/2 pool first looks for a connection with stream capacity, preferring an idle one. It opens another connection when all candidates lack capacity and the pool has room. At the cap, the driver queues up to 1,024 requests awaiting a stream slot. Receiving response headers keeps the slot occupied until the stream closes. `Stats::h2_streams_active_peak` measures the aggregate peak across connections using that `Stats` instance. `h2_streams_per_connection_peak` measures the highest count on one connection.

`RequestBuilder::timeout` overrides `read_timeout` for one request. Waiting for peer SETTINGS or a free stream slot in the driver counts toward the first HTTP/2 deadline. Final headers and each nonempty DATA frame restart the full interval. This also applies to stream 1 after an h2c upgrade. An expired request leaves other streams usable.

The client advertises a **256 KiB stream window** and a **1 MiB connection window**. Reading or discarding chunks releases credit in batches. Completed responses retain their share of the connection budget until read or dropped. Dropping an unfinished body requests cancellation. Drain or drop unused responses promptly, since several unread bodies can exhaust the shared window.

The budget covers queued DATA payloads. Channel entries, headers, TLS buffers, decoded content and data retained by the application consume additional memory. `max_body` limits individual responses. Extracting or explicitly borrowing a raw `mpsc::Receiver` bypasses consumption tracking for that stream. Use `ChannelStream` receive methods, iterators or `Body::collect_limited` to preserve backpressure.

### Allocation and replay

Lowercase static header names are borrowed, short dynamic names are stored inline, and longer names share storage across clones. HTTP/1 serialization borrows ordered fields, including duplicates. With `max_redirects = 0` the client skips the redirect header snapshot. Eligible retries share `Bytes` storage and move the original request into the last attempt. Streaming bodies are single-use.

Reusing an established HTTPS connection skips the TLS connector cache. New TCP connections can reuse a connector for the same host and port. Cloned `RootStore` values share the certificate data until a clone adds a trust anchor. Cloned `Identity` values share the validated certificate chain and private key across TCP and QUIC handshakes.

### HTTP/3 buffering and scheduling

After address resolution, one deadline covers request body collection, connection and stream admission, the QUIC handshake and the response. It defaults to 60 seconds when neither request nor client specifies an interval. The caller buffers uploads before reserving a connection, so a stalled producer leaves the shared driver available. Large sends reuse the body in `Bytes`. The receiver validates frames in its reassembly buffer and compacts the DATA payloads in place at stream completion.

Datagrams and worker completions enqueue the affected connection once. An ordered timer set holds at most one deadline per parked connection for handshake, idle expiry, ACK, loss recovery, path validation and pending sends. Requests waiting for a handler resume in round-robin order as worker capacity becomes available. QUIC credit updates remain pending until the packet is sent.

Uploads and responses rotate after each chunk, with up to 256 message packets per send pass. Server GOAWAY stops new requests on that connection. Streams below its cutoff may finish. See the [HTTP/3 guide](https://github.com/blueokanna/Courierust/blob/main/src/courierust_h3/README.md) for buffer limits and cancellation behavior.

### TCP readiness and worker notifications

The event loop uses Winsock `WSAPoll` or POSIX `poll` to monitor client sockets and a loopback wake socket. It queues up to 16 ready connection IDs per batch and signals one waiting worker per batch. Workers publish completions before waking the loop. A single wake can cover several completions. When no client socket is registered, the loop waits directly on the control channel.

`ServerHandle::stop()` signals the TCP accept loop and both reactors. `join()` waits for the server to release its TCP listener and HTTP/3 UDP socket. An HTTP/3 handler already running can finish later. Its result is discarded.

The event loop parks incomplete cleartext HTTP/1 requests and reaps connections idle for `idle_timeout`. Each TCP listener applies `max_connections` before queueing and retains the slot through TLS, HTTP/2, WebSocket and tunnel handoffs.

The loop unregisters descriptors before closing them. On wait failure it rebuilds the wait set, backs off and increments `Stats::event_wait_errors`. With `COURIERUST_H1_TRACE=1`, both HTTP/1.1 drivers log completed handler responses with parsing, handler and write intervals. The event driver also measures the wait from readiness dispatch to worker pickup. [Server guide](https://github.com/blueokanna/Courierust/blob/main/src/courierust_server/README.md)

## Protocol validation and trust

- **HTTP/1 response boundaries.** The client enforces `max_header_list`, accepts at most 32 informational responses before the final response, and rejects unsolicited protocol upgrades. Connections with unread HTTP or TLS data are excluded from the pool. Once any response bytes arrive, a later failure cannot trigger the stale-connection retry.
- **HTTP/1 framing.** Both server parsers share chunk-size and framing rules. They reject conflicting `Content-Length` values and malformed transfer-coding lists. In a chunked request, `chunked` must occur once and last.
- **TLS records.** The record layer checks ciphertext length, authentication, padding and content type. The decrypted handshake buffer is limited to 16 MiB. The default TCP handshake timeout is 10 seconds. A transport close without `close_notify` reports `UnexpectedEof` when reading to EOF, including close-delimited HTTPS bodies.
- **Server identity.** Certificate verification checks the chain, validity period, hostname or IP address, usage constraints and trust anchor. Keep `verify` enabled. Disabling it removes server identity verification and permits impersonation.
- **HTTP/2.** The decoder checks HPACK integer bounds, dynamic table updates, decoded field sizes and Huffman padding. HTTP/2 checks stream state, flow-control windows and body lengths. Stream errors and connection errors have different scopes.
- **Redirects.** Cross-origin redirects remove `Authorization`, `Proxy-Authorization` and `Cookie` from the forwarded headers. A configured cookie jar can add cookies for the new origin.
- **WebSocket.** The handshake validates the key, version, upgrade tokens and origin policy. The default is `OriginPolicy::SameOrigin`. Forwarded address and scheme headers are accepted only from configured trusted proxies. Frame, message, fragment and send-queue limits are configurable. Applications remain responsible for authentication and authorization.

## Quick start

### Client

```rust,no_run
use courierust::courierust_client::Client;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let client = Client::new();

    // GET
    let resp = client.get("http://127.0.0.1:8080/")?;
    println!(
        "status={} body={}",
        resp.status,
        String::from_utf8_lossy(&resp.body.collect()?)
    );

    // POST
    let resp = client.post("http://127.0.0.1:8080/submit", "hello".as_bytes())?;
    println!("status={}", resp.status);
    Ok(())
}
```

The following client uses HTTP/2 prior knowledge over cleartext TCP and assigns a priority to one request.

```rust,no_run
use courierust::courierust_body::Body;
use courierust::courierust_client::{Client, ClientConfig};
use courierust::courierust_h2::priority::Priority;
use courierust::courierust_http::method::Method;
use courierust::courierust_http::request::Request;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut cfg = ClientConfig::default();
    cfg.http2 = true; // h2c prior knowledge

    let client = Client::with_config(cfg);
    let prio = Priority { urgency: 1, incremental: true };
    let req: Request<Body> = Request::new(Method::from("GET"), "/api");
    let resp = client.execute_priority("http://127.0.0.1:8080/api", req, prio)?;
    println!("status={}", resp.status);
    Ok(())
}
```

### Server

```rust,no_run
use courierust::courierust_body::Body;
use courierust::courierust_http::request::Request;
use courierust::courierust_http::response::Response;
use courierust::courierust_server::{Server, ServerConfig};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut cfg = ServerConfig::default();
    cfg.http2 = true; // serves h2c and h1.1 on the same port
    let server = Server::bind_with_config("127.0.0.1:8080", cfg)?;

    server.serve(|req: Request<Body>| -> Response<Body> {
        let mut resp = Response::with_status(200.into());
        resp.body = Body::Bytes(format!("path: {}", req.uri.as_str()).into());
        resp
    })?;
    Ok(())
}
```

### gRPC

```rust,no_run
use courierust::courierust_bytes::Bytes;
use courierust::courierust_grpc::{GrpcClient, GrpcServer};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let server = GrpcServer::bind(
        "127.0.0.1:50051",
        |method: &str, req: Bytes| -> courierust::Result<Bytes> {
            Ok(Bytes::from(format!(
                "echo({method}): {}",
                String::from_utf8_lossy(&req)
            )))
        },
    )?;
    let _handle = server.serve_background()?;

    let client = GrpcClient::new("http://127.0.0.1:50051")?;
    let reply = client.call("helloworld.Greeter/SayHello", Bytes::from("world"))?;
    println!("{}", String::from_utf8_lossy(&reply));
    Ok(())
}
```

### WebSocket

Set `WS_URL` to a `wss://` echo endpoint whose certificate is trusted by the platform. The WebSocket client uses HTTP/1.1 Upgrade.

```rust,no_run
use courierust::courierust_client::{ClientConfig, TlsSettings};
use courierust::courierust_client::ws::WebSocket;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = ClientConfig {
        tls: Some(TlsSettings::with_system_roots().map_err(|e| e.to_string())?),
        ..Default::default()
    };
    let mut ws = WebSocket::connect(&std::env::var("WS_URL")?, &config)?;
    ws.send_text("hello")?;
    println!("{:?}", ws.read_message()?);
    ws.close(1000, "done")?;
    Ok(())
}
```

`Handler::websocket` returns `WsUpgradeReply::Accept(service)` for WebSocket routes. `WsUpgradeReply::Pass` leaves the request with the HTTP handler, so HTTP and WebSocket can share a port.

```rust
use courierust::courierust_body::Body;
use courierust::courierust_http::request::Request;
use courierust::courierust_http::response::Response;
use courierust::courierust_server::ws::{WsConn, WsData, WsService, WsUpgradeReply};
use courierust::courierust_server::Handler;
use std::sync::Arc;

struct Echo;

impl WsService for Echo {
    fn on_message(&self, conn: &mut WsConn, msg: WsData) {
        match msg {
            WsData::Text(t) => { let _ = conn.send_text(&t); }
            WsData::Binary(b) => { let _ = conn.send_binary(&b); }
        }
    }
}

struct App;

impl Handler for App {
    fn handle(&self, req: Request<Body>) -> Response<Body> {
        let mut resp = Response::with_status(200.into());
        resp.body = Body::Bytes(format!("path: {}", req.uri.as_str()).into());
        resp
    }

    fn websocket(&self, req: &Request<Body>) -> WsUpgradeReply {
        if req.uri.path() == "/ws" { WsUpgradeReply::Accept(Arc::new(Echo)) }
        else { WsUpgradeReply::Pass }
    }
}

fn main() {
    let _app = App;
}
```

`cargo run --example ws_echo` runs a local client and server. `cargo run --example ws_client` covers subprotocols, Origin, compression and read deadlines.

## HTTPS (built-in TLS 1.2 + TLS 1.3)

The example starts a local HTTPS server and verifies its identity before issuing an HTTP/2 request. `cert.pem` must contain a valid certificate chain for the IP address `127.0.0.1`, `key.pem` its matching private key and `ca.pem` the trusted CA certificate. The client uses the system time when creating its TLS settings.

```rust,no_run
use courierust::courierust_body::Body;
use courierust::courierust_client::{Client, ClientConfig, TlsSettings as ClientTls};
use courierust::courierust_http::{Request, Response, Version};
use courierust::courierust_server::{Server, ServerConfig, TlsSettings as ServerTls};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let server_cfg = ServerConfig {
        http2: true,
        tls: Some(ServerTls::from_pem_file("cert.pem", "key.pem")
            .map_err(|e| e.to_string())?),
        ..Default::default()
    };

    let mut roots = courierust::courierust_tls::RootStore::new();
    roots.add_pem_file("ca.pem").map_err(|e| e.to_string())?;
    let client = Client::with_config(ClientConfig {
        http2: true,
        tls: Some(ClientTls {
            roots,
            verify: true,
            alpn: vec![b"h2".to_vec()],
            ..Default::default()
        }),
        ..Default::default()
    });
    let server = Server::bind_with_config("127.0.0.1:0", server_cfg)?;
    let url = format!("https://{}/", server.local_addr()?);
    let handle = server.serve_background(|_: Request<Body>| {
        Response::<Body>::with_status(200.into())
    })?;
    let response = client.get(&url)?;
    assert_eq!(response.version, Version::HTTP_2);
    assert_eq!(response.status.as_u16(), 200);
    response.body.collect()?;
    drop(client);
    handle.stop();
    handle.join()?;
    Ok(())
}
```

| Version | Key exchange | Record protection |
|---|---|---|
| TLS 1.3 (RFC 8446) | X25519 | AES-128-GCM, AES-256-GCM or ChaCha20-Poly1305 |
| TLS 1.2 (RFC 5246 and RFC 8422) | ECDHE on P-256, also X25519 as a client, with RSA or ECDSA authentication | AES-128-GCM, AES-256-GCM or ChaCha20-Poly1305 |

`TlsSettings::min_version` and `max_version` default to `Tls12..=Tls13`. Set both to `Tls13` to require TLS 1.3. The implementation checks downgrade markers as specified in RFC 8446 §4.1.3. TLS 1.3 over TCP supports ticket-based 1-RTT resumption with `psk_dhe_ke`. Early data is disabled.

`Client::new()` leaves TLS unconfigured. `Client::with_system_roots()` and `Client::with_tls_roots(roots)` enable HTTP/2 and require ALPN `h2` over TLS. For HTTP/1.1 over TLS, set `http2 = false` and offer only `http/1.1`. HTTP/3 requires QUIC and ALPN `h3`.

The `https`, `h3` and `grpc_streaming` examples cover certificate setup, QUIC connection reuse, large responses, concurrent requests, streaming RPCs and deadlines. Run an example with `cargo run --example h3`.

## TLS and HTTP/2 fingerprint profiles

The built-in Chrome profile provides a fixed set of ClientHello parameters and HTTP/2 settings. The values below refer to that profile. Browser releases and server negotiation can change the observed fingerprint.

```rust
use courierust::courierust_fingerprint::{chrome_tls_profile, h2::ChromeH2Fingerprint, ja3_hash, ja4};
use courierust::courierust_hpack::HeaderField;

fn main() {
    let profile = chrome_tls_profile();
    assert_eq!(ja3_hash(&profile), "23c2f821fd77de621da85a7d154567cb");
    assert_eq!(ja4(&profile), "t13d1516h2_8daaf6152771_806a8c22fdea");

    // HTTP/2 side: the Chrome-shaped SETTINGS, the connection WINDOW_UPDATE
    // and the header order.
    let fp = ChromeH2Fingerprint::chrome();
    let settings = fp.settings_entries(); // the 5 SETTINGS entries, in Chrome's order
    assert_eq!(settings.len(), 5);
    let _window_update = fp.connection_window_update; // Chrome's ~12 MiB connection WINDOW_UPDATE

    let fields: Vec<HeaderField> = Vec::new();
    let ordered = courierust::courierust_fingerprint::h2::order_headers_chrome(&fields);
    assert!(ordered.is_empty());
}
```

## no_std usage

Disable default features in `Cargo.toml` to build the protocol core without `std`.

```toml
[dependencies]
courierust = { version = "1.1", default-features = false }
```

Building with `--no-default-features` includes the protocol core and QPACK connection state. Socket drivers, clocks, TLS, client and server runtimes require `std`, enabled by default.

The core also builds on targets without atomic read-modify-write operations, including `thumbv6m-none-eabi`. Shared byte buffers and WebSocket close flags use `Rc` and `Cell` where atomics are unavailable. These values cannot be sent between threads. Targets with atomics retain thread-safe sharing. An allocator is still required.

For a `no_std` WebSocket client, use `FrameWriter::with_mask_generator` with a stateful callback backed by the platform's cryptographic random source. Each frame requests a fresh key; callback errors abort the frame without falling back to a predictable mask. `MaskSource::Fixed` is for tests and fuzzing only. The `std` random-mask path also fails if initial OS entropy is unavailable.

CI checks both freestanding targets, tests the core without default features and verifies Rust 1.78 compatibility.

```bash
cargo check --locked --no-default-features --target thumbv6m-none-eabi
cargo check --locked --no-default-features --target x86_64-unknown-none
cargo test --locked --no-default-features --lib
```


## Limitations

| Area | Operational constraint |
|---|---|
| HTTP/3 | Requires HTTPS, UDP, TLS 1.3, X25519 and ALPN `h3`. Proxy transport, 0-RTT and automatic TCP fallback are unsupported. |
| TLS | Supply trust anchors or load the platform store. HTTP/2 over TLS requires ALPN `h2`. TLS 1.3 supports ticket-based 1-RTT resumption. TLS 1.2 resumption and post-handshake authentication are unsupported. Client authentication requires TLS 1.3 over TCP. |
| TCP workers | The default `event_driven` mode parks idle cleartext HTTP/1.1 and upgraded WebSocket connections. TLS and HTTP/2 use a worker per connection. A blocking HTTP/2 handler can delay other streams on that connection. Setting `event_driven = false` assigns a worker to every accepted TCP connection. |
| Request bodies | The HTTP/1.1 client and the initial h2c Upgrade request require a buffered body. Established HTTP/2 connections support streaming uploads. HTTP/3 collects both request and response bodies under `max_body`. |
| gRPC | The server buffers complete requests and uses unbounded internal message channels. Applications must bound outstanding messages. The reflection module supports service listing and descriptor lookup by file or symbol. |
| WebSocket | Uses HTTP/1.1 Upgrade. HTTP/2 extended CONNECT (RFC 8441) is unsupported. Keep event callbacks short and use `WsConn::sender()` from another thread for bulk delivery. |

## Layout

Every public module is prefixed with the crate's name (`courierust_`) so no
module path collides with a third-party crate (e.g. `h2`, `http`, `bytes`,
`grpc`, `tls`):

```mermaid
flowchart TB

    %% ==================================================
    %% Protocol core: no_std + alloc, zero dependencies
    %% ==================================================
    subgraph CORE["no_std + alloc · protocol core (zero deps)"]
        direction LR

        HTTP["courierust_http<br/>HTTP message model"]
        H1["courierust_h1<br/>HTTP/1.1 wire codec"]
        HPACK["courierust_hpack<br/>HPACK"]
        H2["courierust_h2<br/>HTTP/2"]
        QUIC["courierust_quic<br/>QUIC v1"]
        H3["courierust_h3<br/>HTTP/3"]
        WS["courierust_ws<br/>WebSocket (RFC 6455 / 7692)"]
        DEFLATE["courierust_deflate<br/>DEFLATE · gzip"]
        FP["courierust_fingerprint<br/>JA3 · JA4 · Chrome H2"]
        CRYPTO["courierust_crypto<br/>MD5 · SHA-1 · SHA-256 · Base64"]
        BYTES["courierust_bytes<br/>Bytes · BytesMut"]
        IO["courierust_io<br/>Read · Write traits"]
        ERR["courierust_error<br/>unified error"]
        QUEUE["courierust_pool<br/>WorkQueue"]
    end

    %% ==================================================
    %% Runtime: std only
    %% ==================================================
    subgraph RUNTIME["std · runtime & services"]
        direction LR

        TLS["courierust_tls<br/>TLS 1.2 / 1.3"]
        NET["courierust_net<br/>TCP · poller"]
        POOL["courierust_pool<br/>work-stealing pool"]
        BODY["courierust_body<br/>channel-backed body"]
        CLIENT["courierust_client<br/>h1 pool · h2/h3 drivers · ws client"]
        SERVER["courierust_server<br/>event scheduler · ws upgrade"]
        GRPC["courierust_grpc<br/>gRPC"]
    end

    %% ==================================================
    %% Dependencies
    %% ==================================================
    HTTP --> H1
    HPACK -.-> H2
    QUIC --> H3
    DEFLATE -.-> WS
    CRYPTO -.-> FP

    BYTES -.-> HTTP
    BYTES -.-> H1
    BYTES -.-> H2
    BYTES -.-> H3
    IO -.-> NET
    QUEUE --> POOL

    H1 --> CLIENT
    H1 --> SERVER
    H2 --> CLIENT
    H2 --> GRPC
    H3 --> CLIENT
    TLS --> CLIENT
    TLS --> SERVER
    NET --> CLIENT
    NET --> SERVER
    POOL --> SERVER
    BODY --> CLIENT
    BODY --> SERVER

    classDef core font-weight:bold;
    classDef runtime font-weight:bold;

    class HTTP,H1,HPACK,H2,QUIC,H3,WS,DEFLATE,FP,CRYPTO,BYTES,IO,ERR,QUEUE core;
    class TLS,NET,POOL,BODY,CLIENT,SERVER,GRPC runtime;
```

## Benchmarks

The `benches/` workspace measures throughput, latency and allocations. Each suite defines its sampling method and reported percentiles.

- HTTP/1.1 client rows (`layer=client`) compare GETs that return 1 KiB from the same Hyper server with one and eight workers. Server rows (`layer=server`) use one reqwest worker to retrieve 1 KiB and 64 KiB responses from both servers. `BENCH_H1_ONLY=1` selects these comparisons. Separate probes measure idle heap, normal request latency during slow uploads and the absolute header deadline.
- HTTP/2 multiplexing and admission under different Hyper SETTINGS limits, payloads, connection caps and worker counts. The sweep records actual open-stream peaks and time spent waiting for stream slots.
- HTTP/3 fresh and reused QUIC connections through a UDP relay, with measured RTT and drop counts for each concurrency and network profile. The same matrix runs against a local peer or a remote peer on a second runner.
- TLS 1.2 and 1.3 comparisons against rustls with AWS-LC hold verification, ALPN, cipher and key exchange fixed. Full handshakes include TCP setup with resumption disabled. Established connections measure echo and one-way transfers separately. `BENCH_TLS_DIAGNOSTICS=1` records both endpoints’ CPU time, Rust allocation requests and transport I/O sizes. HTTPS latency requires its own end-to-end measurement.
- `BENCH_GRPC_UNARY_SCAN=1` compares both clients against tonic at nine payload sizes around HTTP/2 DATA boundaries. `BENCH_GRPC_UNARY_PHASES=1` times both sides of entry into the same tonic handler. Separate traces show request writes, response frames, message assembly and final status. The 1 KiB client-streaming and bidirectional traces track each message through the same peer.
- [WebSocket](https://github.com/blueokanna/Courierust/blob/main/benches/WS_BENCHMARK.md) (`--bench ws`) measures codecs, echo and one-way push. Codec timing uses the median of 15 samples. Echo uses the median of three runs.
- [Complexity](https://github.com/blueokanna/Courierust/blob/main/benches/COMPLEXITY.md) (`--bench complexity`) fits per-operation costs across input sizes and measures idle connection memory separately. After warmup, `measure` reports the shortest of three timings and takes allocation counts and requested bytes from the first run.
- [Client allocations](https://github.com/blueokanna/Courierust/blob/main/benches/src/client_allocations.rs) (`--bench client_allocations`) measures the HTTP/1 caller thread from `Client::execute` through body collection. Requests are built before counting. Each case runs three warmups and reports the middle of nine records ordered by allocation count, requested bytes and allocations of at least 1 MiB. Reallocations count their new size. The retry case succeeds on its first attempt. Requested bytes are cumulative. Peak live memory requires a separate measurement.
- The same benchmark verifies that each request group uses a single connection. It reports four measurements on standard error for HPACK decoder construction (`hpack_decoder_new`), cloning a one-certificate trust store (`clone_one_root`), cloning a validated TLS identity (`clone_identity`) and a GET on an established HTTPS connection (`pooled_https_h1_get`).
- [Peak client heap usage](https://github.com/blueokanna/Courierust/blob/main/benches/src/client_peak.rs) (`--bench client_peak`) measures the maximum increase in live Rust heap bytes during a prepared 1 MiB HTTP/1.1 PUT. The peer runs in a separate process. Each retry setting uses one connection, three warmups and nine samples. The CSV reports the minimum, median and maximum of these peaks. The metric excludes allocator overhead and does not measure process RSS.
- The concurrency suite measures idle connections, worker utilization and slow senders.

The workflow also records cross-host measurements, connection and stream counters (`STATS`), TLS verification results (`TLSVERIFY`) and `cargo-fuzz` parser runs. The combined report is available in [Github_Action_Benchmark.md](https://github.com/blueokanna/Courierust/blob/main/Github_Action_Benchmark.md).

```bash
cargo bench --manifest-path benches/Cargo.toml --bench throughput
cargo bench --manifest-path benches/Cargo.toml --bench concurrency
cargo bench --manifest-path benches/Cargo.toml --bench ws
cargo bench --manifest-path benches/Cargo.toml --bench complexity
cargo bench --manifest-path benches/Cargo.toml --locked --bench client_allocations
cargo bench --manifest-path benches/Cargo.toml --locked --bench client_peak
cargo bench --manifest-path benches/Cargo.toml --locked --bench compare
cargo bench --manifest-path benches/Cargo.toml --bench interop
cargo bench --manifest-path benches/Cargo.toml --bench network
cargo fuzz run --fuzz-dir fuzz h2_frame -- -max_total_time=20
```

Compare latency percentiles under the same transport, payload, concurrency and connection policy. `scripts/generate_benchmark_report.sh` tabulates the reported percentiles. The 1 MiB h2c upload exercises `WINDOW_UPDATE` when the request exceeds the available send window. Record the actual connection and stream counts alongside throughput.

For HTTP/2, Courierust limits connections available for admission, including openings. The reqwest setting `pool_max_idle_per_host` limits idle connections. Matching the two settings can produce different live connection counts under load. For HTTP/3, `h3_ack_deferred` counts delayed ACK flushes and `h3_credit_stalls` counts sends blocked by the congestion window. Interpret both alongside latency and packet traces.

## Interoperability

| Suite | Endpoints and checks |
|---|---|
| `interop` HTTP/1.1 and h2c | Courierust clients connect to hyper. hyper-util and reqwest clients connect to Courierust. Checks include path isolation, POST, reuse, single-connection multiplexing, a 1 MiB h2c round trip and reconnection to the same origin after GOAWAY. |
| `interop` TLS 1.3 | Courierust and rustls each act as the HTTP/1.1 client and server. The rustls endpoint verifies ALPN, a full handshake on the first TCP connection and session resumption on the second. |
| `interop` HTTP/3 | A Courierust client sends a GET and a 64 KiB POST over one connection to a Quinn/h3 server. Separate Courierust loopback cases check pooled reuse, 256 KiB transfers in both directions and concurrent streams. |
| `compare` HTTP/3 | Quinn/h3 and Courierust clients each reuse a connection to the same Courierust server. Requests validate the status and every byte of 1 KiB and 64 KiB responses. A failed exchange produces `not_available` and the reason. |
| `tls-interop.yml` | `scripts/tls_interop.sh` checks TLS against OpenSSL, curl, nginx and rustls with hyper. The rustls peer reports the negotiated TLS version and ALPN. |
| `cross-machine.yml` | Self-hosted runners build from the same revision. The HTTP/3 matrix measures fresh and reused QUIC connections at several concurrency, delay and loss settings and reports observed QUIC RTT and relay drops. |

When a client lists X25519 in `supported_groups` but omits its key share, the QUIC server requests it once using TLS 1.3 HelloRetryRequest. The following command adds an X25519-only Quinn diagnostic to `compare`. Its result appears under `DIAGNOSTIC|case=quinn_h3_x25519` separately from the default provider's timing and errors.

```bash
BENCH_H3_X25519=1 cargo +1.98.0 bench --locked --manifest-path benches/Cargo.toml --bench compare
```

The [protocol comparison guide](https://github.com/blueokanna/Courierust/blob/main/benches/README.md) lists the peer versions, workloads, validation rules and coverage limits. The comparison dependencies belong to the benchmark workspace.

## Tests

| Test entry point | Coverage |
|---|---|
| `cargo test --lib` | Protocol codecs and state machines, HPACK and QPACK, TLS, compression, scheduling, connection admission, retransmission and flow control. |
| `tests/integration.rs` | TCP loopback, HTTP/1.1 framing, h2c Upgrade, TLS policy, request construction, redirects, gRPC streaming, deadlines and worker limits. |
| `tests/h2_client_flow.rs` | Stream admission, queue deadlines, response cancellation, parallel downloads and receive credit held by completed responses. |
| `tests/h2_hardening.rs` | Invalid frames and field sections, window overflow, stream and connection errors, SETTINGS limits and keepalive. |
| `tests/h3.rs`, `tests/h3_key_update.rs` | Pooled UDP connections, bidirectional transfers, concurrent streams, independent deadlines, certificate checks, key updates and rebinding both ports after shutdown. |
| `tests/retry.rs`, `tests/proxy.rs` | Replay eligibility, repeated uploads, proxy request targets, CONNECT and credential scope. |
| `tests/ws.rs` | Upgrade, masking, fragmentation, compression, UTF-8 validation, close handling and queue limits. |
| `tests/readme_parity.rs`, `cargo test --doc` | Bilingual code and diagram consistency, root README links and compilation of Rust examples in the English READMEs and wiki. |
| `fuzz/fuzz_targets` | HTTP/1 request parsing, HPACK, HTTP/2 frames and connections, WebSocket frames, handshakes and sessions. |

`benches/` and `fuzz/` have independent lockfiles and use Rust 1.98.0. Root Cargo commands skip these workspaces. The VS Code task `ci: preflight` runs the formatting and Clippy checks below and checks all fuzz targets. `--workspace` includes the pool benchmark alongside the protocol benchmarks. Run the tests separately.

```bash
export RUSTFLAGS="-D warnings"
cargo +1.78.0 fmt --all -- --check
cargo +1.78.0 clippy --locked --all-targets -- -D warnings
cargo +1.78.0 clippy --locked --no-default-features --lib -- -D warnings
cargo +stable clippy --locked --all-targets -- -D warnings
cargo +stable clippy --locked --no-default-features --lib -- -D warnings
cargo +1.98.0 fmt --manifest-path benches/Cargo.toml --all -- --check
cargo +1.98.0 clippy --manifest-path benches/Cargo.toml --locked --workspace --all-targets -- -D warnings
cargo +1.98.0 check --manifest-path fuzz/Cargo.toml --locked --all-targets
cargo +1.78.0 test --locked --all-targets
cargo +1.78.0 test --locked --doc
cargo +1.98.0 test --manifest-path benches/Cargo.toml --locked --lib
pwsh -File scripts/test_protocol_summary.ps1
```

When changing the package version for a release, update all three lockfiles in the same commit. The root lockfile uses Cargo v3 for Rust 1.78 compatibility. The independent benchmark and fuzz workspaces can use v4. CI runs Clippy on the minimum supported and stable toolchains and builds with `--locked` to detect stale lockfiles.

```bash
cargo +1.78.0 generate-lockfile
cargo +1.98.0 update --manifest-path benches/Cargo.toml -p courierust
cargo +1.98.0 update --manifest-path fuzz/Cargo.toml -p courierust
cargo +1.78.0 metadata --locked --format-version 1
cargo +1.98.0 metadata --manifest-path benches/Cargo.toml --locked --format-version 1
cargo +1.98.0 metadata --manifest-path fuzz/Cargo.toml --locked --format-version 1
```

## License

The **Courierust Public Attribution License** incorporates the full Apache License, Version 2.0, and requires public attribution for external distribution and network services.

- **External distribution.** When providing Courierust, a modified version, any portion of either, or a project or product that incorporates or depends on it to external recipients, display the credit in a public README, documentation, download page, or third-party notices for that project or product.
- **External network services.** When using Courierust or a modified version to provide a network service to external users, display the credit in public service documentation or on a public About, legal notices, or credits page linked from the service site or documentation. This includes backend use and services that require an account.
- **Internal use.** Private or internal use with neither external users nor external distribution is exempt from public attribution.

> Uses Courierust by blueokanna and HyphenTeam.

The credit must be readable without signing in or paying. Equivalent wording may be used if it identifies Courierust and credits both authors.

Commercial use and proprietary distribution are permitted under these terms. When distributing Courierust or a derivative, supply the complete license and retain the applicable notices under Section 4. Rights granted under earlier licenses are governed by those licenses. [License](https://github.com/blueokanna/Courierust/blob/main/LICENSE) · [Notice](https://github.com/blueokanna/Courierust/blob/main/NOTICE)


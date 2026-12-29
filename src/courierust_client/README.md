# courierust_client

`Client` provides synchronous HTTP requests and streaming HTTP/2 responses. Clones share the configuration, connection pools and TLS connector cache. Reuse a client across requests to keep established connections available.

## Protocol selection

| Configuration | Transport | Pool limit per authority |
|---|---|---|
| Default | HTTP/1.1 over TCP, with TLS for HTTPS when configured | Idle connections |
| `http2 = true` | HTTP/2 with prior knowledge for HTTP or ALPN `h2` for HTTPS | Established drivers accepting work plus connections being opened |
| `http2 = true`, `h2c_upgrade = true` | HTTP/1.1 Upgrade for cleartext requests | A successful upgrade enters the cleartext HTTP/2 pool. A declined upgrade can enter the HTTP/1 pool. |
| `http3 = true` | HTTPS over QUIC v1 and TLS 1.3 with ALPN `h3` | Established drivers accepting work plus connections being opened |

`max_connections_per_host` defaults to four. Zero disables HTTP/1 idle caching and permits one connection per multiplexed pool. Cleartext and TLS connections are pooled separately. Opening a connection releases the pool lock while retaining a slot. Success and failure both wake callers waiting for a slot. HTTP/3 requires TLS settings and takes precedence over HTTP/2. It has no automatic TCP fallback.

## HTTP/2 admission and backpressure

Each driver owns one connection. The pool counts dispatch reservations, deferred requests and open streams, including half-closed streams. Until peer SETTINGS arrive, available stream capacity is zero. The pool prefers connections with capacity, then idle connections, then the lowest weighted load. It opens another connection when all candidates lack capacity and the pool has room.

The weight adds the stream count, one unit per started 64 KiB of known request body (up to 256 units per request), and a moving average of dispatch-to-response time in whole milliseconds (up to 10). Streaming uploads have no known size. The body weight is released when the caller receives the response head or an error. Protocol stream capacity remains occupied until closure.

Each driver can defer up to 1,024 requests pending admission. Further requests receive `REFUSED_STREAM` while that queue is full. `execute_priority` and `RequestBuilder::priority` accept RFC 9218 urgency and incremental delivery settings.

The driver returns receive credit as the application consumes chunks. The stream window is 256 KiB and the connection budget is 1 MiB of unread DATA, including queued payload from completed responses. Dropping an unfinished response requests cancellation. `ChannelStream` methods and iterators preserve accounting. Extracting or explicitly borrowing the raw `mpsc::Receiver` disables it for that stream. Application-owned data and channel metadata need separate memory limits.

## Timeouts

`connect_timeout` and `handshake_timeout` govern TCP connection setup and the TLS handshake. `RequestBuilder::timeout` overrides `read_timeout` for one request. Each retry or redirect gets its own interval.

- HTTP/1 uses a socket I/O timeout. Successful reads can extend the total duration. A pooled connection must regain its configured timeout before reuse. Each response header block is limited by `max_header_list`. Up to 32 informational responses may precede the final response. A close-delimited HTTPS response requires TLS `close_notify`.
- HTTP/2 starts the first interval when the driver takes the command. Waiting for SETTINGS or a stream slot consumes this interval. Final response headers and each nonempty DATA frame start a fresh interval. This includes stream 1 after h2c Upgrade. `h2_streams_timed_out` counts timed-out open streams. A request expiring before admission has no stream to reset.
- HTTP/3 starts one deadline after address resolution. It covers collecting the upload on the calling thread, waiting for a connection or stream, the QUIC handshake and receiving the response. The fallback is 60 seconds if neither timeout is set. Sharing a connection preserves each request's own deadline.

## Request handling

- `Client::request` builds a request with headers, `query`, `form`, `basic_auth`, `bearer_auth`, a body and per-request options. The convenience methods use the same dispatch path. `default_headers` apply on the first hop, with explicit request fields taking precedence.
- A 303 selects GET. A 301 or 302 changes POST to GET. If following a redirect would require replaying a body with the same method, the client returns that response. Bodyless follow-ups omit framing and content-type fields. Cross-origin redirects also remove `Authorization`, `Proxy-Authorization` and `Cookie`. A zero redirect limit skips the header snapshot.
- `RetryPolicy` is opt-in. `attempts` includes the initial attempt. Eligible transport errors can trigger retries with bounded exponential backoff. `Body::Bytes` shares storage across attempts. Streaming bodies are single-use. Retrying non-idempotent methods requires `retry_non_idempotent`. Independently, a stale HTTP/1 connection may be replaced once for an idempotent request if no response bytes arrived.
- `accept_encoding` offers `gzip, deflate` unless the caller supplies a value. Supported encodings on buffered responses are decoded under `max_body`. Streaming and unsupported encodings retain their payload and encoding information. Disabling the option turns off automatic advertisement and decoding.
- `proxy` accepts `http://`, `socks5://` and `socks5h://` URLs. HTTP proxies use absolute-form for cleartext HTTP/1 requests and CONNECT for HTTPS. SOCKS5 resolves names locally with `socks5` and at the proxy with `socks5h`. HTTP proxies cannot carry h2c. HTTP/3 rejects proxy configuration. `no_proxy` lists bypass rules.
- `courierust_client::ws::WebSocket` uses HTTP/1.1 Upgrade over `ws://` or `wss://`. It supports subprotocols, Origin, compression, read timeouts, text and binary messages, Ping and the close handshake.

## Usage

```rust,no_run
use courierust::courierust_client::Client;

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let client = Client::new();
let resp = client.get("http://127.0.0.1:8080/")?;
println!("{}", String::from_utf8_lossy(&resp.body.collect()?));

let resp = client.post("http://127.0.0.1:8080/submit", "hello")?;
println!("status={}", resp.status);

let resp = client
    .request("http://127.0.0.1:8080/api/items", courierust::courierust_http::Method::POST)
    .query([("page", "2")])
    .header("accept", "application/json")
    .basic_auth("user", "secret")
    .timeout(std::time::Duration::from_secs(5))
    .body(r#"{"name":"widget"}"#)
    .send()?;
println!("{}", String::from_utf8_lossy(&resp.body.collect()?));
# Ok(())
# }
```

### HTTPS trust anchors

`Client::new()` leaves TLS unconfigured. `Client::with_system_roots()` loads the platform trust store and enables HTTP/2. Use `Client::with_tls_roots(roots)` to supply a trust store, or configure `TlsSettings` directly. TLS 1.3 over TCP supports client authentication through `TlsSettings::identity`.

The client looks up a TLS connector only when opening a TCP connection. It caches up to 256 connectors by host and port. Additional authorities use uncached connectors. Cloning a `RootStore` shares the trust anchors until a write. Adding a root to one copy leaves existing clients' trust policies unchanged.

```rust,no_run
use courierust::courierust_client::Client;

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let client = Client::with_system_roots().map_err(|e| e.to_string())?;
let resp = client.get("https://example.com/")?;
println!("status={}", resp.status);
# Ok(())
# }
```

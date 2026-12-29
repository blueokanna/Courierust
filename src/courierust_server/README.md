# courierust_server

`Server` serves HTTP/1.1 and HTTP/2 over TCP. Enabling HTTP/3 adds a QUIC endpoint on the same numeric port over UDP. Both transports call the same `Handler`. Implement `handle_connected` to read the peer address and the `secure` flag. Its default implementation delegates to `handle`.

## Binding and shutdown

`Server::bind_with_config` reserves the configured sockets. With HTTP/3 and port `0`, the server chooses a UDP port first and retries up to 16 times to find a port available on both transports. `Server::from_listener` adopts an existing TCP listener and must use that exact port for UDP. `serve_connection` accepts a single TCP stream and rejects `http3 = true` because it has no UDP listener.

`serve_background` starts the server and reports HTTP/3 configuration and startup errors. Dropping the returned handle leaves the server running. Call `stop()` to wake the accept loop and the enabled reactors, then `join()` to wait for the listeners to be released. When running `serve_with_stop` on an application thread, retain a clone of `ServerStop` and call `request()` on it. Repeated requests are safe, including a request made before the accept loop starts.

Shutdown can interrupt responses. A blocking TCP connection or synchronous TCP handler can delay `join()`. The HTTP/3 reactor discards queued work and late results. A worker already executing a handler or collecting its response body can finish after `join()` returns. Applications should bound those operations.

## Scheduling and limits

| Transport | Scheduling |
|---|---|
| Cleartext HTTP/1.1 | With `event_driven = true` (default), the reactor dispatches up to 16 ready IDs per batch. Partial requests, idle connections and response bodies waiting for a chunk return to the poller. |
| TLS and HTTP/2 | A blocking worker drives each connection. HTTP/2 multiplexes streams on that worker. A synchronous handler can delay other streams on the connection. |
| HTTP/3 | A UDP reactor routes datagrams by connection ID. A separate pool handles complete requests in round-robin order across connections. The reactor admits up to twice the worker count in outstanding tasks. |

`event_driven = false` assigns each TCP connection a blocking worker. Both modes support HTTP/2 prior knowledge on cleartext TCP. For the HTTP/1.1 `Upgrade: h2c` handshake, select the blocking driver. `threads` sets the size of each blocking and HTTP/3 pool. `event_workers` controls the cleartext event workers. Zero selects the available parallelism capped at eight for each pool.

| Setting | Default | Scope |
|---|---|---|
| `max_connections` | 1,024 | Per TCP listener, with a separate UDP limit of the same size. Zero disables the limit. TCP admission covers queued sockets, active connections, upgrades and tunnels. |
| `max_header_list`, `max_body` | 1 MiB, 16 MiB | Header list and message body limits. HTTP/3 also applies [connection buffer limits](../courierust_h3/README.md). |
| `request_header_timeout` | 15 s | Absolute deadline for the HTTP/1 request line and headers. Partial reads do not extend it. |
| `handshake_timeout`, `read_timeout` | 10 s, 120 s | TCP TLS handshake and subsequent reads. With no handshake timeout, the handshake uses `read_timeout`. |
| `idle_timeout`, `h2_idle_timeout` | 300 s each | Parked TCP connections and HTTP/2 connections without active requests, respectively. |
| `h2_max_concurrent_streams` | 1,024 | Concurrent peer streams per HTTP/2 connection. Zero prevents new streams. |

## Transport policy

Set `ServerConfig::tls` to require HTTPS on TCP. The listener rejects cleartext HTTP on that port. Configure ALPN `h2` for HTTP/2 and `http/1.1` for HTTP/1.1. With `http3 = true`, include `h3` and allow TLS 1.3. The UDP endpoint negotiates `h3` and the TCP endpoint excludes it. A TLS configuration with an empty identity is rejected at server creation.

Client certificate authentication requires TLS 1.3 over TCP. Set `min_version` to `TlsVersion::Tls13` and configure `TlsSettings::client_auth` with the client trust anchors and required or optional authentication. A missing required certificate produces `certificate_required` (116). The server rejects `client_auth` with HTTP/3 at startup.

`Handler::websocket` can accept, refuse or pass an HTTP/1.1 upgrade. Both drivers apply the same `WsConfig` for origin checks, subprotocols, frame and message limits, send queues and keepalive. On the cleartext event path, `WsConn::sender()` queues outgoing messages and wakes the reactor. See [WebSocket](../courierust_ws/README.md) for the protocol API. `Handler::tunnel` can transfer a connection and any bytes already read after the request to a `TunnelService`.

## Readiness and diagnostics

The TCP reactor uses Winsock `WSAPoll` or POSIX `poll`. A loopback socket pair carries wakeups for accepted connections, worker completions and shutdown. The reactor unregisters sockets before closing or transferring them. A failed wait increments `Stats::event_wait_errors` and triggers a rebuild of the wait set. The reactor backs off after 64 consecutive failures.

Each ready batch wakes one worker waiting on a shared queue. Workers publish their results before signalling the reactor, so one wakeup can cover several completions. With no client sockets registered, the reactor waits on the control channel directly. A keep-alive connection processes any pipelined input before returning to the poller. The next header deadline still applies while it waits.

The cleartext HTTP/1.1 parser allocates its input buffer on demand and reuses line storage. For a `Body::Bytes` response larger than 4 KiB, the worker submits the header and body with a vectored write and retains the unsent suffix across short writes. This keeps a large response out of the connection’s reusable header buffer. `HEAD` sends only the header.

Use `courierust_body::channel()` for a streaming response whose producer can wake the event loop. A raw `Body::Channel` without wake support is polled at intervals increasing from 1 to 16 ms. `Connection: close` takes effect after the response body finishes.

Attach `ServerConfig::stats` to observe connections, streams and wakeups. `connections_accepted` includes TCP accepts rejected by the limit and admitted QUIC connections. `connections_active` counts admitted connections until release. Sharing a `Stats` instance aggregates counts while each listener enforces its own limit.

Set `COURIERUST_H1_TRACE=1` before startup to log one `H1SEG` record for each completed handler response. Intervals in nanoseconds cover the first read or buffered input through parsing, entry into the handler, handler execution, response construction and the final write. For a streaming response, `write_ns` includes waits for the producer and socket. The event driver reports `worker_queue_ns` for the dispatch that reached the handler. The blocking driver reports `na` for that field.

## Background server

```rust
use courierust::courierust_body::Body;
use courierust::courierust_client::Client;
use courierust::courierust_http::{Request, Response};
use courierust::courierust_server::Server;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let server = Server::bind("127.0.0.1:0")?;
    let url = format!("http://{}/health", server.local_addr()?);
    let handle = server.serve_background(|_: Request<Body>| {
        Response::<Body>::with_status(200.into()).with_body(Body::from("ok"))
    })?;
    let response = Client::new().get(&url);
    handle.stop();
    handle.join()?;
    assert_eq!(response?.text()?, "ok");
    Ok(())
}
```

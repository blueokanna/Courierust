# courierust_h3

HTTP/3 framing, stream roles, SETTINGS and QPACK (RFC 9114 and RFC 9204) build with `no_std + alloc`. The QUIC v1 network runtime requires `std`, UDP and TLS 1.3 with ALPN `h3`.

## Protocol core

- `frame.rs` encodes and decodes frames, SETTINGS and unidirectional stream types.
- `qpack.rs` implements the 99-entry static table, dynamic indexing, prefix integers, Huffman strings, field representations and instruction codecs. QPACK static indices start at zero. HPACK static indices start at one.
- `QpackConnection` in `qpack_conn.rs` manages connection state, blocked field sections, Section Acknowledgment, Stream Cancellation and Insert Count Increment. Applications using their own transport supply the encoder and decoder streams.
- `runtime/control.rs` splits instructions at packet and flow-control boundaries and resumes from the committed offset. Receivers release parsed control and QPACK bytes while retaining incomplete instructions and out-of-order data.

The runtime advertises 4,096 bytes of dynamic table capacity and up to 100 blocked streams. The encoder honors the peer's limits. It keeps inserted entries available for delayed sections and uses literals when an insertion would evict an entry. With no blocking allowance, it waits for an Insert Count Increment before referencing a new entry. The decoded field section budget includes 32 bytes of overhead per field. A section can contain at most 256 fields.

The encoder sets the never-indexed bit for `authorization`, `proxy-authorization`, `cookie` and `set-cookie`. Literal values preserve opaque bytes. The dynamic table stores UTF-8 strings. The encoder sends non-UTF-8 values as literals, and the decoder rejects non-UTF-8 insertions on the peer's encoder stream.

## Connection scheduling

The server routes datagrams by destination connection ID. Locally generated IDs occupy eight bytes. After each bounded receive batch, the reactor processes connections activated by packets, worker completions or expired timers. Repeated notifications for one connection share a ready queue entry. Each parked connection has at most one entry in an ordered timer set. Updating a timer takes `O(log n)` for `n` scheduled connections.

The next wakeup accounts for handshake and idle expiry, pending ACKs, loss recovery, path validation and blocked writes. The poller also monitors a worker notification socket. A separate queue dispatches one pending request per connection per turn, with up to two outstanding tasks per worker. Completing a task frees a slot even when no further datagram arrives.

`ServerHandle::stop()` wakes the UDP reactor through the worker notification socket. The reactor stops dispatching requests, attempts to send GOAWAY and CONNECTION_CLOSE on established connections, and releases the socket and connection state. `ServerHandle::join()` waits for this cleanup. In-flight responses can be interrupted. An executing handler or a worker collecting its response body may outlive the reactor. The application must arrange for those operations to terminate.

ACK-eliciting packets in a receive batch can share an ACK. A duplicate may schedule a delayed ACK. Each packet number space maintains its own byte count for congestion control. Loss detection releases the outstanding byte charge and retains frames for retransmission. Blocked sends retain pending ACKs, stream offsets and flow-control updates until a send succeeds.

## Message buffering and deadlines

The client collects a channel upload on the calling thread before reserving a pooled connection. A single deadline covers collection, pool and stream admission, the QUIC handshake and the response. The interval comes from `RequestBuilder::timeout`, then `ClientConfig::read_timeout`, with a 60-second fallback. The server collects the handler's response on a worker. Both endpoints apply `max_body` to buffered bodies.

For HEAD requests and responses with status 204, 205 or 304, the server drops the body and trailers without waiting for the producer. HEAD and 304 can carry a nonzero `Content-Length` describing the selected representation. The server removes `Content-Length` for 204 and 205.

Large outgoing messages retain the original `Bytes` between the HEADERS and trailer blocks. Client uploads and server responses rotate after each chunk, skip streams without credit and yield after at most 256 data packets per send pass.

Each endpoint budgets 64 MiB per connection for reassembly, queued requests including their fields and bodies, active message buffers, blocked QPACK sections and unsent instructions. `runtime/buffers.rs` updates byte counts when a stream or queue changes. Checking the budget takes constant time. An encoded server response can occupy at most 32 MiB and counts at its full length until the last chunk is sent. The server queues up to 256 complete requests per connection awaiting workers. Further requests receive `H3_REQUEST_REJECTED`. Retransmissions, allocator overhead, handlers and application-owned buffers consume additional memory.

The receiver checks overlapping retransmissions against the contiguous prefix and decodes complete frames directly from that buffer. After FIN and successful reassembly, it compacts DATA payloads in place. The server tracks up to 1,024 open request streams including gaps implied by higher stream IDs. A closed stream stays closed for the lifetime of the connection.

When an active request times out, the client asks the peer to stop the response. An unfinished upload is reset at its transmitted offset. Cancellation discards queued output and suppresses late handler results. A synchronous handler already executing may still finish its work.

On server GOAWAY the client stops opening streams on that connection. It cancels queued requests and reports `H3_REQUEST_REJECTED` for streams at or above the advertised ID. Lower IDs can finish. A later GOAWAY may lower the cutoff.

## Configuration and diagnostics

Set `ClientConfig::http3` and provide TLS settings for an `https://` URL. The server requires `ServerConfig::http3` and a TLS identity with `h3` in its ALPN list. Both endpoints reject a TLS 1.2 maximum. A server can offer `h2` and `http/1.1` on TCP and `h3` on UDP at the same port. Run `cargo run --example h3` for a local client and server.

Keep QUIC Retry enabled on publicly reachable servers. `COURIERUST_H3_RETRY=0` is intended for trusted loopback measurements only. With Retry disabled, the server does not enforce the anti-amplification limit before validating the source address.

`COURIERUST_H3_ACK_DELAY_MS` and `COURIERUST_H3_MIN_ACK_DELAY_MS` configure the ACK delay range. `COURIERUST_H3_CWND` sets the initial congestion window in bytes. `COURIERUST_H3_SERVER_POLL_MS`, `COURIERUST_H3_CLIENT_POLL_MS` and `COURIERUST_H3_CLIENT_IDLE_POLL_MS` bound fallback waits. Set these before starting the runtime. `Stats::h3_ack_deferred` counts deferred ACK flushes and `h3_credit_stalls` counts sends blocked by the congestion window.

## Error handling and interoperability

The client validates each informational response before discarding it, including field sections delayed by QPACK. Each response must begin with a single `:status`. HTTP/3 forbids status 101. The stream must deliver a final response before FIN.

Invalid pseudo-headers, connection-specific fields and inconsistent content lengths are message errors. The affected stream receives `H3_MESSAGE_ERROR` (`0x010e`), surfaced as `ErrorKind::H3Stream`. Control stream violations and QPACK synchronization failures can close the connection.

The runtime supports QUIC Retry for address validation, path validation, connection migration, stateless reset and key updates. It does not offer 0-RTT. When the client advertises X25519 without sending the share, the server sends one TLS 1.3 HelloRetryRequest. The second ClientHello must supply that share and preserve the negotiated parameters, including QUIC transport parameters.

`interop` checks a Courierust client against a Quinn/h3 server and also runs Courierust loopback cases. `compare` checks the reverse direction. Set `BENCH_H3_X25519=1` for an additional Quinn/h3 client restricted to X25519. Its diagnostic is separate from the default provider's timing result.

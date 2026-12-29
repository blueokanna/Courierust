# courierust_h2

The HTTP/2 protocol core implements RFC 9113 framing and stream state, HPACK integration, flow control and RFC 9218 priorities. `connection::Connection` works with the crate's `Read` and `Write` traits under `no_std + alloc`. The `std` client and server supply polling, sockets and TLS.

## Connection state

| Module | Responsibility |
|---|---|
| `connection.rs` | Connection preface, stream table, field validation, event delivery and outbound scheduling |
| `frame.rs` | Frame encoding and decoding, including CONTINUATION and PRIORITY_UPDATE |
| `stream.rs`, `flow.rs` | Stream transitions, receive and send windows, buffered DATA |
| `settings.rs` | Local and peer SETTINGS, acknowledgments and window changes |
| `priority.rs` | `Priority` parsing and WUCS scheduling across eight urgency levels |
| `error.rs` | Mapping between HTTP/2 error codes and the crate's `Error` |

The client waits for peer SETTINGS before opening new streams. A half-closed stream still occupies a slot under `SETTINGS_MAX_CONCURRENT_STREAMS`. The driver queues requests when the peer has no free slots and checks their deadlines while they wait.

## Receive credit

The reader preserves partial frame headers and payloads across `WouldBlock`. For unpadded DATA of at least 4 KiB it can transfer the receive buffer to the event, provided the allocation is at most twice the payload size. Small frames reuse the scratch buffer. Padding still counts against both windows.

The codec batches `WINDOW_UPDATE` frames. With `auto_release_credit = false`, call `release_data(stream_id, n)` as the application consumes DATA on a live stream. Padding is accounted for internally. When the window reaches zero, even a partial batch can restore progress.

`set_receive_budget(bytes)` limits unread DATA across streams. Call it before the first poll. The initial protocol window requires at least 65,535 bytes. With this budget enabled, call `release_buffered(n)` once per consumed or discarded payload byte, including after stream closure. This operation returns connection capacity independently of stream credit.

The `std` client uses a 256 KiB stream window and a 1 MiB connection budget. `ChannelStream` reports consumption and requests cancellation on early drop. A completed response retains its share of the budget until read or dropped. The budget excludes application-owned chunks and transport metadata.

With those defaults, the driver checks consumer feedback on each turn and batches connection credit in 128 KiB increments. Reaching a zero window allows a smaller update. Cancellation and window exhaustion can wake the driver immediately. Outbound DATA follows the peer’s advertised limits.

## Protocol errors

Invalid pseudo-header order, forbidden connection fields and malformed trailers cause a stream error. HTTP/1.1 WebSocket Upgrade and RFC 8441 extended CONNECT are unsupported on HTTP/2. HPACK decoding failures can invalidate compression state and close the connection. The hardening tests cover header limits, Huffman padding, window overflow, content-length mismatches, SETTINGS timeouts and keepalive.

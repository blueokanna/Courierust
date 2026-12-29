# courierust_body

The `std` message body supports `Empty`, `Bytes`, `Channel` and `Stream`. `Body::into_stream` wraps either streaming variant in a `ChannelStream`.

## Sending chunks

`channel()` returns a `BodySender` and a `Body::Stream`. A producer can send chunks from another thread and wake the transport on each send or close. `Body::Channel` accepts an existing `mpsc::Receiver` and requires polling. The HTTP/1.1 server uses chunked encoding for streaming responses. Its client requires a buffered request. HTTP/2 sends DATA frames. HTTP/3 buffers requests on the calling thread and responses on a server worker under `max_body`.

An HTTP/2 server pauses transport reads from the producer when the send buffer fills. An application using an unbounded producer channel must also limit its own queued work.

## Receiving HTTP/2 responses

Reading data with `recv`, `try_recv`, `recv_timeout`, `iter`, `try_iter`, `try_next_chunk` or `collect_limited` releases queue capacity. A single-chunk collection reuses the original `Bytes`. Dropping an unfinished body requests stream cancellation and releases its unread bytes. Extracting a raw receiver with `into_receiver` or dereferencing to `&Receiver` disables consumption tracking for that stream.

The client limits queued DATA payloads to 256 KiB per stream and 1 MiB per connection, including completed but unread responses. Applications retaining chunks after reading them need a separate memory budget.

## Usage

```rust
use courierust::courierust_body::channel;
use courierust::Result;

# fn main() -> Result<()> {
let (tx, body) = channel();
tx.send_bytes(b"chunk 1").unwrap();
drop(tx);
assert_eq!(&body.collect_limited(1024)?[..], b"chunk 1");
# Ok(())
# }
```

Each channel item carries a `Result<Bytes>`. A producer can report an error after sending data, and the collector propagates that error to the caller.

# courierust_grpc

The gRPC client and server use Courierust HTTP/2, length-prefixed messages and `grpc-status` metadata.

## Calls and services

- Both endpoints support unary, server-streaming, client-streaming and bidirectional calls.
- The server validates `grpc-timeout` and reports `INVALID_ARGUMENT` for malformed values and `DEADLINE_EXCEEDED` for expired calls.
- The client supports metadata, an `Interceptor` hook and round-robin selection of addresses for `dns:///` targets.
- `grpc.health.v1.Health` implements `Check` and `Watch`.
- `reflection::ReflectionService` implements v1alpha `list_services`, `file_containing_symbol` and `file_by_filename` for the compiled descriptors. Extension queries return `UNIMPLEMENTED`.
- Both endpoints negotiate `gzip` or `identity` and enforce `max_message_size` on decompressed messages. The default limit is 4 MiB per message.

## Protobuf and code generation

`proto` supports varints, fixed-width and length-delimited values, packed repeated fields, ZigZag and bounded nesting. Custom message types can implement `codec::EncodeMessage` and `codec::DecodeMessage`.

`build.rs` reads `proto/*.proto` in the Courierust source tree. It generates message types, codecs, descriptors and typed client methods for unary and server-streaming RPCs under `generated`. The supported proto3 subset includes scalars, messages declared in the same file and repeated fields. Imports are rejected.

## Buffering and completion

The server buffers the complete request before invoking the service. Client-streaming and bidirectional requests must therefore be finite. Responses can be read incrementally. Internal message channels are unbounded, so applications should limit pending messages and concurrent calls.

The client checks a bounded prefix of uncompressed request messages without waiting. If that check reaches the end of the producer, the framed messages go into one HTTP/2 request body without starting a relay thread. A producer that remains open continues to stream messages incrementally.

Unary calls consume the final status and reject extra response messages. Read streaming responses through the final status to detect errors or deadlines reported in trailers.

## Usage

```rust,no_run
use courierust::courierust_bytes::Bytes;
use courierust::courierust_grpc::{GrpcClient, GrpcServer};

# fn main() -> Result<(), Box<dyn std::error::Error>> {
// Server: implement `Service`, or just pass a closure
let server = GrpcServer::bind(
    "127.0.0.1:50051",
    |method: &str, req: Bytes| -> courierust::Result<Bytes> {
        Ok(Bytes::from(format!("echo({method}): {}", String::from_utf8_lossy(&req))))
    },
)?;
let _handle = server.serve_background()?;

// Client
let client = GrpcClient::new("http://127.0.0.1:50051")?;
let reply = client.call("helloworld.Greeter/SayHello", Bytes::from("world"))?;
println!("{}", String::from_utf8_lossy(&reply));
# Ok(())
# }
```

`examples/grpc_streaming.rs` demos all four call shapes, deadlines, gzip negotiation, metadata and interceptors; `examples/grpc_health.rs` demos `Check` + `Watch`.

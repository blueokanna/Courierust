# courierust_h1

The HTTP/1.x codec parses start lines, header fields and message framing. It serializes request and response heads and encodes chunks. It builds with `no_std + alloc` and uses the message types in `courierust_http`.

## Parsing and limits

- `parse_request_line` requires exactly three space-separated components, `METHOD SP target SP HTTP/x.y`. Only `CONNECT` accepts an authority target. The host is an ASCII name or a bracketed IPv6 address. An explicit decimal port from 1 to 65535 is required, as in `example.test:443` or `[::1]:443`.
- `read_headers_scratch` reuses line storage across requests. Each line, including its terminator, must be shorter than 64 KiB. The reader accepts at most 1,024 fields and defaults to 1 MiB per header block. The HTTP client uses `max_header_list` for each response header block.
- `body_length` first accounts for responses without a body, including HEAD, informational, 204 and 304 responses. When determining framing it rejects conflicting `Content-Length` values and the combination of `Transfer-Encoding` and `Content-Length`. A transfer-coding list must contain `chunked` exactly once, in the final position.
- `read_body_fixed_scratch` and `read_body_chunked_scratch` enforce the supplied body limit. The blocking and event-driven server paths share the chunk-size parser. The size requires one or more hexadecimal digits. Signs and leading whitespace are invalid.
- `keep_alive_requested` and `wants_close` match complete tokens across repeated `Connection` fields. `close` takes precedence over `keep-alive`. HTTP/1.0 requires explicit `keep-alive` for persistence.

## Serialization and connection reuse

An HTTP/1 request that specifies `Connection: close` sends a single `close` option. The client reads the response and drops the connection even if the peer advertises `keep-alive`. In h2c Upgrade mode this request stays on HTTP/1.1 and leaves any existing HTTP/2 connection available for other requests.

`write_request_head` and `write_response_head` append to a caller-owned buffer. They borrow ordered fields, preserve duplicates, omit pseudo-headers and validate names and values before writing each field. Discard any partially written head on error. `encode_chunk` writes a data chunk and `CHUNKED_END` terminates a chunked body without trailers.

The client uses the same writer and response parser for ordinary HTTP/1.1 requests and h2c Upgrade. Both require a buffered request body. A declared `Content-Length` must match the body length. The client accepts up to 32 informational responses before the final response. After a valid `101 Switching Protocols`, the HTTP/2 driver receives the socket and any bytes already read beyond the upgrade. If the server declines, the client finishes the HTTP/1 response under the request timeout and can reuse the connection after restoring its configured timeout.

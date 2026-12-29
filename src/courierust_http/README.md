# courierust_http

This module defines the HTTP message types shared by the HTTP/1, HTTP/2 and HTTP/3 codecs, the client, the server and gRPC. It builds with `no_std + alloc`.

## Messages and request targets

- `Request<B>` and `Response<B>` accept a body type. The default `courierust_http::Body` holds `Empty` or `Bytes`. With `std`, `courierust_body::Body` also supports channels and streams.
- `Method`, `StatusCode` and `Version` represent the method, status and protocol version. `PathAndQuery` stores the request target. `uri::Url` parses an absolute URL into its scheme, host, port and target.
- `form` encodes and decodes `application/x-www-form-urlencoded` data for query strings and form bodies. Use `decode_bytes` for values that may contain non-UTF-8 data.

## Header storage and validation

`HeaderName::from_bytes` validates an RFC 9110 token and normalizes ASCII letters to lowercase. `from_hpack_bytes` requires lowercase input and permits a leading colon for pseudo-headers. Use `from_static` for a known valid regular field name. It borrows lowercase static text directly. Short parsed names fit inline, up to 22 bytes on 64-bit targets and 10 bytes on 32-bit targets. Longer names share storage across clones.

`HeaderValue::from_bytes` validates the field value and preserves its bytes. `header::is_valid_field_value` accepts horizontal tabs, spaces, visible ASCII and bytes from `0x80` through `0xff`. It rejects CR, LF, NUL, DEL and other control characters. `HeaderValue::from_static` assumes valid input. Use `as_bytes()` for opaque values and `to_str()` when UTF-8 is required.

`HeaderMap` stores ordered name-value pairs. Name lookup is case-insensitive and linear in the field count. Cloning a nonempty map allocates a new list of pairs. Values and long names retain their shared storage.

| Operation | Behavior |
|---|---|
| `append` | Adds one field and preserves duplicates. |
| `insert` | Replaces all occurrences with one field at the end. Returns the last replaced value. |
| `insert_pseudo` | Places a pseudo-header before the first regular field. |
| `get` / `get_all` | Returns the first value or an iterator over all matching values in order. |
| `remove` | Removes all occurrences and returns the first removed value. |
| `iter` / `as_vec` | Borrows the ordered fields without copying them. |
| `into_vec` | Transfers ownership of the backing vector. |

# courierust_hpack

HPACK implements HTTP/2 field compression as specified in RFC 7541. The module builds with `no_std + alloc` and has no third-party dependencies.

## Connection state

Keep one `Encoder` for outgoing blocks and one `Decoder` for incoming blocks on each connection. All streams in a direction share the dynamic table. Process blocks in wire order, including those for streams the application has discarded.

The 61-entry static table and the per-direction dynamic table share a one-based index space. A name hash filters candidates before byte comparison. The encoder uses an indexed representation for an exact match and can reuse an indexed name for a literal. Nonempty values of up to 256 bytes are eligible for incremental indexing.

`HeaderField::never_indexed` preserves the sender's indexing restriction. The encoder also applies it to `authorization`, `proxy-authorization`, `cookie` and `set-cookie`.

## Memory and validation

HPACK and QPACK share read-only Huffman tables generated at compile time from RFC 7541 Appendix B. A symbol takes one to four lookups. The encoder computes the padded length first and writes directly to the destination when compression saves space. Indexed values borrow static storage or share the dynamic entry's `Bytes`. Returned values remain valid after eviction.

`Decoder::new(max_table_size, max_header_list_size)` limits the dynamic table and decoded list separately. Each field costs the name and value lengths plus 32 bytes. The decoder applies the remaining budget while expanding a Huffman literal. It rejects oversized integers, invalid indices, misplaced or excessive table updates, an explicit EOS symbol and invalid padding.

`cargo test --lib courierust_hpack` covers RFC 7541 Appendix C.2–C.6, all byte values, table updates, eviction and decoding limits. The `client_allocations` benchmark measures decoder construction separately from HTTP requests.

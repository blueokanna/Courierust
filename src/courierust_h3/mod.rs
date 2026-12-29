//! HTTP/3 (RFC 9114) — framing, stream roles, settings, and QPACK
//! (RFC 9204) field-line compression.
//!
//! This is the HTTP layer that runs on top of QUIC:
//!
//! * [`frame`] — HTTP/3 frame types, SETTINGS identifiers, and the
//!   unidirectional stream roles (control / push / QPACK encoder /
//!   QPACK decoder).
//! * [`qpack`] — the 99-entry static table, prefix integers,
//!   Huffman strings, indexed and literal field lines,
//!   the dynamic table, and the encoder/decoder instruction streams.
//!
//! [`QpackConnection`] maintains dynamic tables, instructions, blocked
//! sections and acknowledgements under `no_std + alloc`.
//!
//! With `std`, the UDP runtime supports QUIC v1, TLS 1.3 with ALPN `h3`,
//! buffered requests and responses, response trailers and GOAWAY. It handles
//! loss recovery, credit updates, path validation, migration, stateless reset
//! and key updates. Early data (0-RTT) is disabled. The benchmark workspace
//! exercises both client and server interoperability with Quinn and h3.

#![deny(unsafe_code)]

extern crate alloc;

pub mod frame;
pub mod qpack;
mod qpack_conn;
#[cfg(feature = "std")]
pub mod runtime;

pub use frame::Frame;
pub use qpack::DynamicTable;
pub use qpack_conn::QpackConnection;

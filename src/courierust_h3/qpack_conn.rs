//! QPACK connection state (RFC 9204): the encoder and decoder roles that
//! sit on top of the pure codec in `super::qpack`.
//!
//! Each endpoint holds one encoder table (entries it inserts and
//! references) and one decoder table (entries the peer inserts and it
//! decodes with), plus the two instruction streams:
//!
//! * **Encoder stream** — Set Capacity, Insert With Name/Literal
//!   Reference and Duplicate instructions we emit; the peer applies them
//!   to its decoder table.
//! * **Decoder stream** — Section Acknowledgment, Stream Cancellation and
//!   Insert Count Increment instructions we emit (and the peer's, which
//!   raise the encoder-side Known Received Count).
//!
//! A field section whose Required Insert Count exceeds the entries we
//! have processed is *blocked*: it is buffered (bounded by the advertised
//! `SETTINGS_QPACK_BLOCKED_STREAMS`) and retried once the encoder stream
//! catches up (RFC 9204 §2.2.2.3).

use super::qpack::{self, DecoderInstruction, DynamicTable, EncoderInstruction, FieldLine};
use crate::courierust_error::{Error, ErrorKind, Result};
use crate::courierust_hpack::huffman::HuffmanDecoder;
use crate::courierust_http::header::{is_valid_field_value, SENSITIVE_NAMES};
use crate::courierust_http::is_token;
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;

const MAX_FIELDS: usize = 256;

// RFC 9114 §4.2.2 uses uncompressed octets plus 32 per field, including
// pseudo-fields, regardless of which QPACK representation is used.
fn charge_field(remaining: usize, name: &str, value: &[u8]) -> Result<usize> {
    remaining
        .checked_sub(32)
        .and_then(|n| n.checked_sub(name.len()))
        .and_then(|n| n.checked_sub(value.len()))
        .ok_or_else(|| Error::protocol("QPACK field-section limit exceeded"))
}

/// Avoid filling the pinned encoder table with short-lived values.
const VOLATILE: &[&str] = &[
    "date",
    "content-length",
    "etag",
    "last-modified",
    "age",
    "expires",
    "if-modified-since",
    "if-none-match",
];

/// Whether a header field is eligible for dynamic-table insertion.
fn indexable(name: &str, value: &[u8], capacity: usize) -> bool {
    // 32-octet overhead per entry (RFC 9204 §3.2.1) must fit.
    if name.len().saturating_add(value.len()).saturating_add(32) > capacity {
        return false;
    }
    !VOLATILE.contains(&name)
}

fn literal(name: &str, value: &[u8], sensitive: bool, out: &mut Vec<u8>) {
    if let Some(index) = qpack::static_name_index(name) {
        qpack::encode_integer(index, 4, if sensitive { 0x70 } else { 0x50 }, out);
    } else {
        qpack::encode_string(name.as_bytes(), 4, if sensitive { 0x30 } else { 0x20 }, out);
    }
    qpack::encode_string(value, 8, 0x00, out);
}

/// A full QPACK endpoint: encoder + decoder tables, instruction streams,
/// acknowledged-insert accounting and blocked field sections.
pub struct QpackConnection {
    /// Entries we inserted; we reference them when encoding.
    encoder: DynamicTable,
    /// Entries the peer inserted; we decode field sections with it.
    decoder: DynamicTable,
    /// The capacity we advertise (`SETTINGS_QPACK_MAX_TABLE_CAPACITY`).
    capacity: u64,
    /// Blocked streams we advertise (`SETTINGS_QPACK_BLOCKED_STREAMS`).
    blocked_limit: u64,
    /// The capacity the peer advertised — caps our encoder table and
    /// sizes the RIC modulo range the peer will decode with.
    peer_capacity: u64,
    peer_blocked_limit: u64,
    /// Conservative lower bound on acknowledged inserts. Only new
    /// post-base references can consume the peer's blocking allowance.
    known_received: u64,
    /// Decoder: how many of the peer's inserts we have signaled via
    /// Insert Count Increment.
    signaled: u64,
    /// Pending encoder-stream instruction bytes (sent to the peer).
    encoder_out: Vec<u8>,
    /// Pending decoder-stream instruction bytes (sent to the peer).
    decoder_out: Vec<u8>,
    /// Blocked field sections: (stream id, encoded section).
    blocked: VecDeque<(u64, Vec<u8>)>,
    blocked_bytes: usize,
    /// Stateless handle to the shared RFC 7541 Huffman tables.
    huff: HuffmanDecoder,
    /// Whether the peer's QPACK encoder stream has already been opened.
    encoder_stream_seen: bool,
    /// Whether the peer's QPACK decoder stream has already been opened.
    decoder_stream_seen: bool,
}

impl QpackConnection {
    /// Create an endpoint with the given advertised settings.
    pub fn new(capacity: u64, blocked_limit: u64) -> Self {
        let capacity = capacity
            .min(usize::MAX as u64)
            .min(crate::courierust_quic::varint::MAX);
        Self {
            encoder: DynamicTable::new(0),
            decoder: DynamicTable::new(0),
            capacity,
            blocked_limit,
            peer_capacity: 0,
            peer_blocked_limit: 0,
            known_received: 0,
            signaled: 0,
            encoder_out: Vec::new(),
            decoder_out: Vec::new(),
            blocked: VecDeque::new(),
            blocked_bytes: 0,
            huff: HuffmanDecoder::new(),
            encoder_stream_seen: false,
            decoder_stream_seen: false,
        }
    }

    /// Record the peer's QPACK encoder stream.
    ///
    /// RFC 9204 §4.2: each endpoint opens at most one of each QPACK
    /// stream type, and "an endpoint MUST treat receipt of a second
    /// instance of the same unidirectional stream type as a connection
    /// error of type H3_STREAM_CREATION_ERROR".
    pub fn mark_encoder_stream(&mut self) -> Result<()> {
        if self.encoder_stream_seen {
            return Err(Error::protocol("duplicate QPACK encoder stream"));
        }
        self.encoder_stream_seen = true;
        Ok(())
    }

    /// Record the peer's QPACK decoder stream (RFC 9204 §4.2).
    pub fn mark_decoder_stream(&mut self) -> Result<()> {
        if self.decoder_stream_seen {
            return Err(Error::protocol("duplicate QPACK decoder stream"));
        }
        self.decoder_stream_seen = true;
        Ok(())
    }

    /// The capacity we advertise.
    pub fn capacity(&self) -> u64 {
        self.capacity
    }

    /// The blocked-streams limit we advertise.
    pub fn blocked_limit(&self) -> u64 {
        self.blocked_limit
    }

    /// The peer's advertised capacity (from its SETTINGS). Enables the
    /// encoder table and emits the mandatory Set Capacity instruction on
    /// the encoder stream (RFC 9204 §4.3.1) once the peer's limit is
    /// known — the encoder must never exceed it.
    pub fn set_peer_capacity(&mut self, capacity: u64) {
        self.set_peer_settings(capacity, 0);
    }

    /// Apply the peer's SETTINGS once. An absent blocked-streams setting
    /// has value zero, so new entries require acknowledgement before use.
    pub fn set_peer_settings(&mut self, capacity: u64, blocked_limit: u64) {
        self.peer_blocked_limit = blocked_limit;
        let effective = capacity.min(self.capacity);
        self.peer_capacity = capacity;
        self.encoder.set_capacity(effective as usize);
        if effective > 0 {
            qpack::encode_encoder_instruction(
                &EncoderInstruction::SetCapacity(effective),
                &mut self.encoder_out,
            );
        }
    }

    /// Encoded sections retained for retry and control bytes awaiting QUIC.
    pub fn buffered_bytes(&self) -> usize {
        self.encoder_out
            .len()
            .saturating_add(self.decoder_out.len())
            .saturating_add(self.blocked_bytes)
    }

    /// Whether there are pending encoder-stream bytes to flush.
    pub fn has_encoder_out(&self) -> bool {
        !self.encoder_out.is_empty()
    }

    /// Take the pending encoder-stream instruction bytes.
    pub fn take_encoder_out(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.encoder_out)
    }

    /// Re-queue encoder-stream bytes the transport could not send yet
    /// (a full congestion window defers them to the next tick).
    pub fn restore_encoder_out(&mut self, bytes: Vec<u8>) {
        if self.encoder_out.is_empty() {
            self.encoder_out = bytes;
        } else if !bytes.is_empty() {
            self.encoder_out.splice(0..0, bytes);
        }
    }

    /// Whether there are pending decoder-stream bytes to flush.
    pub fn has_decoder_out(&self) -> bool {
        !self.decoder_out.is_empty()
    }

    /// Take the pending decoder-stream instruction bytes.
    pub fn take_decoder_out(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.decoder_out)
    }

    /// Re-queue decoder-stream bytes the transport could not send yet.
    pub fn restore_decoder_out(&mut self, bytes: Vec<u8>) {
        if self.decoder_out.is_empty() {
            self.decoder_out = bytes;
        } else if !bytes.is_empty() {
            self.decoder_out.splice(0..0, bytes);
        }
    }

    /// Encode a field section with the dynamic table, appending any
    /// insert instructions to the encoder stream. `base` is fixed at the
    /// table's current insert count; entries added during this section
    /// are referenced post-base and contribute to the Required Insert
    /// Count. Pre-base references are limited to entries the peer has
    /// acknowledged (Known Received Count).
    pub fn encode(
        &mut self,
        fields: &[(String, Vec<u8>)],
        max_header_list: usize,
    ) -> Result<Vec<u8>> {
        self.encode_fields(
            fields
                .iter()
                .map(|(name, value)| (name.as_str(), value.as_slice())),
            max_header_list,
        )
    }

    /// Borrow pseudo-fields and regular fields directly from HTTP messages.
    pub(super) fn encode_fields<'a>(
        &mut self,
        fields: impl IntoIterator<Item = (&'a str, &'a [u8])>,
        max_header_list: usize,
    ) -> Result<Vec<u8>> {
        let base = self.encoder.insert_count();
        let mut body = Vec::new();
        let mut required: u64 = 0;
        // Only the section that inserted an entry may reference it before
        // acknowledgement. Each potentially blocked section therefore owns
        // at least one distinct unacknowledged insert (RFC 9204 §2.1.2).
        let may_block = base.saturating_sub(self.known_received) < self.peer_blocked_limit;
        let mut remaining = max_header_list;
        for (index, (name, value)) in fields.into_iter().enumerate() {
            if index >= MAX_FIELDS {
                return Err(Error::protocol("HTTP/3 header field count exceeds limit"));
            }
            remaining = charge_field(remaining, name, value)?;
            let token = name.strip_prefix(':').unwrap_or(name).as_bytes();
            if !is_token(token) || token.iter().any(u8::is_ascii_uppercase) {
                return Err(Error::protocol("invalid HTTP/3 header field"));
            }
            if !is_valid_field_value(value) {
                return Err(Error::protocol(
                    "invalid HTTP/3 header field value (RFC 9114 §10.3)",
                ));
            }
            if SENSITIVE_NAMES.contains(&name) {
                literal(name, value, true, &mut body);
                continue;
            }
            // Field values are opaque octets. The local dynamic table
            // stores strings, so encode other values as literals.
            let Ok(value_str) = core::str::from_utf8(value) else {
                literal(name, value, false, &mut body);
                continue;
            };
            // 1. Exact static match → indexed field line.
            if let Some(index) = qpack::static_index(name, value_str) {
                qpack::encode_integer(index, 6, 0xc0, &mut body);
                continue;
            }
            // 2. Exact dynamic match the peer has acknowledged → indexed
            //    (relative to base, below it).
            let existing = self.encoder.find(name, value_str);
            if let Some(abs) = existing {
                if abs < self.known_received && abs < base {
                    let relative = base - 1 - abs;
                    qpack::encode_integer(relative, 6, 0x80, &mut body);
                    required = required.max(abs + 1);
                    continue;
                }
            }
            // 3. Dynamic name match the peer has acknowledged → literal
            //    with name reference.
            if let Some(abs) = self.encoder.find_name(name) {
                if abs < self.known_received && abs < base {
                    let relative = base - 1 - abs;
                    qpack::encode_integer(relative, 4, 0x40, &mut body);
                    qpack::encode_string(value, 8, 0x00, &mut body);
                    required = required.max(abs + 1);
                    continue;
                }
            }
            // 4. Keep existing entries pinned for the lifetime of this
            //    encoder. A delayed section can still refer to the oldest
            //    entry, even after the insert itself has been acknowledged.
            let free = self.encoder.capacity() - self.encoder.size();
            if existing.is_none() && indexable(name, value, free) {
                if let Some(index) = qpack::static_name_index(name) {
                    qpack::encode_encoder_instruction(
                        &EncoderInstruction::InsertWithNameRef {
                            static_ref: true,
                            index,
                            value,
                        },
                        &mut self.encoder_out,
                    );
                } else if let Some(abs) = self.encoder.find_name(name) {
                    // Name exists in our table (peer may not have acked it);
                    // reference it relative to our current insert count.
                    let relative = self.encoder.insert_count() - 1 - abs;
                    qpack::encode_encoder_instruction(
                        &EncoderInstruction::InsertWithNameRef {
                            static_ref: false,
                            index: relative,
                            value,
                        },
                        &mut self.encoder_out,
                    );
                } else {
                    qpack::encode_encoder_instruction(
                        &EncoderInstruction::InsertWithLiteralName {
                            name: name.as_bytes(),
                            value,
                        },
                        &mut self.encoder_out,
                    );
                }
                if self.encoder.insert(name, value_str) && may_block {
                    let abs = self.encoder.insert_count() - 1;
                    let post_base = abs - base;
                    qpack::encode_integer(post_base, 4, 0x10, &mut body);
                    required = required.max(abs + 1);
                    continue;
                }
            }
            // 5. Fall back to a literal (static name reference when
            //    possible, else a full literal name).
            literal(name, value, false, &mut body);
        }
        let mut out = Vec::with_capacity(4 + body.len());
        // The RIC modulo range is sized by the peer's advertised capacity
        // (RFC 9204 §4.5.1.1) — the range the peer decodes with.
        let base = if required == 0 { 0 } else { base };
        qpack::encode_field_section_prefix(required, base, self.peer_capacity, &mut out);
        out.extend_from_slice(&body);
        if out.len() > max_header_list {
            return Err(Error::protocol("encoded QPACK field section exceeds limit"));
        }
        Ok(out)
    }

    /// Apply peer encoder-stream instructions to the decoder table,
    /// emitting Insert Count Increments for the inserts processed.
    /// Returns the bytes consumed (partial on EOF). Enforces the
    /// advertised-capacity bound on Set Capacity (RFC 9204 §4.3.1).
    pub fn on_encoder_stream(&mut self, bytes: &[u8]) -> Result<usize> {
        let mut pos = 0;
        while pos < bytes.len() {
            let before = pos;
            let insert_count = self.decoder.insert_count();
            match qpack::decode_encoder_instruction(
                bytes,
                &mut pos,
                &mut self.decoder,
                insert_count,
                Some(self.capacity),
                &self.huff,
            ) {
                Ok(()) => {}
                Err(error) if error.kind == ErrorKind::UnexpectedEof => {
                    pos = before;
                    break;
                }
                Err(error) => return Err(error),
            }
            if pos == before {
                break; // no progress (defensive; cannot happen)
            }
        }
        self.flush_icc();
        Ok(pos)
    }

    /// Apply peer decoder-stream instructions: Insert Count Increment
    /// raises the conservative Known Received Count. Section acknowledgments
    /// and cancellations require no eviction bookkeeping for pinned entries.
    /// Returns the bytes consumed (partial on EOF).
    pub fn on_decoder_stream(&mut self, bytes: &[u8]) -> Result<usize> {
        let mut pos = 0;
        while pos < bytes.len() {
            let before = pos;
            match qpack::decode_decoder_instruction(bytes, &mut pos) {
                Ok(DecoderInstruction::InsertCountIncrement(increment)) => {
                    if increment == 0 {
                        return Err(Error::protocol("QPACK Insert Count Increment is zero"));
                    }
                    self.known_received = self
                        .known_received
                        .checked_add(increment)
                        .ok_or_else(|| Error::protocol("QPACK insert count overflow"))?;
                    if self.known_received > self.encoder.insert_count() {
                        // The peer cannot have inserted more than we sent.
                        return Err(Error::protocol(
                            "QPACK Insert Count Increment exceeds encoder inserts",
                        ));
                    }
                }
                Ok(DecoderInstruction::SectionAck(_))
                | Ok(DecoderInstruction::StreamCancellation(_)) => {}
                Err(error) if error.kind == ErrorKind::UnexpectedEof => {
                    pos = before;
                    break;
                }
                Err(error) => return Err(error),
            }
            if pos == before {
                break;
            }
        }
        Ok(pos)
    }

    /// Decode a field section from a request/response stream. `Ok(None)`
    /// means the section is blocked (Required Insert Count not yet met);
    /// it is buffered and retried by [`Self::retry_blocked`]. A fully
    /// decoded section that referenced dynamic entries emits a Section
    /// Acknowledgment (RFC 9204 §4.4.1).
    pub fn decode(
        &mut self,
        stream_id: u64,
        block: &[u8],
        max_header_list: usize,
    ) -> Result<Option<Vec<FieldLine>>> {
        if block.len() > max_header_list {
            return Err(Error::protocol(
                "QPACK field section exceeds configured limit",
            ));
        }
        match self.try_decode(stream_id, block, max_header_list)? {
            Some(fields) => Ok(Some(fields)),
            None => {
                if self.blocked.len() as u64 >= self.blocked_limit {
                    return Err(Error::protocol(
                        "QPACK blocked streams exceed SETTINGS_QPACK_BLOCKED_STREAMS",
                    ));
                }
                self.blocked.push_back((stream_id, block.to_vec()));
                self.blocked_bytes += block.len();
                Ok(None)
            }
        }
    }

    /// Emit a Stream Cancellation if a blocked section belongs to the
    /// given stream (the encoder must not wait for its acknowledgment).
    pub fn cancel_stream(&mut self, stream_id: u64) {
        let before = self.blocked.len();
        self.blocked.retain(|(id, block)| {
            if *id == stream_id {
                self.blocked_bytes -= block.len();
                return false;
            }
            true
        });
        if self.blocked.len() != before {
            qpack::encode_decoder_instruction(
                &DecoderInstruction::StreamCancellation(stream_id),
                &mut self.decoder_out,
            );
        }
    }

    /// Retry buffered blocked sections now that the decoder table has
    /// advanced. Returns the streams whose headers can finally be
    /// decoded (with their field lists).
    pub fn retry_blocked(&mut self, max_header_list: usize) -> Result<Vec<(u64, Vec<FieldLine>)>> {
        let mut unblocked = Vec::new();
        for _ in 0..self.blocked.len() {
            let (stream_id, block) = self.blocked.pop_front().expect("bounded by initial length");
            self.blocked_bytes -= block.len();
            match self.try_decode(stream_id, &block, max_header_list)? {
                Some(fields) => unblocked.push((stream_id, fields)),
                None => {
                    self.blocked_bytes += block.len();
                    self.blocked.push_back((stream_id, block));
                }
            }
        }
        Ok(unblocked)
    }

    /// Attempt to decode a field section without buffering. `Ok(None)` if
    /// still blocked. Emits a Section Acknowledgment when a section that
    /// referenced dynamic entries is fully decoded.
    fn try_decode(
        &mut self,
        stream_id: u64,
        block: &[u8],
        max_header_list: usize,
    ) -> Result<Option<Vec<FieldLine>>> {
        let mut pos = 0;
        let (required, base) = qpack::decode_field_section_prefix(
            block,
            &mut pos,
            self.decoder.insert_count(),
            self.capacity,
        )?;
        if required > self.decoder.insert_count() {
            return Ok(None);
        }
        let mut fields = Vec::new();
        let mut referenced = 0;
        let mut remaining = max_header_list;
        while pos < block.len() {
            if fields.len() >= MAX_FIELDS {
                return Err(Error::protocol("HTTP/3 header field count exceeds limit"));
            }
            let field = qpack::decode_referenced_field(
                block,
                &mut pos,
                &self.decoder,
                base,
                &self.huff,
                &mut referenced,
            )?;
            remaining = charge_field(remaining, &field.name, &field.value)?;
            fields.push(field);
        }
        if required != referenced {
            return Err(Error::protocol(
                "QPACK Required Insert Count disagrees with field references",
            ));
        }
        if required > 0 {
            // Acknowledge the inserts first, then the section, so the
            // encoder can reference every entry the section used.
            self.flush_icc();
            qpack::encode_decoder_instruction(
                &DecoderInstruction::SectionAck(stream_id),
                &mut self.decoder_out,
            );
        }
        Ok(Some(fields))
    }

    /// Emit an Insert Count Increment for every peer insert we have
    /// processed but not yet signaled (RFC 9204 §4.4.3).
    fn flush_icc(&mut self) {
        let processed = self.decoder.insert_count();
        if processed > self.signaled {
            let increment = processed - self.signaled;
            self.signaled = processed;
            qpack::encode_decoder_instruction(
                &DecoderInstruction::InsertCountIncrement(increment),
                &mut self.decoder_out,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;
    use alloc::vec;

    #[test]
    fn credentials_use_never_indexed_literals_for_both_name_encodings() {
        let mut tx = QpackConnection::new(4096, 100);
        tx.set_peer_settings(4096, 100);
        tx.take_encoder_out();
        let mut rx = QpackConnection::new(4096, 100);
        for name in SENSITIVE_NAMES {
            for value in [b"secret".as_slice(), &[0x80, 0xff]] {
                let block = tx.encode_fields([(*name, value)], 4096).unwrap();
                let fields = rx.decode(0, &block, 4096).unwrap().unwrap();
                assert!(fields[0].never_indexed);
                assert_eq!(fields[0].name, *name);
                assert_eq!(fields[0].value, value);
            }
        }
        assert!(!tx.has_encoder_out());
    }

    #[test]
    fn required_count_matches_the_largest_dynamic_reference() {
        let mut rx = QpackConnection::new(128, 1);
        rx.decoder.set_capacity(128);
        assert!(rx.decoder.insert("x", "v"));
        // A zero count cannot accompany a dynamic reference. A section
        // containing only static entries cannot acknowledge an insertion.
        for section in [
            &[0, 1, 0x80][..],
            &[0, 0, 0x10],
            &[0, 1, 0x40, 0],
            &[0, 0, 0, 0],
            &[2, 0, 0xd9],
        ] {
            assert!(rx.decode(0, section, 128).is_err());
        }
        assert!(!rx.has_decoder_out());
        assert!(rx.decode(0, &[2, 0x80, 0x10], 128).unwrap().is_some());
    }

    #[test]
    fn zero_blocking_limit_uses_literals_until_insert_credit_arrives() {
        let mut tx = QpackConnection::new(128, 0);
        let mut rx = QpackConnection::new(128, 0);
        tx.set_peer_capacity(128);
        let fields = [("x!name", b"abc".as_slice())];
        let first = tx.encode_fields(fields, 41).unwrap();
        assert_eq!(first[0], 0);
        assert_eq!(rx.decode(0, &first, 41).unwrap().unwrap()[0].value, b"abc");
        assert!(rx.decode(0, &first, 40).is_err());
        assert!(tx.encode_fields(fields, 40).is_err());
        let pending = tx.buffered_bytes();
        assert_eq!(tx.encode_fields(fields, 41).unwrap(), first);
        assert_eq!(tx.buffered_bytes(), pending);
        rx.on_encoder_stream(&tx.take_encoder_out()).unwrap();
        tx.on_decoder_stream(&rx.take_decoder_out()).unwrap();
        let next = tx.encode_fields(fields, 41).unwrap();
        assert_ne!(next[0], 0);
        assert_eq!(rx.decode(4, &next, 41).unwrap().unwrap()[0].value, b"abc");
        assert!(tx.on_decoder_stream(&[0]).is_err());
    }

    #[test]
    fn delayed_sections_survive_table_pressure_and_blocking_limit() {
        let mut tx = QpackConnection::new(68, 1);
        let mut rx = QpackConnection::new(68, 1);
        tx.set_peer_settings(68, 1);
        let first = tx.encode_fields([("x", b"a".as_slice())], 128).unwrap();
        assert!(rx.decode(0, &first, 128).unwrap().is_none());
        assert_eq!(rx.buffered_bytes(), first.len());
        for (i, name) in ["y", "z"].into_iter().enumerate() {
            let next = tx.encode_fields([(name, b"b".as_slice())], 128).unwrap();
            let fields = rx.decode(4 + i as u64 * 4, &next, 128).unwrap().unwrap();
            assert_eq!(fields[0].name, name);
        }
        assert_eq!(tx.encoder.insert_count(), 2);
        rx.on_encoder_stream(&tx.take_encoder_out()).unwrap();
        let resumed = rx.retry_blocked(128).unwrap();
        assert_eq!(resumed[0].1[0].value, b"a");
        assert_eq!(rx.buffered_bytes(), rx.take_decoder_out().len());
        assert_eq!(rx.buffered_bytes(), 0);
    }

    /// Reject NUL, CR and LF before serializing a field (RFC 9114 §10.3).
    #[test]
    fn encode_refuses_control_characters_in_values() {
        let mut client = QpackConnection::new(4096, 100);
        client.set_peer_capacity(4096);

        let fields = vec![
            (":method".to_string(), b"GET".to_vec()),
            ("x-injected".to_string(), b"ok\r\nx-evil: 1".to_vec()),
        ];
        let err = client
            .encode(&fields, 4096)
            .expect_err("a value with CR/LF must not be encoded");
        assert!(
            err.to_string().contains("field value"),
            "the error must identify the value: {err}"
        );

        // The same field section without the injection still encodes.
        let clean = vec![
            (":method".to_string(), b"GET".to_vec()),
            ("x-injected".to_string(), b"ok".to_vec()),
        ];
        assert!(client.encode(&clean, 4096).is_ok());
    }

    /// Drive one full encode → encoder-stream → decode round trip between
    /// two endpoints, including the decoder-stream acknowledgments.
    #[test]
    fn dynamic_table_round_trip_across_endpoints() {
        let mut client = QpackConnection::new(4096, 100); // our encoder
        let mut server = QpackConnection::new(4096, 100); // peer's decoder
        client.set_peer_settings(4096, 100);
        server.set_peer_settings(4096, 100);

        let fields = vec![
            (":method".to_string(), b"GET".to_vec()),
            (":path".to_string(), b"/resource".to_vec()),
            ("x-custom-tag".to_string(), b"alpha".to_vec()),
        ];
        let section = client.encode(&fields, 4096).unwrap();
        assert!(
            client.has_encoder_out(),
            "the first encode must emit encoder-stream instructions"
        );
        let encoder_bytes = client.take_encoder_out();

        // Feed the instructions to the peer's decoder.
        let consumed = server.on_encoder_stream(&encoder_bytes).unwrap();
        assert_eq!(consumed, encoder_bytes.len());
        // The decoder acknowledges the inserts it processed.
        assert!(server.has_decoder_out());
        let decoder_bytes = server.take_decoder_out();
        // The encoder applies the Insert Count Increment.
        let consumed = client.on_decoder_stream(&decoder_bytes).unwrap();
        assert_eq!(consumed, decoder_bytes.len());

        // Decode the section; dynamic entries were used (Required > 0).
        let decoded = server
            .decode(0, &section, 4096)
            .unwrap()
            .expect("section must decode after instructions");
        assert_eq!(decoded.len(), 3);
        assert_eq!(decoded[0].name, ":method");
        assert_eq!(decoded[0].value, b"GET");
        assert_eq!(decoded[2].name, "x-custom-tag");
        assert_eq!(decoded[2].value, b"alpha");
        // Section acknowledgment flowed back.
        assert!(server.has_decoder_out());

        // A second identical section now references the table (fewer
        // bytes than the first, which inserted the entries).
        let section2 = client.encode(&fields, 4096).unwrap();
        let _ = client.take_encoder_out(); // no new inserts expected
        assert!(section2.len() <= section.len());
        let decoded2 = server
            .decode(4, &section2, 4096)
            .unwrap()
            .expect("second section decodes");
        assert_eq!(decoded2.len(), 3);
    }

    /// A field section whose Required Insert Count exceeds the entries
    /// the decoder has processed is blocked and retried once the encoder
    /// stream catches up.
    #[test]
    fn blocked_section_is_buffered_then_unblocked() {
        let mut client = QpackConnection::new(4096, 100);
        let mut server = QpackConnection::new(4096, 100);
        client.set_peer_settings(4096, 100);

        let fields = vec![
            (":method".to_string(), b"GET".to_vec()),
            ("x-new-header".to_string(), b"value".to_vec()),
        ];
        let section = client.encode(&fields, 4096).unwrap();
        let encoder_bytes = client.take_encoder_out();

        // The decoder has not seen the instructions yet → blocked.
        assert!(server.decode(8, &section, 4096).unwrap().is_none());
        assert!(server.decode(12, &section, 4096).unwrap().is_none());
        assert_eq!(server.blocked.len(), 2);

        // Instructions arrive → both sections unblock.
        let consumed = server.on_encoder_stream(&encoder_bytes).unwrap();
        assert_eq!(consumed, encoder_bytes.len());
        let unblocked = server.retry_blocked(4096).unwrap();
        assert_eq!(unblocked.len(), 2);
        assert_eq!(unblocked[0].0, 8);
        assert_eq!(unblocked[0].1[1].value, b"value");
        assert!(server.blocked.is_empty());
    }

    /// A blocked section for a cancelled stream is removed and a Stream
    /// Cancellation instruction is emitted.
    #[test]
    fn cancel_stream_emits_stream_cancellation() {
        let mut server = QpackConnection::new(4096, 100);
        let block = [2, 0x80, 0x10]; // post-base reference to the first insert
        assert!(server.decode(42, &block, 4096).unwrap().is_none());
        assert!(server.retry_blocked(4096).unwrap().is_empty());
        assert_eq!(server.buffered_bytes(), block.len());
        server.cancel_stream(42);
        assert!(server.blocked.is_empty());
        assert!(server.has_decoder_out());
        let bytes = server.take_decoder_out();
        assert_eq!(server.buffered_bytes(), 0);
        // `01` prefix + 6-bit integer = Stream Cancellation.
        assert_eq!(bytes[0] & 0xc0, 0x40);
    }

    /// An encoder that exceeds the decoder's advertised capacity is
    /// rejected (RFC 9204 §4.3.1).
    #[test]
    fn set_capacity_above_advertised_is_rejected() {
        let mut server = QpackConnection::new(4096, 100);
        let mut enc = Vec::new();
        qpack::encode_encoder_instruction(&EncoderInstruction::SetCapacity(8192), &mut enc);
        assert!(server.on_encoder_stream(&enc).is_err());
    }
}

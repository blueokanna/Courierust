//! HTTP/3 request and response framing over QUIC streams.

use super::{
    protocol, response_trailers_from_fields, FieldLine, H3Limits, QpackConnection, ReceiveStream,
    Result,
};
use crate::courierust_bytes::Bytes;
use crate::courierust_h3::frame::Frame;
use crate::courierust_quic::varint;

pub(super) const MAX_CHUNK: usize = 1000;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum MessageKind {
    Request,
    Response,
}

impl ReceiveStream {
    /// The same field ordering rules apply whether decoding completed
    /// immediately or resumed after an encoder stream instruction.
    pub(super) fn accept_fields(
        &mut self,
        fields: Vec<FieldLine>,
        kind: MessageKind,
    ) -> Result<()> {
        // Validate the entire interim section before discarding it, including
        // after QPACK unblocks. Only a leading :status can introduce a 1xx.
        if kind == MessageKind::Response
            && self.headers.is_none()
            && fields
                .first()
                .is_some_and(|f| f.name == ":status" && f.value.first() == Some(&b'1'))
        {
            super::response_from_fields(fields, Vec::new(), None, false)?;
            return Ok(());
        }
        let bytes = fields
            .iter()
            .map(|f| f.name.len() + f.value.len())
            .sum::<usize>();
        if self.headers.is_some() {
            if kind == MessageKind::Request {
                return Err(protocol("duplicate HTTP/3 request HEADERS"));
            }
            if self.trailers.is_some() {
                return Err(protocol("multiple HTTP/3 response trailer blocks"));
            }
            self.trailers = Some(response_trailers_from_fields(fields)?);
            self.field_bytes += bytes;
        } else {
            self.headers = Some(fields);
            self.field_bytes = bytes;
        }
        Ok(())
    }

    /// Keep a single contiguous copy for retransmission checks and frame
    /// parsing. Until FIN, a blocked section or partial frame only needs
    /// a cursor. No storage proportional to the number of DATA frames.
    pub(super) fn message(
        &mut self,
        qpack: &mut QpackConnection,
        limits: H3Limits,
        kind: MessageKind,
    ) -> Result<Option<(Vec<FieldLine>, Vec<u8>)>> {
        if self.blocked || self.completed {
            return Ok(None);
        }
        while let Some((ty, range)) = Frame::payload_at(&self.reassembly.delivered, self.cursor)? {
            self.cursor = range.end;
            match ty {
                0x00 => {
                    if self.headers.is_none() || self.trailers.is_some() {
                        return Err(protocol("HTTP/3 DATA outside the message body"));
                    }
                    if range.len() > limits.max_body.saturating_sub(self.body_len) {
                        return Err(protocol("HTTP/3 message body exceeds configured limit"));
                    }
                    self.body_len += range.len();
                }
                0x01 => {
                    if range.len() > limits.max_header_list {
                        return Err(protocol("HTTP/3 headers exceed configured limit"));
                    }
                    let block = &self.reassembly.delivered[range];
                    let Some(fields) = qpack.decode(self.id, block, limits.max_header_list)? else {
                        self.blocked = true;
                        return Ok(None);
                    };
                    self.accept_fields(fields, kind)?;
                }
                0x02..=0x09 | 0x0d => {
                    return Err(protocol("invalid frame on HTTP/3 message stream"))
                }
                _ => {} // Skip unknown extension frames without allocating.
            }
        }
        if !self.reassembly.finished() {
            return Ok(None);
        }
        if self.cursor != self.reassembly.delivered.len() {
            return Err(protocol("HTTP/3 stream ended inside a frame"));
        }
        let headers = self.headers.take().ok_or_else(|| {
            super::as_malformed(protocol("HTTP/3 message ended without final HEADERS"))
        })?;
        let wire = core::mem::take(&mut self.reassembly.delivered);
        // The caller takes the trailers in the same turn and removes this
        // stream, including on a malformed message.
        self.field_bytes = 0;
        self.completed = true;
        Ok(Some((headers, take_body(wire, self.body_len)?)))
    }
}

/// Once the final size is known and all bytes have arrived, the stream
/// no longer needs its wire history. Compact DATA in place. The write
/// cursor always precedes the next frame header, even for empty frames.
fn take_body(mut wire: Vec<u8>, len: usize) -> Result<Vec<u8>> {
    if len == 0 {
        return Ok(Vec::new());
    }
    let mut pos = 0;
    let mut written = 0;
    while let Some((ty, range)) = Frame::payload_at(&wire, pos)? {
        pos = range.end;
        if ty == 0x00 {
            let size = range.len();
            wire.copy_within(range, written);
            written += size;
        }
    }
    debug_assert_eq!(written, len);
    wire.truncate(written);
    // Do not pin large extension or header blocks behind a small body.
    if wire.capacity() / 2 > written {
        wire.shrink_to_fit();
    }
    Ok(wire)
}

/// The body is logically inserted between `framing[..split]` and any
/// trailers. Large messages keep their original Bytes allocation while a
/// small message can be sent in a single STREAM frame.
#[derive(Default)]
pub(super) struct MessageWire {
    framing: Vec<u8>,
    split: usize,
    body: Bytes,
}

impl MessageWire {
    pub(super) fn new(headers: Vec<u8>, mut body: Bytes, trailers: Option<Vec<u8>>) -> Self {
        let mut framing = Vec::with_capacity(headers.len() + 18);
        Frame::Headers(headers).encode(&mut framing);
        if !body.is_empty() {
            framing.push(0); // DATA
            varint::encode_into(&mut framing, body.len() as u64);
            if body.len() <= MAX_CHUNK.saturating_sub(framing.len()) {
                framing.extend_from_slice(&body);
                body = Bytes::new();
            }
        }
        let split = framing.len();
        if let Some(block) = trailers {
            Frame::Headers(block).encode(&mut framing);
        }
        Self {
            framing,
            split,
            body,
        }
    }

    pub(super) fn len(&self) -> usize {
        self.framing.len() + self.body.len()
    }

    /// Return the next contiguous slice at the committed stream offset.
    pub(super) fn chunk(&self, offset: usize, credit: u64) -> &[u8] {
        let remaining = if self.body.is_empty() {
            &self.framing[offset..]
        } else if offset < self.split {
            &self.framing[offset..self.split]
        } else if offset - self.split < self.body.len() {
            &self.body[offset - self.split..]
        } else {
            &self.framing[offset - self.body.len()..]
        };
        &remaining[..remaining.len().min(credit.min(MAX_CHUNK as u64) as usize)]
    }
}

#[cfg(test)]
mod tests {
    use super::super::Buffered;
    use super::*;

    #[test]
    fn fragmented_data_reuses_reassembly_storage_and_skips_extensions() {
        let mut qpack = QpackConnection::new(0, 0);
        let headers = qpack
            .encode(&[(":status".into(), b"200".to_vec())], 4096)
            .unwrap();
        let mut wire = Frame::Headers(headers).to_bytes();
        Frame::Data(vec![1; 4096]).encode(&mut wire);
        Frame::Unknown {
            frame_type: 0x21,
            payload: vec![7; 24],
        }
        .encode(&mut wire);
        Frame::Data(vec![]).encode(&mut wire);
        Frame::Data(vec![2; 4096]).encode(&mut wire);
        let mut stream = ReceiveStream::default();
        let limits = H3Limits {
            max_header_list: 4096,
            max_body: 8192,
        };
        stream.reassembly.delivered.reserve_exact(wire.len());
        let allocation = stream.reassembly.delivered.as_ptr();
        for (i, chunk) in wire.chunks(73).enumerate() {
            stream
                .reassembly
                .insert((i * 73) as u64, chunk, false, wire.len())
                .unwrap();
            assert!(stream
                .message(&mut qpack, limits, MessageKind::Response)
                .unwrap()
                .is_none());
        }
        assert_eq!(stream.buffered_len(), wire.len() + ":status".len() + 3);
        stream
            .reassembly
            .insert(wire.len() as u64, &[], true, wire.len())
            .unwrap();
        let (_, body) = stream
            .message(&mut qpack, limits, MessageKind::Response)
            .unwrap()
            .unwrap();
        assert_eq!(body.as_ptr(), allocation);
        assert_eq!(body.len(), 8192);
        assert!(body[..4096].iter().all(|&b| b == 1));
        assert!(body[4096..].iter().all(|&b| b == 2));
    }

    #[test]
    fn fin_cannot_truncate_a_frame_or_precede_a_received_range() {
        let mut stream = ReceiveStream::default();
        stream.reassembly.insert(0, &[1, 2, 0], true, 128).unwrap();
        let limits = H3Limits {
            max_header_list: 128,
            max_body: 128,
        };
        let mut qpack = QpackConnection::new(0, 0);
        assert!(stream
            .message(&mut qpack, limits, MessageKind::Request)
            .is_err());
        let mut stream = ReceiveStream::default();
        stream.reassembly.insert(5, b"data", false, 128).unwrap();
        assert!(stream.reassembly.insert(0, b"abc", true, 128).is_err());
    }

    #[test]
    fn segments_match_http3_framing_at_arbitrary_flow_control_boundaries() {
        for len in [0, 1, 63, 64, 1000, 16384, 65536] {
            let body = Bytes::from(vec![42; len]);
            let wire = MessageWire::new(vec![1, 2], body.clone(), Some(vec![3, 4]));
            if len >= MAX_CHUNK {
                assert_eq!(body.as_ptr(), wire.body.as_ptr());
            }
            let mut expected = Frame::Headers(vec![1, 2]).to_bytes();
            if len != 0 {
                Frame::Data(body.to_vec()).encode(&mut expected);
            }
            Frame::Headers(vec![3, 4]).encode(&mut expected);
            assert_eq!(wire.len(), expected.len());
            let mut offset = 0;
            while offset < wire.len() {
                assert!(wire.chunk(offset, 0).is_empty());
                let bytes = wire.chunk(offset, 37);
                assert!(!bytes.is_empty() && bytes.len() <= 37);
                assert_eq!(bytes, &expected[offset..offset + bytes.len()]);
                offset += bytes.len();
            }
        }
    }
}

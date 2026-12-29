//! HTTP/3 control and QPACK streams share the same send offsets and limits
//! in both directions. Only the initiator bit of their stream IDs differs.

use super::{
    h3frame, ErrorKind, QpackConnection, QuicTransport, Result, UdpSocket, APPLICATION,
    CLIENT_QPACK_DECODER_STREAM, CLIENT_QPACK_ENCODER_STREAM, H3_CONTROL_STREAM,
    H3_QPACK_DECODER_STREAM, H3_QPACK_ENCODER_STREAM,
};

impl QuicTransport {
    /// Retry only the unsent part of the three stream prefixes. Encoder
    /// instructions must never be written before the stream type byte.
    pub(super) fn start_control(
        &mut self,
        socket: &UdpSocket,
        qpack: &QpackConnection,
        max_header_list: usize,
    ) -> Result<bool> {
        let initiator = u64::from(self.server);
        let mut settings = vec![H3_CONTROL_STREAM as u8];
        h3frame::Frame::Settings(vec![
            (h3frame::SETTINGS_QPACK_MAX_TABLE_CAPACITY, qpack.capacity()),
            (
                h3frame::SETTINGS_QPACK_BLOCKED_STREAMS,
                qpack.blocked_limit(),
            ),
            (
                h3frame::SETTINGS_MAX_FIELD_SECTION_SIZE,
                max_header_list as u64,
            ),
        ])
        .encode(&mut settings);
        for (id, prefix) in [
            (2, &settings[..]),
            (
                CLIENT_QPACK_ENCODER_STREAM,
                &[H3_QPACK_ENCODER_STREAM as u8][..],
            ),
            (
                CLIENT_QPACK_DECODER_STREAM,
                &[H3_QPACK_DECODER_STREAM as u8][..],
            ),
        ] {
            let id = id | initiator;
            if id / 4 >= self.peer_max_streams_uni {
                return Ok(false);
            }
            let offset = self.sent_stream_data.get(&id).copied().unwrap_or(0) as usize;
            if offset < prefix.len() {
                let remaining = &prefix[offset..];
                if self.append_control(socket, id, remaining)? != remaining.len() {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }

    /// A single instruction may span packets. Commit exactly the bytes
    /// accepted by QUIC and retain the unsent suffix on backpressure.
    fn append_control(&mut self, socket: &UdpSocket, id: u64, bytes: &[u8]) -> Result<usize> {
        let mut sent = 0;
        while sent < bytes.len() {
            let offset = self.sent_stream_data.get(&id).copied().unwrap_or(0);
            let credit = self.send_credit(id, offset);
            let count =
                (bytes.len() - sent).min(credit.min(super::message::MAX_CHUNK as u64) as usize);
            if count == 0 {
                break;
            }
            match self.send_stream_chunk(
                socket,
                APPLICATION,
                id,
                offset,
                &bytes[sent..sent + count],
                false,
            ) {
                Ok(()) => sent += count,
                Err(error) if error.kind == ErrorKind::WouldBlock => break,
                Err(error) => return Err(error),
            }
        }
        Ok(sent)
    }

    pub(super) fn flush_qpack(
        &mut self,
        socket: &UdpSocket,
        qpack: &mut QpackConnection,
    ) -> Result<()> {
        let initiator = u64::from(self.server);
        if qpack.has_encoder_out() {
            let mut bytes = qpack.take_encoder_out();
            let sent =
                self.append_control(socket, CLIENT_QPACK_ENCODER_STREAM | initiator, &bytes)?;
            bytes.drain(..sent);
            qpack.restore_encoder_out(bytes);
        }
        if qpack.has_decoder_out() {
            let mut bytes = qpack.take_decoder_out();
            let sent =
                self.append_control(socket, CLIENT_QPACK_DECODER_STREAM | initiator, &bytes)?;
            bytes.drain(..sent);
            qpack.restore_decoder_out(bytes);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::{PacketKey, QFrame};
    use super::*;

    #[test]
    fn control_prefix_and_split_instructions_resume_at_committed_offsets() {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        for server in [false, true] {
            let mut tx = QuicTransport::client(vec![1; 8], vec![2; 8], vec![3; 8], None).unwrap();
            tx.server = server;
            tx.peer = Some(socket.local_addr().unwrap());
            tx.set_application_keys(
                PacketKey::from_secret(0x1301, &[0x42; 32]).unwrap(),
                PacketKey::from_secret(0x1301, &[0x43; 32]).unwrap(),
            );
            let mut qpack = QpackConnection::new(4096, 100);
            tx.peer_max_data = 3;
            assert!(!tx.start_control(&socket, &qpack, 16384).unwrap());
            assert_eq!(tx.sent_data, 3);
            tx.peer_max_data = 16_384;
            assert!(tx.start_control(&socket, &qpack, 16384).unwrap());
            let packets = tx.spaces[APPLICATION].sent.len();
            assert!(tx.start_control(&socket, &qpack, 16384).unwrap());
            assert_eq!(tx.spaces[APPLICATION].sent.len(), packets);
            qpack.set_peer_capacity(4096);
            let block = qpack
                .encode(&[("x-field".into(), vec![b'k'; 3000])], 4096)
                .unwrap();
            let id = CLIENT_QPACK_ENCODER_STREAM | u64::from(server);
            tx.peer_stream_limits.insert(id, 1111);
            tx.flush_qpack(&socket, &mut qpack).unwrap();
            assert_eq!(tx.sent_stream_data[&id], 1111);
            assert!(qpack.has_encoder_out());
            tx.update_send_limit(id, 4096).unwrap();
            tx.flush_qpack(&socket, &mut qpack).unwrap();
            assert!(!qpack.has_encoder_out());
            let mut wire = Vec::new();
            for frame in tx.spaces[APPLICATION].sent.values().flat_map(|p| &p.frames) {
                if let QFrame::Stream {
                    stream_id,
                    offset,
                    data,
                    ..
                } = frame
                {
                    if *stream_id == id {
                        assert_eq!(offset.unwrap_or(0), wire.len() as u64);
                        wire.extend_from_slice(data);
                    }
                }
            }
            assert_eq!(wire[0], H3_QPACK_ENCODER_STREAM as u8);
            let mut decoder = QpackConnection::new(4096, 100);
            assert_eq!(
                decoder.on_encoder_stream(&wire[1..]).unwrap(),
                wire.len() - 1
            );
            let fields = decoder.decode(0, &block, 4096).unwrap().unwrap();
            assert_eq!(fields[0].value, vec![b'k'; 3000]);
        }
    }
}

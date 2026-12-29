//! Optional transport-write timestamps for HTTP/2 diagnostics.

use super::frame::{decode_header, Frame, CLIENT_PREFACE, FRAME_HEADER_LEN};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::OnceLock;
use std::time::Instant;

/// Nanoseconds elapsed on the process-local monotonic diagnostics clock.
pub fn timestamp_ns() -> u128 {
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_nanos()
}

struct DataFrame {
    end: u64,
    stream: u32,
    bytes: usize,
    end_stream: bool,
}

pub(super) struct DataWrites {
    id: usize,
    client: bool,
    frames: VecDeque<DataFrame>,
}

impl DataWrites {
    pub(super) fn new(client: bool) -> Option<Box<Self>> {
        static ENABLED: OnceLock<bool> = OnceLock::new();
        static NEXT_ID: AtomicUsize = AtomicUsize::new(0);
        (*ENABLED.get_or_init(|| std::env::var("COURIERUST_H2_DATA_TRACE").as_deref() == Ok("1")))
            .then(|| {
                Box::new(Self {
                    id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
                    client,
                    frames: VecDeque::new(),
                })
            })
    }

    pub(super) fn stage(&mut self, mut offset: u64, mut wire: &[u8]) {
        if offset == 0 && self.client {
            if let Some(frames) = wire.strip_prefix(CLIENT_PREFACE) {
                offset += CLIENT_PREFACE.len() as u64;
                wire = frames;
            }
        }

        while let Some(header) = wire.first_chunk::<FRAME_HEADER_LEN>() {
            let header = decode_header(header);
            let bytes = header.len as usize;
            let frame_len = FRAME_HEADER_LEN + bytes;
            let Some(rest) = wire.get(frame_len..) else {
                break;
            };
            offset = offset.saturating_add(frame_len as u64);
            if header.kind == 0 {
                self.frames.push_back(DataFrame {
                    end: offset,
                    stream: header.stream_id,
                    bytes,
                    end_stream: header.flags & 1 != 0,
                });
            }
            wire = rest;
        }
    }

    pub(super) fn accepted(&mut self, written: u64) {
        if self
            .frames
            .front()
            .map_or(true, |frame| frame.end > written)
        {
            return;
        }
        let ns = timestamp_ns();
        let side = if self.client { "client" } else { "server" };
        while self
            .frames
            .front()
            .is_some_and(|frame| frame.end <= written)
        {
            let frame = self.frames.pop_front().expect("a complete DATA frame");
            eprintln!(
                "H2DATA|connection={}|side={side}|stream={}|wire_payload_bytes={}|end_stream={}|transport_accepted_ns={ns}",
                self.id, frame.stream, frame.bytes, frame.end_stream,
            );
        }
    }

    pub(super) fn received(&self, frame: &Frame) {
        let (kind, stream, bytes) = match frame {
            Frame::WindowUpdate {
                stream_id,
                increment,
            } => ("credit", stream_id, *increment as usize),
            Frame::Data {
                stream_id, data, ..
            } => ("data", stream_id, data.len()),
            Frame::Headers {
                stream_id, block, ..
            } => ("headers", stream_id, block.len()),
            _ => return,
        };
        let side = if self.client { "client" } else { "server" };
        eprintln!(
            "H2RECV|connection={}|side={side}|stream={stream}|kind={kind}|bytes={bytes}|ns={}",
            self.id,
            timestamp_ns()
        );
    }
}

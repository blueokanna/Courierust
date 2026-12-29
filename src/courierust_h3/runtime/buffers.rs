//! Track retained message bytes as queues and streams change. A STREAM
//! frame only touches its own entry, even on a fully multiplexed connection.

use super::{
    protocol, ActiveRequest, Body, PendingRequest, ReceiveStream, Request, Result, WaitingRequest,
    MAX_H3_STREAMS, MAX_H3_UNI_STREAMS,
};
use std::collections::{BTreeMap, VecDeque};
use std::ops::{Deref, DerefMut};

pub(super) trait Buffered {
    fn buffered_len(&self) -> usize;
}

impl Buffered for ReceiveStream {
    fn buffered_len(&self) -> usize {
        self.reassembly
            .buffered_len()
            .saturating_add(self.field_bytes)
    }
}

impl Buffered for ActiveRequest {
    fn buffered_len(&self) -> usize {
        self.wire.len()
    }
}

impl Buffered for Request<Body> {
    fn buffered_len(&self) -> usize {
        // Both endpoints materialize the body before enqueueing a request.
        let bytes = self
            .body
            .len()
            .unwrap_or(usize::MAX)
            .saturating_add(self.method.as_str().len())
            .saturating_add(self.uri.as_str().len());
        self.headers.iter().fold(bytes, |n, (name, value)| {
            n.saturating_add(name.as_str().len())
                .saturating_add(value.as_bytes().len())
        })
    }
}

impl Buffered for PendingRequest {
    fn buffered_len(&self) -> usize {
        self.request.buffered_len()
    }
}

impl Buffered for WaitingRequest {
    fn buffered_len(&self) -> usize {
        self.request.buffered_len()
    }
}

/// Read-only collection access. All mutations below update the byte count.
#[derive(Default)]
pub(super) struct Buffers<C> {
    entries: C,
    bytes: usize,
}

impl<C> Deref for Buffers<C> {
    type Target = C;

    fn deref(&self) -> &C {
        &self.entries
    }
}

impl<C> Buffers<C> {
    pub(super) fn bytes(&self) -> usize {
        self.bytes
    }
}

impl<T: Buffered> Buffers<VecDeque<T>> {
    pub(super) fn push_back(&mut self, value: T) {
        self.bytes += value.buffered_len();
        self.entries.push_back(value);
    }

    pub(super) fn pop_front(&mut self) -> Option<T> {
        let value = self.entries.pop_front()?;
        self.bytes -= value.buffered_len();
        Some(value)
    }

    pub(super) fn retain(&mut self, keep: impl Fn(&T) -> bool) {
        self.entries.retain(|value| {
            let retained = keep(value);
            if !retained {
                self.bytes -= value.buffered_len();
            }
            retained
        });
    }
}

impl<T: Buffered> Buffers<BTreeMap<u64, T>> {
    pub(super) fn insert(&mut self, id: u64, value: T) {
        self.bytes += value.buffered_len();
        if let Some(previous) = self.entries.insert(id, value) {
            self.bytes -= previous.buffered_len();
        }
    }

    pub(super) fn remove(&mut self, id: &u64) -> Option<T> {
        let value = self.entries.remove(id)?;
        self.bytes -= value.buffered_len();
        Some(value)
    }

    pub(super) fn get_mut(&mut self, id: &u64) -> Option<Edit<'_, T>> {
        let value = self.entries.get_mut(id)?;
        Some(Edit::new(value, &mut self.bytes))
    }
}

impl Buffers<BTreeMap<u64, ReceiveStream>> {
    pub(super) fn receive(
        &mut self,
        id: u64,
        offset: u64,
        data: &[u8],
        fin: bool,
        limit: usize,
    ) -> Result<Edit<'_, ReceiveStream>> {
        let full = self.entries.len() >= MAX_H3_STREAMS + MAX_H3_UNI_STREAMS;
        let value = match self.entries.entry(id) {
            std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::btree_map::Entry::Vacant(entry) if !full => {
                entry.insert(ReceiveStream {
                    id,
                    ..Default::default()
                })
            }
            _ => return Err(protocol("HTTP/3 stream state limit exceeded")),
        };
        let mut stream = Edit::new(value, &mut self.bytes);
        stream.reassembly.insert(offset, data, fin, limit)?;
        Ok(stream)
    }
}

/// Reconcile the edited entry on every exit, including decoding errors.
pub(super) struct Edit<'a, T: Buffered> {
    value: &'a mut T,
    bytes: &'a mut usize,
}

impl<'a, T: Buffered> Edit<'a, T> {
    fn new(value: &'a mut T, bytes: &'a mut usize) -> Self {
        *bytes -= value.buffered_len();
        Self { value, bytes }
    }
}

impl<T: Buffered> Deref for Edit<'_, T> {
    type Target = T;

    fn deref(&self) -> &T {
        self.value
    }
}

impl<T: Buffered> DerefMut for Edit<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        self.value
    }
}

impl<T: Buffered> Drop for Edit<'_, T> {
    fn drop(&mut self) {
        *self.bytes += self.value.buffered_len();
    }
}

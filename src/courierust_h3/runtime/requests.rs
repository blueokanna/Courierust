//! Server-side lifetime of client-initiated bidirectional streams.

use super::{protocol, Result, MAX_H3_STREAMS};
use crate::courierust_quic::stream;
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Phase {
    Receiving,
    Responding,
}

/// Opening stream N implicitly opens all lower indices (RFC 9000 §2.1).
/// An absent entry below `next` is permanently closed. Keeping the gaps
/// open lets a reordered first packet arrive arbitrarily late. Only closed
/// streams replenish MAX_STREAMS, so even the gaps fit in the initial window.
#[derive(Default)]
pub(super) struct Requests {
    next: u64,
    // A gap consumes stream credit, but has no observed activity yet.
    open: BTreeMap<u64, Option<Phase>>,
    active: usize,
}

impl Requests {
    pub(super) fn observe(&mut self, id: u64, advertised: u64) -> Result<Option<Phase>> {
        let index = stream::stream_index(id);
        if id & 3 != 0 || index >= advertised {
            return Err(protocol("invalid or out-of-limit HTTP/3 request stream"));
        }
        if index >= self.next {
            let count = index + 1 - self.next;
            if count > (MAX_H3_STREAMS - self.open.len()) as u64 {
                return Err(protocol("HTTP/3 request stream limit exceeded"));
            }
            for n in self.next..=index {
                self.open.insert(n * 4, None);
            }
            self.next = index + 1;
        }
        let Some(phase) = self.open.get_mut(&id) else {
            return Ok(None);
        };
        if phase.is_none() {
            *phase = Some(Phase::Receiving);
            self.active += 1;
        }
        Ok(*phase)
    }

    pub(super) fn active(&self) -> usize {
        self.active
    }

    /// RFC 9114 §5.2 uses an exclusive request stream ID in GOAWAY.
    pub(super) fn first_unaccepted(&self) -> Option<u64> {
        (self.next < 1 << 60).then_some(self.next * 4)
    }

    pub(super) fn received(&mut self, id: u64) {
        if let Some(Some(phase)) = self.open.get_mut(&id) {
            *phase = Phase::Responding;
        }
    }

    pub(super) fn responding(&self, id: u64) -> bool {
        self.open.get(&id) == Some(&Some(Phase::Responding))
    }

    pub(super) fn close(&mut self, id: u64) -> bool {
        if let std::collections::btree_map::Entry::Occupied(entry) = self.open.entry(id) {
            if entry.get().is_some() {
                entry.remove();
                self.active -= 1;
                return true;
            }
        }
        false
    }

    /// Return credit in batches, or as soon as the peer would otherwise
    /// run out. `advertised` is updated only after the packet is sent.
    pub(super) fn next_limit(&self, advertised: u64) -> Option<u64> {
        let closed = self.next - self.open.len() as u64;
        let max = (closed + MAX_H3_STREAMS as u64).min(1 << 60);
        let batch = MAX_H3_STREAMS as u64 / 2;
        (max > advertised && (max - advertised >= batch || self.next == advertised)).then_some(max)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn old_retransmits_stay_closed_while_an_early_stream_is_missing() {
        let mut requests = Requests::default();
        let mut limit = MAX_H3_STREAMS as u64;
        for index in 1..4 * MAX_H3_STREAMS as u64 {
            let id = index * 4;
            assert_eq!(requests.observe(id, limit).unwrap(), Some(Phase::Receiving));
            requests.received(id);
            assert_eq!(
                requests.observe(id, limit).unwrap(),
                Some(Phase::Responding)
            );
            assert!(requests.close(id));
            assert!(!requests.close(id));
            assert_eq!(requests.open.len(), 1);
            if let Some(next) = requests.next_limit(limit) {
                limit = next;
            }
        }
        assert_eq!(requests.observe(4, limit).unwrap(), None);
        assert_eq!(requests.observe(0, limit).unwrap(), Some(Phase::Receiving));
        assert!(requests.observe(4 * limit, limit).is_err());
    }

    #[test]
    fn implicit_streams_consume_slots_until_the_response_is_released() {
        let mut requests = Requests::default();
        let limit = MAX_H3_STREAMS as u64;
        let id = 4 * (limit - 1);
        assert_eq!(requests.first_unaccepted(), Some(0));
        requests.observe(id, limit).unwrap();
        assert_eq!(requests.first_unaccepted(), Some(4 * limit));
        assert!(!requests.close(0));
        assert_eq!(requests.active(), 1);
        requests.received(id);
        assert_eq!(requests.next_limit(limit), None);
        assert!(requests.close(id));
        assert_eq!(requests.active(), 0);
        assert_eq!(requests.next_limit(limit), Some(limit + 1));
        assert_eq!(
            requests.observe(4 * limit, limit + 1).unwrap(),
            Some(Phase::Receiving)
        );
        assert_eq!(requests.open.len(), MAX_H3_STREAMS);
    }
}

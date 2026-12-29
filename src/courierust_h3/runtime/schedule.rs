//! One live deadline per connection. The ready queue holds fixed-size
//! local CIDs, so receiving a datagram never clones a heap-backed key.

use alloc::collections::{BTreeSet, VecDeque};
use std::time::Instant;

pub(super) type Id = [u8; 8];

#[derive(Default)]
pub(super) struct Schedule {
    timers: BTreeSet<(Instant, Id)>,
    ready: VecDeque<Id>,
}

#[derive(Default)]
pub(super) enum Ticket {
    #[default]
    Idle,
    Ready,
    Timer(Instant),
}

impl Schedule {
    pub(super) fn activate(&mut self, id: Id, ticket: &mut Ticket) {
        match *ticket {
            Ticket::Ready => return,
            Ticket::Timer(at) => {
                self.timers.remove(&(at, id));
            }
            Ticket::Idle => {}
        }
        *ticket = Ticket::Ready;
        self.ready.push_back(id);
    }

    pub(super) fn park(&mut self, id: Id, ticket: &mut Ticket, deadline: Option<Instant>) {
        *ticket = if let Some(at) = deadline {
            self.timers.insert((at, id));
            Ticket::Timer(at)
        } else {
            Ticket::Idle
        };
    }

    pub(super) fn cancel(&mut self, id: Id, ticket: Ticket) {
        // Already-ready IDs are skipped at dispatch if the connection was
        // closed by a subsequent packet from the same receive batch.
        if let Ticket::Timer(at) = ticket {
            self.timers.remove(&(at, id));
        }
    }

    pub(super) fn next_deadline(&self) -> Option<Instant> {
        self.timers.first().map(|(at, _)| *at)
    }

    pub(super) fn pop_ready(&mut self, now: Instant) -> Option<Id> {
        if let Some(id) = self.ready.pop_front() {
            return Some(id);
        }
        if self.next_deadline().is_some_and(|at| at <= now) {
            return self.timers.pop_first().map(|(_, id)| id);
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::time::Duration;

    #[test]
    fn repeated_input_coalesces_and_replaces_the_old_timer() {
        let mut schedule = Schedule::default();
        let mut tickets = Vec::new();
        let now = Instant::now();
        let later = now + Duration::from_secs(1);
        for n in 0..4096u64 {
            let mut ticket = Ticket::default();
            schedule.park(n.to_le_bytes(), &mut ticket, Some(later));
            tickets.push(ticket);
        }
        for _ in 0..1000 {
            schedule.activate(12u64.to_le_bytes(), &mut tickets[12]);
        }
        assert_eq!(schedule.pop_ready(now), Some(12u64.to_le_bytes()));
        assert_eq!(schedule.pop_ready(now), None);
        schedule.park(12u64.to_le_bytes(), &mut tickets[12], Some(now));
        assert_eq!(schedule.timers.len(), 4096);
        assert_eq!(schedule.pop_ready(now), Some(12u64.to_le_bytes()));
        schedule.cancel(0u64.to_le_bytes(), core::mem::take(&mut tickets[0]));
        assert_eq!(schedule.next_deadline(), Some(later));
        assert_eq!(
            core::iter::from_fn(|| schedule.pop_ready(later)).count(),
            4094
        );
    }
}

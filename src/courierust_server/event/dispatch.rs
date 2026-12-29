//! Single reactor, multiple consumers. Only the reactor owns the sender.
//! Waiting releases the queue mutex so dispatch wakes one worker directly.

use super::{ReadyBatch, DISPATCH_BATCH};
use crate::lock;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};

#[derive(Default)]
struct State {
    ready: VecDeque<ReadyBatch>,
    closed: bool,
}

#[derive(Default)]
pub(super) struct Workers {
    state: Mutex<State>,
    work: Condvar,
    polling: AtomicBool,
}

pub(super) struct Dispatcher(Arc<Workers>);

pub(super) fn queue() -> (Dispatcher, Arc<Workers>) {
    let workers = Arc::new(Workers::default());
    (Dispatcher(workers.clone()), workers)
}

impl Dispatcher {
    /// Arm before draining the control channel. A worker that completes
    /// before the swap has already published its message. One that completes
    /// afterwards interrupts the socket wait, even if the reactor races it
    /// between the last try_recv and poll.
    pub(super) fn arm(&self) {
        self.0.polling.swap(true, Ordering::AcqRel);
    }

    pub(super) fn wait_on_channel(&self) {
        self.0.polling.store(false, Ordering::Release);
    }

    pub(super) fn dispatch(&self, ids: Vec<usize>) {
        if ids.is_empty() {
            return;
        }
        if ids.len() <= DISPATCH_BATCH {
            self.push(ReadyBatch::new(ids));
        } else {
            for chunk in ids.chunks(DISPATCH_BATCH) {
                self.push(ReadyBatch::new(chunk.to_vec()));
            }
        }
    }

    fn push(&self, batch: ReadyBatch) {
        lock(&self.0.state).ready.push_back(batch);
        self.0.work.notify_one();
    }
}

impl Drop for Dispatcher {
    fn drop(&mut self) {
        lock(&self.0.state).closed = true;
        self.0.work.notify_all();
    }
}

impl Workers {
    pub(super) fn notify_reactor(&self, pipe: &std::net::TcpStream) {
        if self.polling.swap(false, Ordering::AcqRel) {
            super::wake_nudge(pipe);
        }
    }

    pub(super) fn next(&self) -> Option<ReadyBatch> {
        let mut state = lock(&self.state);
        loop {
            if let Some(batch) = state.ready.pop_front() {
                return Some(batch);
            }
            if state.closed {
                return None;
            }
            state = self.work.wait(state).unwrap_or_else(|e| e.into_inner());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shutdown_drains_batches_once_and_releases_all_waiters() {
        let (tx, rx) = queue();
        let workers = (0..4)
            .map(|_| {
                let rx = rx.clone();
                std::thread::spawn(move || {
                    let mut seen = Vec::new();
                    while let Some(batch) = rx.next() {
                        assert!((1..=DISPATCH_BATCH).contains(&batch.ids.len()));
                        seen.extend(batch.ids);
                    }
                    seen
                })
            })
            .collect::<Vec<_>>();
        tx.dispatch(Vec::new());
        tx.dispatch(vec![0]);
        tx.dispatch((1..1000).collect());
        drop(tx);
        let mut ids = workers
            .into_iter()
            .flat_map(|worker| worker.join().unwrap())
            .collect::<Vec<_>>();
        ids.sort_unstable();
        assert!(ids.into_iter().eq(0..1000));
    }
}

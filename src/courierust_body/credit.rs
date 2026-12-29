//! Consumer feedback for nonblocking transports. One counter per stream
//! tracks queued bytes, one per connection batches notifications. Neither
//! the application nor the driver waits for the other to make progress.

use crate::courierust_net::wake::wake_nudge;
use std::net::TcpStream;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Weak};

// The HTTP/2 client grants at least 256 KiB per stream. The driver takes
// releases on every turn, so only interrupt a sleeping driver at half a
// stream window. Exhaustion and cancellation still force prompt wakeups.
const BATCH: usize = 128 * 1024;
// The client can have at most 1 MiB of unreported consumption. Keep the
// wake request and the driver's zero-window flag in the same atomic so
// that a release racing the driver going to sleep cannot be missed.
const NOTIFY: usize = 1 << (usize::BITS - 1);
const BLOCKED: usize = NOTIFY >> 1;
const DETACHED: usize = usize::MAX - 1;
const CANCELLED: usize = usize::MAX;

pub(crate) struct Feedback {
    released: AtomicUsize,
    stream_window: usize,
    wake: Weak<TcpStream>,
}

impl Feedback {
    pub(crate) fn new(wake: &Arc<TcpStream>, stream_window: usize) -> Arc<Self> {
        Arc::new(Self {
            released: AtomicUsize::new(0),
            stream_window,
            wake: Arc::downgrade(wake),
        })
    }

    /// `Some(0)` requests a cancellation check without returning any bytes.
    pub(crate) fn take(&self, blocked: bool) -> Option<usize> {
        let armed = if blocked { BLOCKED } else { 0 };
        if self.released.load(Ordering::Acquire) == armed {
            return None;
        }
        let pending = self.released.swap(armed, Ordering::AcqRel) & !BLOCKED;
        (pending != 0).then_some(pending & !NOTIFY)
    }

    fn release(&self, n: usize, force: bool) {
        let before = if n == 0 && force {
            self.released.fetch_or(NOTIFY, Ordering::AcqRel)
        } else {
            self.released.fetch_add(n, Ordering::AcqRel)
        };
        let pending = before & !BLOCKED;
        if pending < BATCH && (force || before == BLOCKED || pending + n >= BATCH) {
            if let Some(wake) = self.wake.upgrade() {
                wake_nudge(&wake);
            }
        }
    }
}

pub(crate) struct Credit {
    queued: AtomicUsize,
    feedback: Arc<Feedback>,
}

impl Credit {
    pub(crate) fn new(feedback: &Arc<Feedback>) -> Arc<Self> {
        Arc::new(Self {
            queued: AtomicUsize::new(0),
            feedback: feedback.clone(),
        })
    }

    /// Charge before sending. A racing receiver drop either observes this
    /// charge or has already marked the stream as detached/cancelled.
    pub(crate) fn enqueue(&self, n: usize) {
        if crate::atomic::update_if(&self.queued, |q| (q < DETACHED).then(|| q + n)).is_none() {
            self.feedback.release(n, false);
        }
    }

    pub(crate) fn queued(&self) -> Option<usize> {
        match self.queued.load(Ordering::Acquire) {
            CANCELLED => None,
            DETACHED => Some(0),
            n => Some(n),
        }
    }
}

pub(super) struct Consumer(pub(super) Arc<Credit>);

impl Consumer {
    pub(super) fn consumed(&self, n: usize) {
        // ChannelStream is single-consumer. Only the producer can race
        // this decrement, and it can only increase the queued count.
        if self.0.queued.load(Ordering::Acquire) < DETACHED {
            let queued = self.0.queued.fetch_sub(n, Ordering::AcqRel);
            self.0
                .feedback
                .release(n, queued >= self.0.feedback.stream_window);
        }
    }

    pub(super) fn detach(&self) {
        self.finish(DETACHED);
    }

    fn finish(&self, state: usize) {
        if let Some(remaining) =
            crate::atomic::update_if(&self.0.queued, |q| (q < DETACHED).then_some(state))
        {
            // A fully drained, completed response has no driver-side
            // state left to cancel. Avoid a loopback write on this path.
            if remaining != 0 || Arc::strong_count(&self.0) > 1 {
                self.0.feedback.release(remaining, true);
            }
        }
    }
}

impl Drop for Consumer {
    fn drop(&mut self) {
        self.finish(CANCELLED);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::courierust_body::ChannelStream;
    use crate::courierust_bytes::Bytes;
    use std::sync::mpsc;

    fn pair() -> (Arc<Feedback>, Arc<Credit>, ChannelStream) {
        let feedback = Arc::new(Feedback {
            released: AtomicUsize::new(0),
            stream_window: 256 * 1024,
            wake: Weak::new(),
        });
        let credit = Credit::new(&feedback);
        let (tx, rx) = mpsc::channel();
        for _ in 0..5 {
            credit.enqueue(4);
            tx.send(Ok(Bytes::from_static(b"abcd"))).unwrap();
        }
        let stream = ChannelStream::controlled(rx, credit.clone());
        (feedback, credit, stream)
    }

    #[test]
    fn reads_and_cancellation_return_each_charge_once() {
        let (feedback, credit, stream) = pair();
        stream.recv().unwrap().unwrap();
        stream.try_recv().unwrap().unwrap();
        stream
            .recv_timeout(std::time::Duration::ZERO)
            .unwrap()
            .unwrap();
        stream.try_iter().next().unwrap().unwrap();
        assert_eq!(credit.queued(), Some(4));
        assert_eq!(feedback.take(false), Some(16));
        drop(stream);
        assert_eq!(credit.queued(), None);
        credit.enqueue(3);
        assert_eq!(feedback.take(false), Some(7));
        assert_eq!(feedback.take(false), None);
    }

    #[test]
    fn raw_receivers_detach_once_and_future_frames_release_immediately() {
        let (feedback, credit, stream) = pair();
        let raw: &mpsc::Receiver<_> = &stream;
        raw.recv().unwrap().unwrap();
        assert_eq!(feedback.take(false), Some(20));
        assert_eq!(stream.into_receiver().into_iter().count(), 4);
        credit.enqueue(8);
        assert_eq!(feedback.take(false), Some(8));
        assert_eq!(credit.queued(), Some(0));
    }

    #[test]
    fn one_byte_wakes_a_blocked_driver_and_the_next_read_batches_again() {
        use crate::courierust_net::poller::{fd_of, Poller, WAKE_ID};
        use crate::courierust_net::wake::{drain_wake, wakeup_pair};
        let (reader, writer) = wakeup_pair().unwrap();
        let writer = Arc::new(writer);
        let feedback = Feedback::new(&writer, 7);
        let consumer = Consumer(Credit::new(&feedback));
        let mut poller = Poller::new();
        let fd = Some(fd_of(&reader));
        consumer.0.enqueue(7);
        consumer.consumed(1);
        assert_eq!(poller.wait(1000, fd).unwrap(), [WAKE_ID]);
        drain_wake(&reader);
        assert_eq!(feedback.take(true), Some(1));
        consumer.consumed(1);
        assert_eq!(poller.wait(1000, fd).unwrap(), [WAKE_ID]);
        drain_wake(&reader);
        assert_eq!(feedback.take(false), Some(1));
        consumer.consumed(1);
        assert!(poller.wait(0, fd).unwrap().is_empty());
        assert_eq!(feedback.take(true), Some(1));
        assert_eq!(feedback.take(true), None);
        assert_eq!(feedback.take(false), None);
    }
}

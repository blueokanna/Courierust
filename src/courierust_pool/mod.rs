//! A bounded work queue and shared resource budgets for `no_std` executors.
//! The `std` feature also provides a work-stealing thread pool.

mod permit;
pub use permit::{Permit, PermitPool};

#[cfg(feature = "std")]
mod threaded;
#[cfg(feature = "std")]
pub use threaded::ThreadPool;

/// A fixed-capacity deque with separate owner and thief operations.
///
/// All `N` slots are inline. Operations take constant time and need no
/// allocator, atomics or `Send` bound. The caller supplies synchronization
/// if multiple workers share the queue. A zero-capacity queue rejects every
/// push, which can be useful when disabling local buffering.
///
/// ```
/// use courierust::courierust_pool::WorkQueue;
///
/// let mut ready = WorkQueue::<_, 2>::new();
/// ready.push(10).unwrap();
/// ready.push(20).unwrap();
/// assert_eq!(ready.push(30), Err(30));
/// assert_eq!(ready.pop(), Some(20));
/// assert_eq!(ready.steal(), Some(10));
/// ```
pub struct WorkQueue<T, const N: usize> {
    slots: [Option<T>; N],
    head: usize,
    len: usize,
}

impl<T, const N: usize> Default for WorkQueue<T, N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T, const N: usize> WorkQueue<T, N> {
    const EMPTY: Option<T> = None;

    /// Create an empty queue, including in a `const` context.
    pub const fn new() -> Self {
        Self {
            slots: [Self::EMPTY; N],
            head: 0,
            len: 0,
        }
    }

    /// Number of queued jobs.
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether there are no jobs to run or steal.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Whether the next push would return its job to the caller.
    pub const fn is_full(&self) -> bool {
        self.len == N
    }

    /// Append a job, returning it unchanged if all slots are occupied.
    pub fn push(&mut self, job: T) -> Result<(), T> {
        if self.is_full() {
            return Err(job);
        }
        let tail = (self.head + self.len) % N;
        self.slots[tail] = Some(job);
        self.len += 1;
        Ok(())
    }

    /// Take the newest job for the owner (LIFO).
    pub fn pop(&mut self) -> Option<T> {
        self.len = self.len.checked_sub(1)?;
        self.slots[(self.head + self.len) % N].take()
    }

    /// Take the oldest job for a peer (FIFO).
    pub fn steal(&mut self) -> Option<T> {
        self.len = self.len.checked_sub(1)?;
        let head = self.head;
        self.head = (head + 1) % N;
        self.slots[head].take()
    }
}

#[cfg(test)]
mod tests {
    use super::WorkQueue;
    use alloc::string::String;

    #[test]
    fn wraparound_preserves_both_ends_and_returns_overflow() {
        let mut q = WorkQueue::<_, 3>::new();
        for name in ["a", "b", "c"] {
            q.push(String::from(name)).unwrap();
        }
        let overflow = q.push(String::from("d")).unwrap_err();
        assert_eq!(q.steal().as_deref(), Some("a"));
        q.push(overflow).unwrap();
        assert_eq!(q.pop().as_deref(), Some("d"));
        q.push(String::from("e")).unwrap();
        assert_eq!(q.steal().as_deref(), Some("b"));
        assert_eq!(q.pop().as_deref(), Some("e"));
        assert_eq!(q.steal().as_deref(), Some("c"));
        assert!(q.pop().is_none());
    }

    #[test]
    fn zero_capacity_returns_ownership() {
        let mut q = WorkQueue::<_, 0>::new();
        assert_eq!(q.push(7), Err(7));
        assert_eq!(q.pop(), None);
        assert_eq!(q.steal(), None);
    }
}

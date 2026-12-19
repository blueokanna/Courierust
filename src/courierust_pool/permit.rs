use crate::shared::Shared;
#[cfg(not(target_has_atomic = "ptr"))]
use core::cell::Cell;
#[cfg(target_has_atomic = "ptr")]
use core::sync::atomic::{AtomicUsize, Ordering};

#[cfg(target_has_atomic = "ptr")]
type Counter = AtomicUsize;
#[cfg(not(target_has_atomic = "ptr"))]
type Counter = Cell<usize>;

/// A nonblocking budget shared by all clones. Units can represent sockets,
/// jobs or bytes. One allocation creates the counter. Acquiring and releasing
/// permits allocate nothing. Targets without pointer atomics use `Rc` and
/// `Cell`, so the budget and its permits stay on one thread.
///
/// ```
/// use courierust::courierust_pool::PermitPool;
///
/// let bytes = PermitPool::new(4096);
/// let reserved = bytes.try_acquire_many(3072).unwrap();
/// assert!(bytes.try_acquire_many(2048).is_none());
/// drop(reserved);
/// assert_eq!(bytes.available(), 4096);
/// ```
#[derive(Clone, Debug)]
pub struct PermitPool {
    available: Shared<Counter>,
}

/// An owned reservation. Moving it transfers responsibility for releasing
/// the units. Dropping it returns all units to the originating pool.
#[derive(Debug)]
#[must_use = "dropping the permit immediately releases its units"]
pub struct Permit {
    available: Shared<Counter>,
    units: usize,
}

impl PermitPool {
    /// Create a budget with `capacity` units. Zero admits no positive request.
    pub fn new(capacity: usize) -> Self {
        Self {
            available: Shared::new(Counter::new(capacity)),
        }
    }

    /// Snapshot of the remaining units. Use `try_acquire_many` to reserve them.
    pub fn available(&self) -> usize {
        #[cfg(target_has_atomic = "ptr")]
        return self.available.load(Ordering::Relaxed);
        #[cfg(not(target_has_atomic = "ptr"))]
        self.available.get()
    }

    /// Reserve one unit without waiting.
    pub fn try_acquire(&self) -> Option<Permit> {
        self.try_acquire_many(1)
    }

    /// Reserve all requested units or leave the budget unchanged. A request
    /// for zero units always succeeds. Permits only account for capacity and
    /// do not synchronize access to application data.
    pub fn try_acquire_many(&self, units: usize) -> Option<Permit> {
        #[cfg(target_has_atomic = "ptr")]
        {
            let mut free = self.available();
            loop {
                match self.available.compare_exchange_weak(
                    free,
                    free.checked_sub(units)?,
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => break,
                    Err(current) => free = current,
                }
            }
        }
        #[cfg(not(target_has_atomic = "ptr"))]
        self.available.set(self.available.get().checked_sub(units)?);
        Some(Permit {
            available: self.available.clone(),
            units,
        })
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        #[cfg(target_has_atomic = "ptr")]
        self.available.fetch_add(self.units, Ordering::Relaxed);
        #[cfg(not(target_has_atomic = "ptr"))]
        self.available.set(self.available.get() + self.units);
    }
}

#[cfg(test)]
mod tests {
    use super::PermitPool;

    #[test]
    fn reservations_are_all_or_nothing_and_return_to_all_clones() {
        let pool = PermitPool::new(usize::MAX);
        let other = pool.clone();
        let first = pool.try_acquire_many(usize::MAX - 1).unwrap();
        assert!(other.try_acquire_many(2).is_none());
        let last = other.try_acquire().unwrap();
        assert!(pool.try_acquire().is_none());
        drop(first);
        assert_eq!(other.available(), usize::MAX - 1);
        drop(last);
        assert_eq!(pool.available(), usize::MAX);
        assert!(PermitPool::new(0).try_acquire().is_none());
    }

    #[cfg(feature = "std")]
    #[test]
    fn concurrent_claims_never_exceed_capacity() {
        let pool = PermitPool::new(6);
        let start = std::sync::Barrier::new(8);
        std::thread::scope(|scope| {
            let handles: Vec<_> = (0..8)
                .map(|_| {
                    scope.spawn(|| {
                        start.wait();
                        pool.try_acquire_many(2)
                    })
                })
                .collect();
            let held: Vec<_> = handles
                .into_iter()
                .filter_map(|h| h.join().unwrap())
                .collect();
            assert_eq!(held.len(), 3);
            assert_eq!(pool.available(), 0);
        });
        assert_eq!(pool.available(), 6);
    }
}

//! Shared admission for multiplexed transports. Opening a socket never
//! holds the pool lock. Its slot remains charged until publication or drop.

use super::{H2Conn, H3Conn};
use crate::courierust_error::{Error, Result};
use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::{Condvar, Mutex};
use std::time::Instant;

pub(super) trait Driver: Clone {
    fn accepting(&self) -> bool;
    /// Prefer usable capacity, then idle drivers, then the lowest load.
    fn rank(&self) -> (bool, bool, usize);
    fn reserve(&self, bytes: usize);
}

impl Driver for H2Conn {
    fn accepting(&self) -> bool {
        self.accepting.load(Ordering::Acquire)
    }

    fn rank(&self) -> (bool, bool, usize) {
        self.selection_rank()
    }

    fn reserve(&self, bytes: usize) {
        self.reserve(bytes);
    }
}

impl Driver for H3Conn {
    fn accepting(&self) -> bool {
        self.accepting.load(Ordering::Acquire)
    }

    fn rank(&self) -> (bool, bool, usize) {
        let n = self.reservations();
        (n > 0, n > 0, n)
    }

    fn reserve(&self, _: usize) {
        self.reserve();
    }
}

struct Origin<D> {
    drivers: Vec<D>,
    opening: usize,
}

pub(super) struct Pool<D> {
    origins: Mutex<HashMap<String, Origin<D>>>,
    changed: Condvar,
    limit: usize,
}

pub(super) enum Slot<'a, D> {
    Reuse(D),
    Open(Opening<'a, D>),
}

pub(super) struct Opening<'a, D> {
    pool: &'a Pool<D>,
    key: &'a str,
    published: bool,
}

impl<D: Driver> Pool<D> {
    pub(super) fn new(limit: usize) -> Self {
        Self {
            origins: Mutex::new(HashMap::new()),
            changed: Condvar::new(),
            limit: limit.max(1),
        }
    }

    pub(super) fn acquire<'a>(
        &'a self,
        key: &'a str,
        bytes: usize,
        deadline: Option<Instant>,
    ) -> Result<Slot<'a, D>> {
        let mut origins = crate::lock(&self.origins);
        loop {
            if deadline.is_some_and(|at| Instant::now() >= at) {
                return Err(Error::timeout("waiting for a connection slot"));
            }
            let origin = match origins.get_mut(key) {
                Some(origin) => origin,
                None => origins.entry(key.to_owned()).or_insert_with(|| Origin {
                    drivers: Vec::new(),
                    opening: 0,
                }),
            };
            origin.drivers.retain(Driver::accepting);
            let best = origin
                .drivers
                .iter()
                .map(|d| (d.rank(), d))
                .min_by_key(|(rank, _)| *rank);
            if let Some(((full, _, _), driver)) = best {
                if !full || origin.drivers.len() >= self.limit {
                    driver.reserve(bytes);
                    return Ok(Slot::Reuse(driver.clone()));
                }
            }
            if origin.drivers.len() + origin.opening < self.limit {
                origin.opening += 1;
                return Ok(Slot::Open(Opening {
                    pool: self,
                    key,
                    published: false,
                }));
            }
            // The last slot is being opened. The condition and wait share
            // the same mutex, including when the opener fails or unwinds.
            origins = if let Some(at) = deadline {
                self.changed
                    .wait_timeout(origins, at.saturating_duration_since(Instant::now()))
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .0
            } else {
                self.changed
                    .wait(origins)
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
            };
        }
    }

    pub(super) fn drivers_mut(&mut self) -> impl Iterator<Item = &D> {
        self.origins
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .flat_map(|origin| &origin.drivers)
    }
}

impl<D> Opening<'_, D> {
    /// The initial reservation (or h2c stream 1) must already be visible.
    pub(super) fn publish(mut self, driver: D) {
        let mut origins = crate::lock(&self.pool.origins);
        let origin = origins.get_mut(self.key).expect("opening owns a slot");
        origin.drivers.push(driver);
        origin.opening -= 1;
        self.published = true;
        self.pool.changed.notify_all();
    }
}

impl<D> Drop for Opening<'_, D> {
    fn drop(&mut self) {
        if self.published {
            return;
        }
        let mut origins = crate::lock(&self.pool.origins);
        if let Some(origin) = origins.get_mut(self.key) {
            origin.opening -= 1;
            if origin.opening == 0 && origin.drivers.is_empty() {
                origins.remove(self.key);
            }
        }
        self.pool.changed.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{atomic::AtomicUsize, Arc};

    #[derive(Clone, Default)]
    struct TestDriver(Arc<AtomicUsize>);

    impl Driver for TestDriver {
        fn accepting(&self) -> bool {
            true
        }
        fn rank(&self) -> (bool, bool, usize) {
            let n = self.0.load(Ordering::Acquire);
            (n >= 1, n >= 1, n)
        }
        fn reserve(&self, _: usize) {
            self.0.fetch_add(1, Ordering::Release);
        }
    }

    #[test]
    fn failed_open_releases_slot_and_publication_wakes_waiters() {
        let pool = Pool::<TestDriver>::new(1);
        let Slot::Open(first) = pool.acquire("a", 0, None).unwrap() else {
            panic!()
        };
        let deadline = Instant::now() + std::time::Duration::from_millis(10);
        assert!(
            matches!(pool.acquire("a", 0, Some(deadline)), Err(e) if e.kind == crate::ErrorKind::Timeout)
        );
        std::thread::scope(|scope| {
            let waiter = scope.spawn(|| {
                let Slot::Open(next) = pool.acquire("a", 0, None).unwrap() else {
                    panic!()
                };
                let driver = TestDriver::default();
                driver.reserve(0);
                next.publish(driver);
            });
            let Slot::Open(other) = pool.acquire("b", 0, None).unwrap() else {
                panic!()
            };
            drop(other);
            drop(first);
            waiter.join().unwrap();
            let Slot::Reuse(driver) = pool.acquire("a", 0, None).unwrap() else {
                panic!()
            };
            assert_eq!(driver.0.load(Ordering::Acquire), 2);
        });
        assert_eq!(crate::lock(&pool.origins).len(), 1);
    }
}

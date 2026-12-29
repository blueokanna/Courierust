use super::{PermitPool, WorkQueue};
use crate::lock;
use std::cell::Cell;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::{self, JoinHandle};

type Job = Box<dyn FnOnce() + Send + 'static>;
const LOCAL_CAPACITY: usize = 64;

thread_local! {
    // Identity only. The worker owns an Arc for the lifetime of this binding.
    static CURRENT: Cell<Option<(*const Shared, usize)>> = const { Cell::new(None) };
}

#[repr(align(64))]
#[derive(Default)]
struct Local {
    ready: AtomicBool,
    jobs: Mutex<WorkQueue<Job, LOCAL_CAPACITY>>,
}

impl Local {
    fn push(&self, job: Job) -> Result<(), Job> {
        let mut jobs = lock(&self.jobs);
        jobs.push(job)?;
        if jobs.len() == 1 {
            self.ready.store(true, Ordering::SeqCst);
        }
        Ok(())
    }

    fn take(
        &self,
        pop: impl FnOnce(&mut WorkQueue<Job, LOCAL_CAPACITY>) -> Option<Job>,
    ) -> Option<Job> {
        if !self.ready.load(Ordering::SeqCst) {
            return None;
        }
        let mut jobs = lock(&self.jobs);
        let job = pop(&mut jobs);
        if jobs.is_empty() {
            self.ready.store(false, Ordering::SeqCst);
        }
        job
    }
}

// Producers and consumers mutate different queue headers on the hot path.
#[repr(align(64))]
#[derive(Default)]
struct JobQueue(Mutex<VecDeque<Job>>);

struct Shared {
    global: JobQueue,
    // Only workers take this lock, always before `global` if they need both.
    batch: JobQueue,
    locals: Box<[Local]>,
    has_work: Condvar,
    drained: Condvar,
    // Written under `global`. Local producers can check this without taking it.
    idle: AtomicUsize,
    shutdown: AtomicBool,
}

impl Shared {
    fn current_worker(&self) -> Option<usize> {
        let (pool, id) = CURRENT.try_with(Cell::get).ok()??;
        std::ptr::eq(pool, self).then_some(id)
    }

    fn submit(&self, job: Job) {
        let job = if let Some(id) = self.current_worker() {
            match self.locals[id].push(job) {
                Ok(()) => {
                    if self.idle.load(Ordering::SeqCst) != 0 {
                        drop(lock(&self.global.0));
                        self.has_work.notify_one();
                    }
                    return;
                }
                Err(job) => job,
            }
        } else {
            job
        };
        let mut global = lock(&self.global.0);
        global.push_back(job);
        let wake = self.idle.load(Ordering::Relaxed) != 0;
        drop(global);
        if wake {
            self.has_work.notify_one();
        }
    }

    fn run(&self, id: usize) {
        CURRENT.with(|slot| slot.set(Some((self, id))));
        let mut cursor = id;
        let mut burst = 0;
        while !self.shutdown.load(Ordering::Acquire) {
            if burst < LOCAL_CAPACITY {
                if let Some(job) = self.locals[id].take(WorkQueue::pop) {
                    burst += 1;
                    run_job(job);
                    continue;
                }
            }
            burst = 0;
            let Some(job) = self.next(id, &mut cursor) else {
                break;
            };
            run_job(job);
        }
        CURRENT.with(|slot| slot.set(None));
    }

    fn next(&self, id: usize, cursor: &mut usize) -> Option<Job> {
        loop {
            let mut batch = lock(&self.batch.0);
            if self.shutdown.load(Ordering::Acquire) {
                return None;
            }
            if let Some(job) = batch.pop_front() {
                return Some(job);
            }
            let mut global = lock(&self.global.0);
            if self.shutdown.load(Ordering::Acquire) {
                return None;
            }
            if !global.is_empty() {
                // Swap only into an empty batch. New arrivals cannot overtake it.
                core::mem::swap(&mut *batch, &mut *global);
                return batch.pop_front();
            }
            drop(batch);
            // At the burst limit the owner can still have older work.
            if let Some(job) = self.locals[id].take(WorkQueue::steal) {
                return Some(job);
            }
            let idle = self.idle.fetch_add(1, Ordering::SeqCst) + 1;
            if idle == self.locals.len() {
                self.drained.notify_all();
            } else {
                for _ in 0..self.locals.len() {
                    *cursor = (*cursor + 1) % self.locals.len();
                    if *cursor != id {
                        if let Some(job) = self.locals[*cursor].take(WorkQueue::steal) {
                            self.idle.fetch_sub(1, Ordering::SeqCst);
                            return Some(job);
                        }
                    }
                }
            }
            let _guard = self
                .has_work
                .wait(global)
                .unwrap_or_else(PoisonError::into_inner);
            self.idle.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

fn run_job(job: Job) {
    if let Err(panic) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(job)) {
        use std::io::Write;
        let msg = panic
            .downcast_ref::<&str>()
            .copied()
            .or_else(|| panic.downcast_ref::<String>().map(String::as_str))
            .unwrap_or("unknown panic");
        let _ = writeln!(std::io::stderr(), "courierust pool: job panicked: {msg}");
    }
}

/// A work-stealing thread pool for blocking connection handlers.
///
/// External submissions enter an unbounded FIFO. Each worker can keep up
/// to 64 nested jobs locally. It checks the FIFO after at most 64 local
/// pops. Idle peers take the oldest job from a local queue.
///
/// Dropping the pool stops workers after their current job and can discard
/// pending jobs. Call [`Self::join`] first to wait for completion.
pub struct ThreadPool {
    shared: Arc<Shared>,
    handles: Vec<JoinHandle<()>>,
}

impl Default for ThreadPool {
    fn default() -> Self {
        Self::new().unwrap_or_else(|_| Self::with_size(1).expect("pool"))
    }
}

impl ThreadPool {
    /// Create a pool with one worker per logical core.
    pub fn new() -> std::io::Result<Self> {
        let count = thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4);
        Self::with_size(count)
    }

    /// Create a pool with `size` workers.
    pub fn with_size(size: usize) -> std::io::Result<Self> {
        let size = size.max(1);
        let mut pool = Self {
            shared: Arc::new(Shared {
                global: JobQueue::default(),
                batch: JobQueue::default(),
                locals: (0..size).map(|_| Local::default()).collect(),
                has_work: Condvar::new(),
                drained: Condvar::new(),
                idle: AtomicUsize::new(0),
                shutdown: AtomicBool::new(false),
            }),
            handles: Vec::with_capacity(size),
        };
        // A spawn error drops the partially built pool and joins earlier workers.
        for id in 0..size {
            let shared = Arc::clone(&pool.shared);
            let handle = thread::Builder::new()
                .name(format!("courierust-worker-{id}"))
                .spawn(move || shared.run(id))?;
            pool.handles.push(handle);
        }
        Ok(pool)
    }

    /// Number of workers.
    pub fn len(&self) -> usize {
        self.handles.len()
    }

    /// Whether the pool has no workers.
    pub fn is_empty(&self) -> bool {
        self.handles.is_empty()
    }

    /// Submit a job. The job runs on whichever worker picks it up.
    pub fn spawn<F>(&self, f: F)
    where
        F: FnOnce() + Send + 'static,
    {
        self.shared.submit(Box::new(f));
    }

    /// Submit only if one unit is available in `budget`. A rejected closure
    /// is returned intact, before boxing or submitting it. The unit covers
    /// queueing and execution, including unwinding and cancellation.
    ///
    /// This limit applies to jobs using the same budget, even across pools.
    /// Ordinary [`Self::spawn`] calls do not participate.
    pub fn try_spawn<F>(&self, budget: &PermitPool, job: F) -> Result<(), F>
    where
        F: FnOnce() + Send + 'static,
    {
        let Some(permit) = budget.try_acquire() else {
            return Err(job);
        };
        self.spawn(move || {
            let _permit = permit;
            job();
        });
        Ok(())
    }

    /// Wait until all workers are idle and all queues are empty, including
    /// jobs submitted by other jobs. The pool remains reusable. Concurrent
    /// producers can extend this wait or submit more work after it returns.
    ///
    /// # Panics
    ///
    /// Panics on a worker of this pool, which cannot wait for itself.
    pub fn join(&self) {
        assert!(
            self.shared.current_worker().is_none(),
            "cannot join one's own pool"
        );
        let mut global = lock(&self.shared.global.0);
        while !global.is_empty() || self.shared.idle.load(Ordering::Relaxed) != self.len() {
            global = self
                .shared
                .drained
                .wait(global)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// Stop taking work without waiting for synchronous user code. The
    /// remaining workers own `Shared` until they return from their jobs.
    pub(crate) fn shutdown_detached(mut self) {
        self.stop_workers();
        self.handles.clear();
        // A stalled handler must not pin queued requests on the shared FIFO.
        let batch = core::mem::take(&mut *lock(&self.shared.batch.0));
        let global = core::mem::take(&mut *lock(&self.shared.global.0));
        drop((batch, global));
    }

    fn stop_workers(&self) {
        let global = lock(&self.shared.global.0);
        self.shared.shutdown.store(true, Ordering::Release);
        drop(global);
        self.shared.has_work.notify_all();
    }
}

impl Drop for ThreadPool {
    fn drop(&mut self) {
        if self.handles.is_empty() {
            return;
        }
        self.stop_workers();
        if self.shared.current_worker().is_none() {
            for handle in self.handles.drain(..) {
                let _ = handle.join();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::time::Duration;

    const TIMEOUT: Duration = Duration::from_secs(5);

    #[test]
    fn detached_shutdown_releases_queued_jobs_before_a_busy_worker_returns() {
        let pool = ThreadPool::with_size(1).unwrap();
        let (started, running) = mpsc::channel();
        let (release, resume) = mpsc::channel();
        let (returned, finished) = mpsc::channel();
        pool.spawn(move || {
            started.send(()).unwrap();
            resume.recv_timeout(TIMEOUT).unwrap();
            returned.send(()).unwrap();
        });
        running.recv_timeout(TIMEOUT).unwrap();
        let (queued, outcome) = mpsc::channel();
        pool.spawn(move || queued.send(()).unwrap());
        pool.shutdown_detached();
        assert_eq!(outcome.try_recv(), Err(mpsc::TryRecvError::Disconnected));
        release.send(()).unwrap();
        finished.recv_timeout(TIMEOUT).unwrap();
    }

    #[test]
    fn blocking_jobs_can_use_every_parked_worker() {
        let pool = ThreadPool::with_size(4).unwrap();
        for _ in 0..16 {
            pool.join();
            let (started, rx) = mpsc::channel();
            let mut releases = Vec::new();
            for _ in 0..pool.len() {
                let (release, wait) = mpsc::channel();
                releases.push(release);
                let started = started.clone();
                pool.spawn(move || {
                    started.send(()).unwrap();
                    let _ = wait.recv_timeout(TIMEOUT);
                });
            }
            for _ in 0..pool.len() {
                rx.recv_timeout(TIMEOUT).unwrap();
            }
            for release in releases {
                release.send(()).unwrap();
            }
        }
    }

    #[test]
    fn external_submissions_stay_fifo_across_refills() {
        let pool = ThreadPool::with_size(1).unwrap();
        let (tx, rx) = mpsc::channel();
        let (release, wait) = mpsc::channel();
        pool.spawn(move || wait.recv_timeout(TIMEOUT).unwrap());
        for i in 0..128 {
            let tx = tx.clone();
            pool.spawn(move || tx.send(i).unwrap());
        }
        release.send(()).unwrap();
        assert_eq!(rx.recv_timeout(TIMEOUT).unwrap(), 0);
        pool.spawn(move || tx.send(128).unwrap());
        pool.join();
        assert!(rx.try_iter().eq(1..=128));
    }

    #[test]
    fn owner_uses_lifo_and_services_fifo_overflow() {
        let pool = Arc::new(ThreadPool::with_size(1).unwrap());
        let inner = pool.clone();
        let (tx, rx) = mpsc::channel();
        pool.spawn(move || {
            for i in 0..LOCAL_CAPACITY - 1 {
                let tx = tx.clone();
                inner.spawn(move || tx.send(i).unwrap());
            }
            let children = inner.clone();
            let nested = tx.clone();
            inner.spawn(move || {
                nested.send(LOCAL_CAPACITY - 1).unwrap();
                children.spawn(move || nested.send(LOCAL_CAPACITY + 1).unwrap());
            });
            inner.spawn(move || tx.send(LOCAL_CAPACITY).unwrap());
        });
        pool.join();
        let mut order: Vec<_> = rx.try_iter().collect();
        assert_eq!(order[0], LOCAL_CAPACITY - 1);
        assert_eq!(order[1], LOCAL_CAPACITY + 1);
        assert_eq!(order[LOCAL_CAPACITY], LOCAL_CAPACITY);
        assert_eq!(order[LOCAL_CAPACITY + 1], 0);
        order.sort_unstable();
        assert_eq!(order, (0..=LOCAL_CAPACITY + 1).collect::<Vec<_>>());
    }

    #[test]
    fn parked_peer_can_steal_while_owner_is_blocked() {
        let pool = Arc::new(ThreadPool::with_size(2).unwrap());
        let inner = pool.clone();
        pool.join();
        let (tx, rx) = mpsc::channel();
        let (release, wait) = mpsc::channel();
        pool.spawn(move || {
            let owner = thread::current().id();
            inner.spawn(move || tx.send((owner, thread::current().id())).unwrap());
            let _ = wait.recv_timeout(TIMEOUT);
        });
        let (owner, thief) = rx.recv_timeout(TIMEOUT).unwrap();
        release.send(()).unwrap();
        assert_ne!(owner, thief);
    }

    #[test]
    fn submissions_to_another_pool_stay_there() {
        let a = ThreadPool::with_size(1).unwrap();
        let b = Arc::new(ThreadPool::with_size(1).unwrap());
        let other = b.clone();
        let (tx, rx) = mpsc::channel();
        a.spawn(move || {
            let source = thread::current().id();
            other.spawn(move || tx.send((source, thread::current().id())).unwrap());
        });
        let (source, target) = rx.recv_timeout(TIMEOUT).unwrap();
        assert_ne!(source, target);
    }

    #[test]
    fn join_includes_descendants_and_pool_is_reusable_after_panic() {
        let pool = Arc::new(ThreadPool::with_size(4).unwrap());
        let counter = Arc::new(AtomicUsize::new(0));
        pool.spawn(|| panic!("job failed"));
        for round in 1..=4 {
            for _ in 0..32 {
                let counter = counter.clone();
                let inner = pool.clone();
                pool.spawn(move || {
                    for _ in 0..32 {
                        let counter = counter.clone();
                        inner.spawn(move || {
                            counter.fetch_add(1, Ordering::Relaxed);
                        });
                    }
                });
            }
            pool.join();
            assert_eq!(counter.load(Ordering::Relaxed), round * 1024);
        }
    }

    #[test]
    fn shared_budget_includes_running_and_queued_jobs_and_recovers_after_unwind() {
        let a = ThreadPool::with_size(1).unwrap();
        let b = ThreadPool::with_size(1).unwrap();
        let budget = PermitPool::new(2);
        let (started, ready) = mpsc::channel();
        let (release, wait) = mpsc::channel();
        assert!(a
            .try_spawn(&budget, move || {
                started.send(()).unwrap();
                wait.recv_timeout(TIMEOUT).unwrap();
            })
            .is_ok());
        ready.recv_timeout(TIMEOUT).unwrap();
        assert!(a.try_spawn(&budget, || panic!("handler failed")).is_ok());
        let (tx, rx) = mpsc::channel();
        let rejected = b
            .try_spawn(&budget, move || tx.send(42).unwrap())
            .unwrap_err();
        release.send(()).unwrap();
        a.join();
        assert_eq!(budget.available(), 2);
        assert!(b.try_spawn(&budget, rejected).is_ok());
        b.join();
        assert_eq!(rx.recv().unwrap(), 42);
        assert_eq!(budget.available(), 2);
    }

    #[test]
    fn last_handle_can_be_dropped_by_a_worker() {
        let pool = Arc::new(ThreadPool::with_size(1).unwrap());
        let last = pool.clone();
        let (release, wait) = mpsc::channel();
        let (tx, rx) = mpsc::channel();
        pool.spawn(move || {
            wait.recv_timeout(TIMEOUT).unwrap();
            drop(last);
            tx.send(()).unwrap();
        });
        drop(pool);
        release.send(()).unwrap();
        rx.recv_timeout(TIMEOUT).unwrap();
    }
}

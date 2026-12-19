//! Fixed worker counts, identical leaf jobs and completion checks for each pool.

use courierust::courierust_pool::ThreadPool;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

const LEAVES: usize = 32_768;
const ROUNDS: usize = 12;

trait Submit: Send + Sync + 'static {
    fn submit(&self, job: impl FnOnce() + Send + 'static);
}

impl Submit for ThreadPool {
    fn submit(&self, job: impl FnOnce() + Send + 'static) {
        self.spawn(job);
    }
}

#[cfg(pool_baseline)]
impl Submit for before::courierust_pool::ThreadPool {
    fn submit(&self, job: impl FnOnce() + Send + 'static) {
        self.spawn(job);
    }
}

impl Submit for rayon_core::ThreadPool {
    fn submit(&self, job: impl FnOnce() + Send + 'static) {
        self.spawn(job);
    }
}

impl Submit for threadpool::ThreadPool {
    fn submit(&self, job: impl FnOnce() + Send + 'static) {
        self.execute(job);
    }
}

struct Batch {
    seen: Box<[AtomicUsize]>,
    remaining: AtomicUsize,
    done: mpsc::Sender<()>,
}

fn leaf(pool: &impl Submit, batch: &Arc<Batch>, id: usize) {
    let batch = Arc::clone(batch);
    pool.submit(move || {
        batch.seen[id].fetch_add(1, Ordering::Relaxed);
        if batch.remaining.fetch_sub(1, Ordering::AcqRel) == 1 {
            batch.done.send(()).unwrap();
        }
    });
}

fn measure<P: Submit>(pool: &Arc<P>, fanout: usize) -> Duration {
    let (done, rx) = mpsc::channel();
    let batch = Arc::new(Batch {
        seen: (0..LEAVES).map(|_| AtomicUsize::new(0)).collect(),
        remaining: AtomicUsize::new(LEAVES),
        done,
    });
    let start = Instant::now();
    if fanout > 0 {
        for first in (0..LEAVES).step_by(fanout) {
            let children = Arc::clone(pool);
            let batch = Arc::clone(&batch);
            pool.submit(move || {
                for id in first..(first + fanout).min(LEAVES) {
                    leaf(&*children, &batch, id);
                }
            });
        }
    } else {
        for id in 0..LEAVES {
            leaf(&**pool, &batch, id);
        }
    }
    rx.recv_timeout(Duration::from_secs(30))
        .expect("incomplete batch");
    let elapsed = start.elapsed();
    assert!(batch.seen.iter().all(|n| n.load(Ordering::Relaxed) == 1));
    elapsed
}

fn main() {
    for workers in [1, 4] {
        let courierust = Arc::new(ThreadPool::with_size(workers).unwrap());
        #[cfg(pool_baseline)]
        let prior = Arc::new(before::courierust_pool::ThreadPool::with_size(workers).unwrap());
        let rayon = Arc::new(
            rayon_core::ThreadPoolBuilder::new()
                .num_threads(workers)
                .build()
                .unwrap(),
        );
        let threadpool = Arc::new(threadpool::ThreadPool::new(workers));
        compare(
            workers,
            &[
                ("courierust", &|fanout| measure(&courierust, fanout)),
                #[cfg(pool_baseline)]
                ("baseline", &|fanout| measure(&prior, fanout)),
                ("rayon-core", &|fanout| measure(&rayon, fanout)),
                ("threadpool", &|fanout| measure(&threadpool, fanout)),
            ],
        );
    }
}

type Engine<'a> = (&'static str, &'a dyn Fn(usize) -> Duration);

fn compare(workers: usize, engines: &[Engine<'_>]) {
    for fanout in [0, 8, 64, 256] {
        let case = if fanout == 0 { "external" } else { "nested" };
        for round in 0..=ROUNDS {
            for offset in 0..engines.len() {
                let (name, run) = engines[(round + offset) % engines.len()];
                let elapsed = run(fanout);
                if round > 0 {
                    println!(
                        "POOL|case={case}|workers={workers}|fanout={fanout}|engine={name}|round={round}|leaves={LEAVES}|elapsed_ns={}",
                        elapsed.as_nanos()
                    );
                }
            }
        }
    }
}

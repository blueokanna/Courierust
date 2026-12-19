# courierust_pool

## Portable queue

`WorkQueue<T, N>` stores `N` jobs inline and uses only `core`. It needs no atomics or heap allocation. The crate as a whole still requires `alloc`. The caller controls synchronization and decides what to do with a rejected job.

```rust
use courierust::courierust_pool::WorkQueue;

let mut q = WorkQueue::<_, 2>::new();
q.push(1).unwrap();
q.push(2).unwrap();
assert_eq!(q.push(3), Err(3));
assert_eq!(q.steal(), Some(1));
assert_eq!(q.pop(), Some(2));
```

## Shared capacity with `no_std` and `alloc`

`PermitPool` reserves units for jobs, connections or bytes. Creation allocates one counter. Cloning, reserving and releasing use no further allocations. Targets with pointer atomics use `Arc` and an atomic counter. Other targets use `Rc` and `Cell` for single-threaded use. Reservations only track capacity. Synchronize the data separately.

```rust
use courierust::courierust_pool::PermitPool;

let bytes = PermitPool::new(1024);
let held = bytes.try_acquire_many(768).unwrap();
assert!(bytes.try_acquire_many(512).is_none());
drop(held);
assert_eq!(bytes.available(), 1024);
```

## Thread pool with `std`

The server uses this pool for blocking connections and HTTP/3 handlers. External jobs and submissions from another pool enter the global FIFO. A worker submitting to its own pool fills a 64-slot local queue first. Overflow goes to the FIFO, so the total backlog is unbounded. Captured closures can allocate.

The FIFO uses two buffers. Once workers exhaust a batch, one worker swaps in the pending submissions under both locks. All workers can take those jobs while producers fill the other buffer. The swap preserves dequeue order. Jobs can finish in any order.

The owner pops the newest job first. After at most 64 local pops it checks the FIFO, then takes its own oldest job if the FIFO is empty. An idle worker scans peers in rotation for their oldest job before waiting on a condition variable. A scan costs at most one pass over the workers and allocates no temporary list.

`join()` waits for an idle pool including nested work. Call it from outside the pool. Blocking all workers on their own children can prevent progress. Dropping the pool can discard pending jobs and normally joins the workers. If a worker drops the final handle, it signals shutdown and detaches the threads to avoid waiting for itself.

`try_spawn` limits queued and running jobs sharing a budget, even across pools. When full, it returns the closure before boxing it. Completion, unwinding and discarded jobs release the reservation. `spawn` bypasses the budget. `PermitPool::new(0)` rejects every job.

```rust
use courierust::courierust_pool::{PermitPool, ThreadPool};

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let pool = ThreadPool::with_size(4)?;
let budget = PermitPool::new(16);
assert!(pool.try_spawn(&budget, || { /* handle a connection */ }).is_ok());
pool.join();
assert_eq!(budget.available(), 16);
# Ok(())
# }
```

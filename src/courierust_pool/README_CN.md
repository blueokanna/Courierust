# courierust_pool

## 可移植队列

`WorkQueue<T, N>` 用内联空间保存 `N` 个任务，只使用 `core`，无需原子操作或堆分配。整个 crate 仍需要 `alloc`。调用方负责同步，并决定如何处理队列满时原样返回的任务。

```rust
use courierust::courierust_pool::WorkQueue;

let mut q = WorkQueue::<_, 2>::new();
q.push(1).unwrap();
q.push(2).unwrap();
assert_eq!(q.push(3), Err(3));
assert_eq!(q.steal(), Some(1));
assert_eq!(q.pop(), Some(2));
```

## `no_std` 和 `alloc` 下的共享配额

`PermitPool` 可以按任务、连接或字节预留容量。创建时分配一个计数器，克隆、申请和归还时都无需额外分配。支持指针宽度原子操作的目标用 `Arc` 和原子计数器，其他目标用 `Rc` 和 `Cell`，限单线程使用。配额只负责计数，数据访问需要独立同步。

```rust
use courierust::courierust_pool::PermitPool;

let bytes = PermitPool::new(1024);
let held = bytes.try_acquire_many(768).unwrap();
assert!(bytes.try_acquire_many(512).is_none());
drop(held);
assert_eq!(bytes.available(), 1024);
```

## 启用 `std` 后的线程池

服务端用这个线程池处理阻塞连接和 HTTP/3 请求。外部提交和跨池提交进入全局 FIFO。同池工作线程提交的子任务优先进入容量为 64 的本地队列，满后进入全局 FIFO。因此待执行任务总数没有上限，捕获数据的闭包也可能分配内存。

全局 FIFO 采用双缓冲。当前批次取空后，一个工作线程同时持有两把锁，交换两个缓冲区。随后所有工作线程都能取这一批任务，提交方可以继续写入另一个缓冲区。交换保留出队顺序，完成顺序取决于实际执行情况。

工作线程优先取本地最新的任务。连续取出最多 64 个后，它会检查全局 FIFO。如果全局队列为空，就取本地最早的任务。空闲线程按轮转顺序检查其他线程的队列，取走最早的任务。扫描至多一轮且不分配临时列表，找不到任务时在条件变量上等待。

在池外调用 `join()` 可以等到所有任务和子任务完成。若所有工作线程都阻塞等待自己的子任务，线程池可能无法继续执行。直接释放线程池可能丢弃排队任务，通常会等待工作线程退出。若工作线程释放最后一个句柄，它会通知全池退出并分离线程，避免等待自己。

`try_spawn` 限制共享配额下排队和执行中的任务总数，可以跨池使用。满额时在装箱前原样返回闭包。任务完成、异常展开或排队任务被丢弃时自动归还配额。`spawn` 不受配额限制。`PermitPool::new(0)` 会拒绝所有任务。

```rust
use courierust::courierust_pool::{PermitPool, ThreadPool};

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let pool = ThreadPool::with_size(4)?;
let budget = PermitPool::new(16);
assert!(pool.try_spawn(&budget, || { /* 处理一条连接 */ }).is_ok());
pool.join();
assert_eq!(budget.available(), 16);
# Ok(())
# }
```

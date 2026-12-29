//! Count cumulative Rust allocation requests on one benchmark thread.
//! Only a delimited diagnostic scope enables counting.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

#[derive(Clone, Copy, Default)]
pub(crate) struct Allocations {
    pub(crate) calls: u64,
    pub(crate) requested_bytes: u64,
}

thread_local! {
    static ALLOCATIONS: Cell<Option<Allocations>> = const { Cell::new(None) };
}

pub(crate) fn measure<T>(operation: impl FnOnce() -> T) -> (T, Allocations) {
    assert!(ALLOCATIONS.replace(Some(Allocations::default())).is_none());
    let result = operation();
    (result, ALLOCATIONS.take().unwrap())
}

struct Allocator;

#[global_allocator]
static ALLOCATOR: Allocator = Allocator;

fn allocated(size: usize) {
    let _ = ALLOCATIONS.try_with(|counter| {
        if let Some(mut value) = counter.get() {
            value.calls = value.calls.saturating_add(1);
            value.requested_bytes = value.requested_bytes.saturating_add(size as u64);
            counter.set(Some(value));
        }
    });
}

// SAFETY: Forward pointers and layouts unchanged. The observer uses only
// const-initialized thread-local counters and cannot allocate or unwind.
unsafe impl GlobalAlloc for Allocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        allocated(layout.size());
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        allocated(layout.size());
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        allocated(size);
        unsafe { System.realloc(ptr, layout, size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

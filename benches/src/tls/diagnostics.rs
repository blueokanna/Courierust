//! Round accounting on the client and the accepted socket's server thread.
//! The ordinary latency matrix uses the same TLS configurations without I/O timing.

use super::{accept, connect, server_configs, CaseFilter, Transport, Version, VERSIONS};
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::{Cell, RefCell};
use std::io;
use std::net::TcpListener;
use std::sync::mpsc;
use std::time::{Duration, Instant};

const SIZES: &[usize] = &[
    1024, 4096, 16_380, 16_383, 16_384, 16_385, 16_388, 32_768, 65_536, 262_144,
];
const SIDES: [&str; 2] = ["rustls-aws-lc", "courierust"];
const WAIT: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, Default)]
struct Allocations {
    calls: u64,
    requested_bytes: u64,
}

thread_local! {
    static ALLOCATIONS: Cell<Option<Allocations>> = const { Cell::new(None) };
    static SOCKET: RefCell<Option<SocketCost>> = const { RefCell::new(None) };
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

#[derive(Clone, Copy)]
pub(super) enum Io {
    Read,
    Write,
    Flush,
}

#[derive(Default)]
struct Calls {
    count: u64,
    bytes: u64,
    wall: Duration,
    errors: u64,
    histogram: Vec<u32>,
    out_of_range: u64,
}

impl Calls {
    fn with_byte_counts(capacity: usize) -> Self {
        Self {
            histogram: vec![0; capacity + 1],
            ..Self::default()
        }
    }

    fn record(&mut self, result: &io::Result<usize>, wall: Duration) {
        self.count += 1;
        self.wall += wall;
        match result {
            Ok(size) => {
                let size = *size;
                self.bytes += size as u64;
                if let Some(bin) = self.histogram.get_mut(size) {
                    *bin = bin.saturating_add(1);
                } else if !self.histogram.is_empty() {
                    self.out_of_range += 1;
                }
            }
            Err(_) => self.errors += 1,
        }
    }

    fn sizes(&self) -> String {
        use std::fmt::Write as _;
        assert_eq!(self.out_of_range, 0, "unexpected socket transfer size");
        let mut sizes = String::new();
        for (bytes, count) in self
            .histogram
            .iter()
            .enumerate()
            .filter(|(_, count)| **count != 0)
        {
            if !sizes.is_empty() {
                sizes.push(',');
            }
            write!(sizes, "{bytes}:{count}").unwrap();
        }
        if sizes.is_empty() {
            return "-".into();
        }
        sizes
    }
}

struct SocketCost {
    reads: Calls,
    writes: Calls,
    flushes: Calls,
}

impl SocketCost {
    fn new(payload: usize) -> Self {
        let limit = 65_536.max(payload + 16_384);
        Self {
            reads: Calls::with_byte_counts(limit),
            writes: Calls::with_byte_counts(limit),
            flushes: Calls::default(),
        }
    }
}

#[inline]
pub(super) fn observe(
    enabled: bool,
    operation: Io,
    call: impl FnOnce() -> io::Result<usize>,
) -> io::Result<usize> {
    if !enabled {
        return call();
    }
    let started = Instant::now();
    let result = call();
    let wall = started.elapsed();
    SOCKET.with(|slot| {
        if let Some(cost) = slot.borrow_mut().as_mut() {
            match operation {
                Io::Read => &mut cost.reads,
                Io::Write => &mut cost.writes,
                Io::Flush => &mut cost.flushes,
            }
            .record(&result, wall);
        }
    });
    result
}

#[cfg(unix)]
fn thread_cpu_ns() -> u64 {
    let mut time = std::mem::MaybeUninit::<libc::timespec>::uninit();
    // SAFETY: The pointer is valid for a timespec and is read only on success.
    let time = unsafe {
        assert_eq!(
            libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, time.as_mut_ptr()),
            0,
            "thread CPU clock: {}",
            io::Error::last_os_error()
        );
        time.assume_init()
    };
    (time.tv_sec as u64) * 1_000_000_000 + time.tv_nsec as u64
}

#[cfg(windows)]
mod windows_clock {
    use std::ffi::c_void;

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct FileTime {
        low: u32,
        high: u32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentThread() -> *mut c_void;
        fn GetThreadTimes(
            thread: *mut c_void,
            created: *mut FileTime,
            exited: *mut FileTime,
            kernel: *mut FileTime,
            user: *mut FileTime,
        ) -> i32;
        fn QueryThreadCycleTime(thread: *mut c_void, cycles: *mut u64) -> i32;
    }

    pub(super) fn thread_cpu_ns() -> u64 {
        let mut times = [FileTime::default(); 4];
        let [created, exited, kernel, user] = &mut times;
        // SAFETY: The handle refers to this thread and all outputs are writable.
        let ok = unsafe { GetThreadTimes(GetCurrentThread(), created, exited, kernel, user) };
        assert_ne!(
            ok,
            0,
            "thread CPU clock: {}",
            std::io::Error::last_os_error()
        );
        let ticks = |t: FileTime| (u64::from(t.high) << 32) | u64::from(t.low);
        (ticks(*kernel) + ticks(*user)) * 100
    }

    pub(super) fn thread_cycles() -> Option<u64> {
        let mut cycles = 0;
        // SAFETY: The handle identifies this thread and cycles is writable.
        (unsafe { QueryThreadCycleTime(GetCurrentThread(), &mut cycles) } != 0).then_some(cycles)
    }
}

#[cfg(windows)]
use windows_clock::{thread_cpu_ns, thread_cycles};

#[cfg(not(any(unix, windows)))]
fn thread_cpu_ns() -> u64 {
    panic!("TLS thread CPU accounting is supported on Unix and Windows")
}

#[cfg(not(windows))]
fn thread_cycles() -> Option<u64> {
    None
}

#[derive(Clone, Copy)]
enum Mode {
    Echo,
    Upload,
    Download,
}

impl Mode {
    const ALL: [Self; 3] = [Self::Echo, Self::Upload, Self::Download];

    fn label(self) -> &'static str {
        match self {
            Self::Echo => "record_echo",
            Self::Upload => "record_upload",
            Self::Download => "record_download",
        }
    }

    fn transfer(self, server: bool, link: &mut dyn Transport, data: &[u8], received: &mut [u8]) {
        let send = |link: &mut dyn Transport| {
            link.write_all(data).unwrap();
            link.flush().unwrap();
        };
        let mut receive = |link: &mut dyn Transport| {
            link.read_exact(received).unwrap();
            assert_eq!(received, data);
        };
        match (self, server) {
            (Self::Echo, false) => {
                send(link);
                receive(link);
            }
            (Self::Echo, true) => {
                receive(link);
                send(link);
            }
            (Self::Upload, false) | (Self::Download, true) => send(link),
            (Self::Upload, true) | (Self::Download, false) => receive(link),
        }
    }
}

struct Round {
    ended: Instant,
    wall: Duration,
    cpu_ns: u64,
    cycles: Option<u64>,
    alloc: Allocations,
    socket: SocketCost,
}

fn measure(socket_cost: SocketCost, operation: impl FnOnce()) -> Round {
    SOCKET.with(|slot| assert!(slot.replace(Some(socket_cost)).is_none()));
    let cpu = thread_cpu_ns();
    let cycle = thread_cycles();
    let started = Instant::now();
    ALLOCATIONS.set(Some(Allocations::default()));
    operation();
    let alloc = ALLOCATIONS.take().unwrap();
    let ended = Instant::now();
    let cycles = thread_cycles()
        .zip(cycle)
        .map(|(end, start)| end.saturating_sub(start));
    let cpu_ns = thread_cpu_ns().saturating_sub(cpu);
    let socket = SOCKET.with(|slot| slot.take().unwrap());
    Round {
        ended,
        wall: ended.duration_since(started),
        cpu_ns,
        cycles,
        alloc,
        socket,
    }
}

struct Case<'a> {
    version: Version,
    mode: Mode,
    client: usize,
    server: usize,
    repetition: usize,
    requests: usize,
    warmup: usize,
    data: &'a [u8],
}

impl Case<'_> {
    fn endpoint(
        &self,
        server: bool,
        mut link: Box<dyn Transport>,
        start: impl FnOnce(),
    ) -> (Round, Box<dyn Transport>) {
        let mut received = vec![0; self.data.len()];
        for _ in 0..self.warmup {
            self.mode
                .transfer(server, &mut *link, self.data, &mut received);
        }
        let cost = SocketCost::new(self.data.len());
        start();
        let round = measure(cost, || {
            for _ in 0..self.requests {
                self.mode
                    .transfer(server, &mut *link, self.data, &mut received);
            }
        });
        // The sender can finish before the receiver drains TCP during a
        // one-way round. Keep both endpoints alive through the measurement.
        (round, link)
    }

    fn run(&self) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let (mut listener, stop) = super::CancellableListener::new(listener).unwrap();
        let (own_server, rustls_server) = server_configs(self.version);
        let own_client = self.version.own_client();
        let rustls_client = self.version.foreign_client();
        let (ready_tx, ready_rx) = mpsc::channel();
        let (start_tx, start_rx) = mpsc::channel();
        let (client, server, wall) = std::thread::scope(|scope| {
            let worker = scope.spawn(move || {
                let socket = listener.accept().unwrap().expect("diagnostic connection");
                let link = accept(
                    socket,
                    self.version,
                    self.server != 0,
                    &own_server,
                    rustls_server,
                    true,
                );
                self.endpoint(true, link, move || {
                    ready_tx.send(()).unwrap();
                    start_rx.recv_timeout(WAIT).unwrap();
                })
            });
            let _stop = stop;
            let link = connect(
                address,
                self.version,
                self.client != 0,
                &own_client,
                &rustls_client,
                true,
            );
            let mut started = None;
            let (client, _client_link) = self.endpoint(false, link, || {
                ready_rx.recv_timeout(WAIT).unwrap();
                started = Some(Instant::now());
                start_tx.send(()).unwrap();
            });
            let (server, _server_link) = worker.join().unwrap();
            let wall = client
                .ended
                .max(server.ended)
                .duration_since(started.unwrap());
            (client, server, wall)
        });
        self.report("client", client, wall);
        self.report("server", server, wall);
    }

    fn report(&self, side: &str, round: Round, complete: Duration) {
        let read = round.socket.reads;
        let write = round.socket.writes;
        let flush = round.socket.flushes;
        assert_eq!(
            read.errors + write.errors + flush.errors,
            0,
            "socket errors in measured round"
        );
        let cycles = round.cycles.map_or_else(|| "na".into(), |n| n.to_string());
        println!("TLS_RECORD|protocol={}|case={}|client={}|server={}|side={side}|bytes={}|repetition={}|requests={}|warmup={}|wall_ns={}|complete_wall_ns={}|thread_cpu_ns={}|thread_cycles={cycles}|rust_alloc_calls={}|rust_requested_bytes={}|socket_read_calls={}|socket_read_bytes={}|socket_read_ns={}|socket_read_sizes={}|socket_write_calls={}|socket_write_bytes={}|socket_write_ns={}|socket_write_sizes={}|socket_flush_calls={}|socket_flush_ns={}|status=ok",
            self.version.label, self.mode.label(), SIDES[self.client], SIDES[self.server], self.data.len(),
            self.repetition, self.requests, self.warmup, round.wall.as_nanos(), complete.as_nanos(),
            round.cpu_ns, round.alloc.calls, round.alloc.requested_bytes,
            read.count, read.bytes, read.wall.as_nanos(), read.sizes(),
            write.count, write.bytes, write.wall.as_nanos(), write.sizes(),
            flush.count, flush.wall.as_nanos());
    }
}

pub(super) fn run(requests: usize, repetitions: usize, warmup: usize) {
    let cases = Mode::ALL.map(Mode::label);
    let filter = CaseFilter::from_env(&cases, SIZES, &SIDES);
    println!("META|suite=tls_record|scope=both_endpoint_threads|requests={requests}|repetitions={repetitions}|warmup={warmup}|certificate=bench_h3_p256|alpn=courierust-benchmark|verify=true|resumption=disabled|tcp_nodelay=true|io=TcpStream_api|sizes=actual_wire_bytes:count|allocator=rust_global|prefix_bytes=0|measurement=requests");
    #[cfg(target_arch = "x86_64")]
    println!(
        "META|aesni={}|pclmulqdq={}",
        std::is_x86_feature_detected!("aes"),
        std::is_x86_feature_detected!("pclmulqdq")
    );
    let mut selected = 0;
    for version in VERSIONS {
        for mode in Mode::ALL {
            for &size in SIZES {
                let data: Vec<_> = (0..size).map(|i| (i % 251) as u8).collect();
                for repetition in 1..=repetitions {
                    let order = if (repetition % 2 == 0) ^ filter.reverse_order {
                        [1, 0]
                    } else {
                        [0, 1]
                    };
                    for server in order {
                        if !filter.includes(mode.label(), size, SIDES[server]) {
                            continue;
                        }
                        for client in order {
                            Case {
                                version,
                                mode,
                                client,
                                server,
                                repetition,
                                requests,
                                warmup,
                                data: &data,
                            }
                            .run();
                            selected += 1;
                        }
                    }
                }
            }
        }
    }
    assert!(selected != 0, "no TLS diagnostic cases selected");
}

//! Additional live Rust heap bytes during one prepared HTTP/1 PUT. Run the
//! peer in another process so its receive buffer cannot affect the peak.

use courierust::courierust_body::Body;
use courierust::courierust_client::{Client, ClientConfig, RetryPolicy};
use courierust::courierust_http::{Method, Request};
use courierust::Bytes;
use std::alloc::{GlobalAlloc, Layout, System};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::time::Duration;

const SIZE: usize = 1 << 20;
const WARMUP: usize = 3;
const SAMPLES: usize = 9;
const TIMEOUT: Option<Duration> = Some(Duration::from_secs(10));
static LIVE: AtomicUsize = AtomicUsize::new(0);
static HIGH: AtomicUsize = AtomicUsize::new(0);

struct Heap;

#[global_allocator]
static ALLOC: Heap = Heap;

fn record(n: usize) {
    let prior = LIVE.fetch_add(n, Relaxed);
    HIGH.fetch_max(prior.wrapping_add(n), Relaxed);
}

// SAFETY: Every pointer and layout is forwarded unchanged to System. The
// counters use only atomic operations, never allocate and cannot unwind.
unsafe impl GlobalAlloc for Heap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            record(layout.size());
        }
        ptr
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc_zeroed(layout) };
        if !ptr.is_null() {
            record(layout.size());
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size(), Relaxed);
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        let next = unsafe { System.realloc(ptr, layout, size) };
        if !next.is_null() {
            // Count the change in live bytes, including a shrink. The
            // allocator's temporary storage during a move is unobservable.
            if size >= layout.size() {
                record(size - layout.size());
            } else {
                LIVE.fetch_sub(layout.size() - size, Relaxed);
            }
        }
        next
    }
}

fn serve() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    println!("http://{}/", listener.local_addr().unwrap());
    std::io::stdout().flush().unwrap();
    let (stream, _) = listener.accept().unwrap();
    drop(listener); // A second connection must fail the measurement.
    stream.set_read_timeout(TIMEOUT).unwrap();
    stream.set_write_timeout(TIMEOUT).unwrap();
    let mut reader = BufReader::new(stream);
    let mut payload = vec![0; SIZE];
    let mut line = String::new();
    for _ in 0..WARMUP + SAMPLES {
        line.clear();
        reader.read_line(&mut line).unwrap();
        assert_eq!(line, "PUT / HTTP/1.1\r\n");
        let mut length = None;
        loop {
            line.clear();
            assert_ne!(reader.read_line(&mut line).unwrap(), 0);
            if line == "\r\n" {
                break;
            }
            let (key, value) = line.split_once(':').unwrap();
            if key.eq_ignore_ascii_case("content-length") {
                assert!(length
                    .replace(value.trim().parse::<usize>().unwrap())
                    .is_none());
            }
        }
        assert_eq!(length, Some(SIZE));
        reader.read_exact(&mut payload).unwrap();
        assert!(payload.iter().all(|&b| b == 123));
        reader
            .get_mut()
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            .unwrap();
    }
    assert_eq!(reader.read(&mut [0]).unwrap(), 0);
}

struct Peer(Child);

impl Drop for Peer {
    fn drop(&mut self) {
        // A panic before connect would otherwise leave the peer in accept.
        if self.0.try_wait().ok().flatten().is_none() {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

fn run(retry: bool) {
    let mut peer = Peer(
        Command::new(std::env::current_exe().unwrap())
            .arg("--peer")
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut url = String::new();
    BufReader::new(peer.0.stdout.take().unwrap())
        .read_line(&mut url)
        .unwrap();
    let url = url.trim();
    let client = Client::with_config(ClientConfig {
        http2: false,
        read_timeout: TIMEOUT,
        retry: retry.then(RetryPolicy::default),
        ..Default::default()
    });
    let source = Bytes::from(vec![123; SIZE]);
    let mut peaks = [0; SAMPLES];
    for i in 0..WARMUP + SAMPLES {
        let mut request = Request::<Body>::new(Method::PUT, "/");
        request.body = Body::Bytes(source.clone());
        let start = LIVE.load(Relaxed);
        HIGH.store(start, Relaxed);
        let response = client.execute(url, request).unwrap();
        assert_eq!(response.status.as_u16(), 200);
        assert!(response.body.collect().unwrap().is_empty());
        let increase = HIGH.load(Relaxed) - start;
        if i >= WARMUP {
            peaks[i - WARMUP] = increase;
        }
    }
    drop(client);
    assert!(peer.0.wait().unwrap().success());
    peaks.sort_unstable();
    println!(
        "PUT,{retry},{},{},{},{SAMPLES}",
        peaks[0],
        peaks[SAMPLES / 2],
        peaks[SAMPLES - 1]
    );
}

fn main() {
    if std::env::args().nth(1).as_deref() == Some("--peer") {
        return serve();
    }
    println!(
        "method,retry,min_extra_live_bytes,median_extra_live_bytes,max_extra_live_bytes,samples"
    );
    run(false);
    run(true);
}

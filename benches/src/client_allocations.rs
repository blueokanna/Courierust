//! HTTP/1 keep-alive allocations on the request thread only. The server
//! always succeeds on the first attempt, isolating the cost of enabling a
//! retry policy. See tests/retry.rs for replay after an actual failure.

use courierust::courierust_body::Body;
use courierust::courierust_client::{Client, ClientConfig, RetryPolicy, TlsSettings};
use courierust::courierust_hpack::Decoder;
use courierust::courierust_http::header::{HeaderName, HeaderValue};
use courierust::courierust_http::{Method, Request, Response};
use courierust::courierust_net::stats::Stats;
use courierust::courierust_server::{Server, ServerConfig, TlsSettings as ServerTls};
use courierust::courierust_tls::RootStore;
use courierust::Bytes;
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

const MIB: usize = 1 << 20;
const WARMUP: usize = 3;
const SAMPLES: usize = 9;

#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
struct Sample {
    calls: usize,
    requested: usize,
    large: usize,
}

thread_local! {
    static CURRENT: Cell<Option<Sample>> = const { Cell::new(None) };
}

fn record(size: usize) {
    let _ = CURRENT.try_with(|slot| {
        if let Some(mut sample) = slot.get() {
            sample.calls = sample.calls.saturating_add(1);
            sample.requested = sample.requested.saturating_add(size);
            sample.large = sample.large.saturating_add(usize::from(size >= MIB));
            slot.set(Some(sample));
        }
    });
}

struct Meter;

// SAFETY: Each operation forwards the original pointer, layout and size to
// System. The counters use const-initialized thread-local storage and never
// dereference allocator pointers, allocate, or unwind on arithmetic overflow.
unsafe impl GlobalAlloc for Meter {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        record(layout.size());
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        record(layout.size());
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        record(size);
        unsafe { System.realloc(ptr, layout, size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Meter = Meter;

fn measure<T, R>(mut prepare: impl FnMut() -> T, mut run: impl FnMut(T) -> R) -> Sample {
    let mut samples = Vec::with_capacity(SAMPLES);
    for i in 0..WARMUP + SAMPLES {
        let input = prepare();
        CURRENT.with(|slot| slot.set(Some(Sample::default())));
        let result = std::hint::black_box(run(input));
        let usage = CURRENT.with(|slot| slot.take().unwrap());
        drop(result);
        if i >= WARMUP {
            samples.push(usage);
        }
    }
    samples.sort_unstable();
    samples[SAMPLES / 2]
}

fn execute(client: &Client, url: &str, request: Request<Body>) {
    let response = client.execute(url, request).unwrap();
    assert_eq!(response.status.as_u16(), 200);
    assert!(response.body.collect().unwrap().is_empty());
}

fn measure_tls() {
    let stats = Stats::new();
    let mut roots = RootStore::new();
    roots.add_der(include_bytes!("../../tests/certs/server_cert.der").to_vec());
    let sample = measure(|| (), |()| roots.clone());
    eprintln!(
        "TLS|case=clone_one_root|calls={}|requested_bytes={}",
        sample.calls, sample.requested
    );
    let tls = ServerTls::from_pem(
        include_str!("../../tests/certs/server_cert.pem"),
        include_str!("../../tests/certs/server_key.pem"),
    )
    .unwrap();
    let sample = measure(|| (), |()| tls.identity.clone());
    eprintln!(
        "TLS|case=clone_identity|calls={}|requested_bytes={}",
        sample.calls, sample.requested
    );
    let server = Server::bind_with_config(
        "127.0.0.1:0",
        ServerConfig {
            threads: 2,
            http2: false,
            stats: Some(stats.clone()),
            tls: Some(tls),
            ..Default::default()
        },
    )
    .unwrap();
    let url = format!("https://{}/", server.local_addr().unwrap());
    let handle = server
        .serve_background(|_: Request<Body>| Response::<Body>::with_status(200.into()))
        .unwrap();
    let client = Client::with_config(ClientConfig {
        http2: false,
        tls: Some(TlsSettings {
            roots,
            verify: true,
            now: 1_800_000_000, // Inside the checked-in test certificate's validity interval.
            alpn: vec![b"http/1.1".to_vec()],
            ..Default::default()
        }),
        ..Default::default()
    });
    let sample = measure(
        || Request::<Body>::new(Method::GET, "/"),
        |req| execute(&client, &url, req),
    );
    assert_eq!(stats.snapshot().connections_accepted, 1);
    eprintln!(
        "TLS|case=pooled_https_h1_get|calls={}|requested_bytes={}",
        sample.calls, sample.requested
    );
    drop(client);
    handle.stop();
    handle.join().unwrap();
}

fn main() {
    // Keep the request CSV on stdout independent of codec and TLS diagnostics.
    let sample = measure(|| (), |()| Decoder::new(4096, 65536));
    eprintln!(
        "CODEC|case=hpack_decoder_new|calls={}|requested_bytes={}",
        sample.calls, sample.requested
    );
    measure_tls();

    let stats = Stats::new();
    let server = Server::bind_with_config(
        "127.0.0.1:0",
        ServerConfig {
            event_driven: false,
            threads: 4,
            stats: Some(stats.clone()),
            ..Default::default()
        },
    )
    .unwrap();
    let url = format!("http://{}/", server.local_addr().unwrap());
    let handle = server
        .serve_background(|request: Request<Body>| {
            if request.method == Method::PUT {
                assert_eq!(request.body.collect().unwrap().len(), MIB);
            }
            Response::<Body>::with_status(200.into())
        })
        .unwrap();
    let bytes = Bytes::from(vec![123; MIB]);
    println!("method,headers,retry,max_redirects,calls,requested_bytes,requests_ge_1mib");
    for (method, headers, retry, max_redirects) in [
        (Method::PUT, 0, false, 5),
        (Method::PUT, 0, true, 5),
        (Method::GET, 0, false, 5),
        (Method::GET, 64, false, 5),
        (Method::GET, 64, false, 0),
    ] {
        let connections = stats.snapshot().connections_accepted;
        let client = Client::with_config(ClientConfig {
            http2: false,
            retry: retry.then(RetryPolicy::default),
            max_redirects,
            ..Default::default()
        });
        let sample = measure(
            || {
                let mut req = Request::<Body>::new(method.clone(), "/");
                if method == Method::PUT {
                    req.body = Body::Bytes(bytes.clone());
                }
                for index in 0..headers {
                    let name = HeaderName::from_bytes(format!("x-foo-{index}").as_bytes()).unwrap();
                    req.headers.append(name, HeaderValue::from_static("hello"));
                }
                req
            },
            |req| execute(&client, &url, req),
        );
        assert_eq!(stats.snapshot().connections_accepted, connections + 1);
        println!(
            "{},{headers},{retry},{max_redirects},{},{},{}",
            method.as_str(),
            sample.calls,
            sample.requested,
            sample.large
        );
    }
    handle.stop();
    handle.join().unwrap();
}

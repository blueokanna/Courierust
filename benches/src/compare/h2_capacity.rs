//! HTTP/2 latency and admission pressure with a fixed Hyper peer.

use super::{assert_courierust_response, Client, ClientConfig, Peer, Protocol, MAX_SAMPLES};
use courierust::courierust_net::stats::Stats;
use courierust_benchmark::metrics::{metric, run_concurrent};
use std::sync::atomic::Ordering;
use std::sync::Arc;

pub(super) fn run(requests: usize, repetitions: usize) {
    assert!(
        requests >= 32,
        "the capacity sweep requires at least 32 requests"
    );
    println!("META|suite=h2_capacity|server=hyper|client=courierust|protocol=h2c|warmup_requests=workers_x2|stream_peak_scope=whole_client_lifetime|deferred_peak_scope=measurement|wait_scope=peer_admission_queue");
    for bytes in [1024, 16 * 1024, 64 * 1024] {
        let payload = bytes::Bytes::from(vec![b'x'; bytes]);
        for stream_limit in [4, 8, 16, 32] {
            let peer = Peer::hyper_with_stream_limit(stream_limit, {
                let payload = payload.clone();
                move |_, _| payload.clone()
            });
            let url: Arc<str> = format!("http://{}/benchmark", peer.address).into();
            for workers in [4, 8, 16, 32] {
                for connections in [1, 2, 4] {
                    for repetition in 1..=repetitions {
                        let stats = Stats::new();
                        let client = Client::with_config(ClientConfig {
                            http2: true,
                            max_connections_per_host: connections,
                            read_timeout: Some(std::time::Duration::from_secs(5)),
                            stats: Some(stats.clone()),
                            ..Default::default()
                        });
                        let make_worker = |_| {
                            let client = client.clone();
                            let url = url.clone();
                            Box::new(move || {
                                assert_courierust_response(
                                    client.get(&url).unwrap(),
                                    bytes,
                                    Protocol::H2c,
                                );
                            }) as Box<dyn FnMut() + Send>
                        };
                        run_concurrent(workers * 2, workers, 0, make_worker);
                        let warm = stats.snapshot();
                        stats.h2_deferred_peak.store(0, Ordering::Relaxed);
                        let mut timing =
                            run_concurrent(requests, workers, MAX_SAMPLES, make_worker);
                        let totals = stats.snapshot();
                        assert_eq!(totals.h2_streams_total - warm.h2_streams_total, requests);
                        assert_eq!(totals.h2_streams_timed_out, 0);
                        assert!(totals.h2_connections <= connections);
                        assert!(totals.h2_streams_per_connection_peak <= stream_limit as usize);
                        timing.sort_samples();
                        println!("H2_CAPACITY|bytes={bytes}|workers={workers}|connection_cap={connections}|stream_limit={stream_limit}|repetition={repetition}|requests={requests}|connections={}|global_stream_peak={}|per_connection_stream_peak={}|deferred_peak={}|deferred_admitted={}|deferred_wait_us={}|p50_us={}|p99_us={}|rps={:.1}|status=ok",
                            totals.h2_connections, totals.h2_streams_active_peak,
                            totals.h2_streams_per_connection_peak, totals.h2_deferred_peak,
                            totals.h2_deferred_admitted - warm.h2_deferred_admitted,
                            totals.h2_deferred_wait_us - warm.h2_deferred_wait_us,
                            metric(timing.percentile_us(0.50)), metric(timing.percentile_us(0.99)), timing.requests_per_second());
                    }
                }
            }
        }
    }
}

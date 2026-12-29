//! Certificate-verified HTTP/3 measurements with fresh and reused connections.

use super::{
    env_usize, now_unix, Client, ClientConfig, ClientTls, DEFAULT_PAYLOAD, DEFAULT_REQUESTS,
    MAX_SAMPLES,
};
use courierust::courierust_http::Version;
use courierust::courierust_net::stats::Stats;
use courierust::courierust_tls::RootStore;
use courierust_benchmark::metrics::{metric, run_concurrent, run_sequential};
use std::time::Duration;

pub(super) fn client(url: &str) {
    assert!(
        url.starts_with("https://"),
        "HTTP/3 requires an https:// URL"
    );
    let mode = std::env::var("COURIERUST_NETWORK_MODE").unwrap_or_else(|_| "reuse".into());
    let cold = match mode.as_str() {
        "cold" => true,
        "reuse" => false,
        _ => panic!("COURIERUST_NETWORK_MODE must be cold or reuse"),
    };
    let root = std::env::var("COURIERUST_NETWORK_ROOT_DER").expect("HTTP/3 needs a trust anchor");
    let mut roots = RootStore::new();
    roots.add_der(std::fs::read(root).expect("read the trust anchor"));
    let workers = env_usize("COURIERUST_NETWORK_WORKERS", 1);
    let requests = env_usize("COURIERUST_NETWORK_REQUESTS", DEFAULT_REQUESTS);
    let bytes = env_usize("COURIERUST_NETWORK_PAYLOAD", DEFAULT_PAYLOAD);
    assert!(requests >= workers);
    let stats = Stats::new();
    let config = ClientConfig {
        http2: false,
        http3: true,
        max_connections_per_host: 1,
        read_timeout: Some(Duration::from_secs(15)),
        stats: Some(stats.clone()),
        tls: Some(ClientTls {
            roots,
            verify: true,
            alpn: vec![b"h3".to_vec()],
            now: now_unix(),
            ..Default::default()
        }),
        ..Default::default()
    };
    let shared = (!cold).then(|| Client::with_config(config.clone()));
    if let Some(client) = &shared {
        request(client, url, bytes);
    }
    let warm = stats.snapshot();
    let make_worker = |_| {
        let url = url.to_owned();
        let shared = shared.clone();
        let config = config.clone();
        Box::new(move || {
            if let Some(client) = &shared {
                request(client, &url, bytes);
            } else {
                request(&Client::with_config(config.clone()), &url, bytes);
            }
        }) as Box<dyn FnMut() + Send>
    };
    let mut timing = if workers == 1 {
        run_sequential(requests, MAX_SAMPLES, make_worker(0))
    } else {
        run_concurrent(requests, workers, MAX_SAMPLES, make_worker)
    };
    timing.sort_samples();
    let observed = stats.snapshot();
    assert_eq!(observed.h3_streams_total - warm.h3_streams_total, requests);
    assert_eq!(observed.h3_connections, if cold { requests } else { 1 });
    let samples = observed.h3_rtt_samples - warm.h3_rtt_samples;
    let rtt = (samples != 0)
        .then(|| (observed.h3_rtt_sum_us - warm.h3_rtt_sum_us) as f64 / samples as f64);
    let loss = observed.h3_packets_lost - warm.h3_packets_lost;
    println!("H3_NETWORK|mode={mode}|workers={workers}|requests={requests}|bytes={bytes}|connections={}|stream_peak={}|rtt_samples={samples}|mean_rtt_us={}|packets_declared_lost={loss}|p50_us={}|p99_us={}|rps={:.1}|status=ok",
        observed.h3_connections, observed.h3_streams_active_peak, metric(rtt),
        metric(timing.percentile_us(0.50)), metric(timing.percentile_us(0.99)), timing.requests_per_second());
}

fn request(client: &Client, url: &str, bytes: usize) {
    let response = client.get(url).expect("certificate-verified QUIC request");
    assert_eq!(response.status.as_u16(), 200);
    assert_eq!(response.version, Version::HTTP_3);
    let body = response.body.collect().unwrap();
    assert_eq!(body.len(), bytes);
    assert!(body.iter().all(|byte| *byte == b'x'));
}

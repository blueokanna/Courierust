//! Same protobuf codec, four gRPC call shapes, and a two-by-two peer matrix.
//! Each measured RPC validates every message and consumes the final status.

use courierust::courierust_bytes::Bytes;
use courierust::courierust_client::{Client, ClientConfig};
use courierust::courierust_grpc::{self as grpc, GrpcClient, GrpcClientConfig, GrpcServer};
use courierust::courierust_h2::trace::timestamp_ns;
use courierust::courierust_server::ServerConfig;
use courierust_benchmark::metrics::{
    measure_comparison, setting, CaseFilter, Comparison, Measurement, MAX_SAMPLES,
};
use prost::Message;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio_stream::{wrappers::TcpListenerStream, Stream, StreamExt};
use tonic::{Request, Response, Status};

mod thread_allocations;

mod wire {
    tonic::include_proto!("courierust.benchmark");
}
use wire::{
    echo_client::EchoClient,
    echo_server::{Echo, EchoServer},
    Payload,
};

struct StreamWorkload {
    messages: u32,
    read_delay: Duration,
}

fn stream_workload() -> &'static StreamWorkload {
    static CONFIG: std::sync::OnceLock<StreamWorkload> = std::sync::OnceLock::new();
    CONFIG.get_or_init(|| {
        let messages = setting("GRPC_STREAM_MESSAGES", 4);
        assert!(
            (2..=1024).contains(&messages),
            "GRPC_STREAM_MESSAGES must be 2..=1024"
        );
        let delay = match std::env::var("GRPC_READ_DELAY_MS") {
            Err(std::env::VarError::NotPresent) => 0,
            Ok(value) => value
                .parse::<u64>()
                .expect("GRPC_READ_DELAY_MS must be an integer"),
            Err(error) => panic!("GRPC_READ_DELAY_MS: {error}"),
        };
        assert!(delay <= 100, "GRPC_READ_DELAY_MS must be 0..=100");
        StreamWorkload {
            messages: messages as u32,
            read_delay: Duration::from_millis(delay),
        }
    })
}
const PREFIX: &str = "/courierust.benchmark.Echo/";

impl grpc::codec::EncodeMessage for Payload {
    fn encode_message(&self) -> courierust::Result<Vec<u8>> {
        Ok(self.encode_to_vec())
    }
}
impl grpc::codec::DecodeMessage for Payload {
    fn decode_message(bytes: &[u8]) -> courierust::Result<Self> {
        Self::decode(bytes).map_err(|error| courierust::Error::protocol(error.to_string()))
    }
}

type Replies = Pin<Box<dyn Stream<Item = Result<Payload, Status>> + Send>>;

struct TonicEcho {
    // Only enabled for sequential diagnostics. Both clients call this same
    // handler, after the server has decoded the complete request.
    receipt: Option<Arc<AtomicU64>>,
}

fn trace_enabled() -> bool {
    static TRACE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *TRACE.get_or_init(|| match std::env::var("BENCH_GRPC_TRACE").as_deref() {
        Err(std::env::VarError::NotPresent) | Ok("0") => false,
        Ok("1") => true,
        _ => panic!("BENCH_GRPC_TRACE must be 0 or 1"),
    })
}

fn trace_message(event: &str, sequence: u32, bytes: usize) {
    if trace_enabled() {
        eprintln!(
            "GRPC_MESSAGE|event={event}|sequence={sequence}|bytes={bytes}|ns={}",
            timestamp_ns()
        );
    }
}

#[tonic::async_trait]
impl Echo for TonicEcho {
    async fn unary(&self, request: Request<Payload>) -> Result<Response<Payload>, Status> {
        if let Some(receipt) = &self.receipt {
            receipt.store(timestamp_ns() as u64, Ordering::Release);
        }
        let message = request.into_inner();
        trace_message("unary_received", message.sequence, message.data.len());
        if message.sequence == u32::MAX {
            return Err(Status::invalid_argument("rejected"));
        }
        Ok(Response::new(message))
    }
    type ServerStreamStream = Replies;
    async fn server_stream(&self, request: Request<Payload>) -> Result<Response<Replies>, Status> {
        let message = request.into_inner();
        let fail = message.sequence == u32::MAX;
        let replies = (0..stream_workload().messages).map(move |sequence| {
            if fail && sequence == 1 {
                Err(Status::data_loss("after first message"))
            } else {
                Ok(Payload {
                    data: message.data.clone(),
                    sequence,
                })
            }
        });
        Ok(Response::new(Box::pin(tokio_stream::iter(replies))))
    }
    async fn client_stream(
        &self,
        request: Request<tonic::Streaming<Payload>>,
    ) -> Result<Response<Payload>, Status> {
        let mut stream = request.into_inner();
        let mut last = None;
        while let Some(message) = stream.message().await? {
            trace_message("peer_read", message.sequence, message.data.len());
            last = Some(message);
        }
        last.map(Response::new)
            .ok_or_else(|| Status::invalid_argument("empty stream"))
    }
    type BidiStream = Replies;
    async fn bidi(
        &self,
        request: Request<tonic::Streaming<Payload>>,
    ) -> Result<Response<Replies>, Status> {
        let stream = request.into_inner().map(|result| {
            if let Ok(message) = &result {
                trace_message("peer_read", message.sequence, message.data.len());
            }
            result
        });
        Ok(Response::new(Box::pin(stream)))
    }
}

struct CourierustEcho;
impl grpc::StreamingService for CourierustEcho {
    fn serve(
        &self,
        method: &str,
        requests: &mut dyn Iterator<Item = courierust::Result<Bytes>>,
        sender: &courierust::courierust_body::BodySender,
    ) -> courierust::Result<()> {
        let decode = |bytes: Bytes| {
            Payload::decode(&*bytes).map_err(|error| {
                courierust::Error::grpc(grpc::status::INVALID_ARGUMENT, error.to_string())
            })
        };
        let send = |message: Payload| sender.send(Bytes::from(message.encode_to_vec()));
        match method.strip_prefix(PREFIX).unwrap_or(method) {
            "Unary" | "ServerStream" => {
                let message = decode(requests.next().ok_or_else(|| {
                    courierust::Error::grpc(grpc::status::INVALID_ARGUMENT, "missing request")
                })??)?;
                if requests.next().is_some() {
                    return Err(courierust::Error::grpc(
                        grpc::status::INVALID_ARGUMENT,
                        "extra request",
                    ));
                }
                if method.ends_with("/Unary") {
                    if message.sequence == u32::MAX {
                        return Err(courierust::Error::grpc(
                            grpc::status::INVALID_ARGUMENT,
                            "rejected",
                        ));
                    }
                    send(message)?;
                } else {
                    for sequence in 0..stream_workload().messages {
                        if message.sequence == u32::MAX && sequence == 1 {
                            return Err(courierust::Error::grpc(
                                grpc::status::DATA_LOSS,
                                "after first message",
                            ));
                        }
                        send(Payload {
                            data: message.data.clone(),
                            sequence,
                        })?;
                    }
                }
            }
            "ClientStream" => {
                let mut last = None;
                for bytes in requests {
                    last = Some(decode(bytes?)?);
                }
                send(last.ok_or_else(|| {
                    courierust::Error::grpc(grpc::status::INVALID_ARGUMENT, "empty stream")
                })?)?;
            }
            "Bidi" => {
                for bytes in requests {
                    send(decode(bytes?)?)?;
                }
            }
            _ => {
                return Err(courierust::Error::grpc(
                    grpc::status::UNIMPLEMENTED,
                    "unknown method",
                ))
            }
        }
        Ok(())
    }
}

fn payload(size: usize, sequence: u32) -> Payload {
    Payload {
        data: (0..size).map(|index| (index % 251) as u8).collect(),
        sequence,
    }
}

fn verify(message: Payload, expected: &Payload, sequence: u32) {
    assert_eq!(message.sequence, sequence, "gRPC message order changed");
    assert_eq!(message.data, expected.data, "gRPC payload corrupted");
}

fn courierust_rpc(client: &GrpcClient, shape: &str, message: &Payload) {
    let method = format!("{PREFIX}{shape}");
    if shape == "Unary" {
        let response: Payload = client
            .call_unary(&method, message)
            .expect("unary RPC including final status");
        verify(response, message, 0);
        return;
    }
    let mut stream = if shape == "ServerStream" {
        client
            .call_stream(&method, Bytes::from(message.encode_to_vec()))
            .unwrap()
    } else {
        let (sender, receiver) = std::sync::mpsc::channel();
        for sequence in 0..stream_workload().messages {
            let encoded = Payload {
                data: message.data.clone(),
                sequence,
            }
            .encode_to_vec();
            trace_message("enqueue", sequence, encoded.len() + 5);
            sender.send(Ok(Bytes::from(encoded))).unwrap();
        }
        drop(sender);
        if shape == "ClientStream" {
            let response = client
                .client_stream(&method, receiver)
                .expect("client-streaming final status");
            trace_message(
                "response_read",
                stream_workload().messages - 1,
                response.len(),
            );
            verify(
                Payload::decode(&*response).unwrap(),
                message,
                stream_workload().messages - 1,
            );
            return;
        }
        client.bidi_stream(&method, receiver).unwrap()
    };
    for sequence in 0..stream_workload().messages {
        if !stream_workload().read_delay.is_zero() {
            std::thread::sleep(stream_workload().read_delay);
        }
        let bytes = stream
            .next_message()
            .unwrap()
            .expect("missing gRPC message");
        trace_message("response_read", sequence, bytes.len());
        verify(Payload::decode(&*bytes).unwrap(), message, sequence);
    }
    let extra = stream.next_message().expect("final gRPC status");
    assert!(
        extra.is_none(),
        "extra gRPC response: {:?}",
        extra
            .as_ref()
            .map(|b| Payload::decode(&**b).map(|p| (p.sequence, p.data.len())))
    );
}

async fn tonic_rpc(
    client: &mut EchoClient<tonic::transport::Channel>,
    shape: &str,
    message: &Payload,
) {
    if shape == "Unary" {
        verify(
            client.unary(message.clone()).await.unwrap().into_inner(),
            message,
            0,
        );
        return;
    }
    let requests = (0..stream_workload().messages)
        .map(|sequence| Payload {
            data: message.data.clone(),
            sequence,
        })
        .collect::<Vec<_>>();
    let mut stream = match shape {
        "ServerStream" => client
            .server_stream(message.clone())
            .await
            .unwrap()
            .into_inner(),
        "ClientStream" => {
            let response = client
                .client_stream(tokio_stream::iter(requests))
                .await
                .unwrap()
                .into_inner();
            verify(response, message, stream_workload().messages - 1);
            return;
        }
        "Bidi" => client
            .bidi(tokio_stream::iter(requests))
            .await
            .unwrap()
            .into_inner(),
        _ => unreachable!(),
    };
    for sequence in 0..stream_workload().messages {
        if !stream_workload().read_delay.is_zero() {
            tokio::time::sleep(stream_workload().read_delay).await;
        }
        verify(
            stream.message().await.unwrap().expect("missing message"),
            message,
            sequence,
        );
    }
    let extra = stream.message().await.expect("final gRPC status");
    assert!(
        extra.is_none(),
        "extra gRPC response: {:?}",
        extra.as_ref().map(|p| (p.sequence, p.data.len()))
    );
}

fn courierust_client(address: std::net::SocketAddr) -> GrpcClient {
    GrpcClient::with_config(GrpcClientConfig {
        base: format!("http://{address}"),
        max_message_size: grpc::DEFAULT_MAX_MESSAGE_SIZE,
        interceptor: Some(std::sync::Arc::new(
            |_: &str, headers: &mut courierust::courierust_http::header::HeaderMap| {
                headers.insert(
                    courierust::courierust_http::header::HeaderName::from_static(
                        "grpc-accept-encoding",
                    ),
                    courierust::courierust_http::header::HeaderValue::from_static("identity"),
                );
            },
        )),
        timeout: Some(Duration::from_secs(10)),
        compress: false,
        http_client: Client::with_config(ClientConfig {
            http2: true,
            max_connections_per_host: 1,
            read_timeout: Some(Duration::from_secs(10)),
            ..Default::default()
        }),
    })
    .unwrap()
}

// Payload.sequence is zero and is omitted by prost. Include the field tag,
// varint length and five-byte gRPC envelope when straddling H2 boundaries.
const UNARY_SIZES: &[usize] = &[
    1024, 16_376, 16_377, 32_759, 49_143, 65_526, 65_527, 65_536, 98_304,
];

fn trace_unary(client: &GrpcClient, size: usize, repetitions: usize) {
    let method = format!("{PREFIX}Unary");
    let message = payload(size, 0);
    courierust_rpc(client, "Unary", &message);
    for round in 1..=repetitions {
        let start = timestamp_ns();
        let body = Bytes::from(message.encode_to_vec());
        let framed = body.len() + 5;
        let encoded = timestamp_ns();
        let mut stream = client.call_stream(&method, body).expect("unary head");
        let head = timestamp_ns();
        let (raw, body_alloc) =
            thread_allocations::measure(|| stream.next_message().unwrap().expect("unary response"));
        let received = timestamp_ns();
        assert!(stream.next_message().expect("final gRPC status").is_none());
        let status = timestamp_ns();
        let decoded = Payload::decode(&*raw).unwrap();
        let end = timestamp_ns();
        verify(decoded, &message, 0);
        eprintln!("GRPC_UNARY|bytes={size}|framed={framed}|round={round}|start_ns={start}|encoded_ns={encoded}|head_ns={head}|received_ns={received}|status_ns={status}|decoded_ns={end}|body_alloc_calls={}|body_requested_bytes={}", body_alloc.calls, body_alloc.requested_bytes);
    }
}

/// Split the ordinary validated RPC at one shared peer timestamp. Keep all
/// logging outside the measured calls and never add marginal percentiles.
fn unary_phases(
    receipt: &AtomicU64,
    case: Comparison<'_>,
    requests: usize,
    mut operation: impl FnMut(),
) {
    use courierust_benchmark::metrics::Timing;

    assert!((1..=MAX_SAMPLES).contains(&requests));
    for _ in 0..case.warmup {
        operation();
    }
    let mut samples = Vec::with_capacity(requests);
    for _ in 0..requests {
        receipt.store(u64::MAX, Ordering::Relaxed);
        let start = timestamp_ns() as u64;
        operation();
        let end = timestamp_ns() as u64;
        let peer = receipt.load(Ordering::Acquire);
        assert!((start..=end).contains(&peer), "missing tonic receipt");
        samples.push([peer - start, end - peer, end - start]);
    }
    for (index, phase) in ["to_handler", "from_handler", "total"].iter().enumerate() {
        let mut timing = Timing {
            elapsed: Duration::ZERO,
            requests,
            samples: samples
                .iter()
                .map(|s| Duration::from_nanos(s[index]))
                .collect(),
        };
        timing.sort_samples();
        println!("GRPC_UNARY_PHASE|client={}|server=tonic|bytes={}|repetition={}|phase={phase}|requests={requests}|warmup={}|p50_us={:.2}|p99_us={:.2}|mean_us={:.2}|status=ok",
            case.client, case.bytes, case.repetition, case.warmup,
            timing.percentile_us(0.50).unwrap(), timing.percentile_us(0.99).unwrap(), timing.mean_us().unwrap());
    }
}

fn main() {
    let workload = stream_workload();
    let messages = workload.messages;
    let requests = setting("BENCH_REQUESTS", 100);
    let measurement = Measurement::from_env(requests);
    let repetitions = setting("BENCH_REPETITIONS", 4);
    let warmup = setting("BENCH_WARMUP", 4);
    let receipt = match std::env::var("BENCH_GRPC_UNARY_PHASES").as_deref() {
        Err(std::env::VarError::NotPresent) | Ok("0") => None,
        Ok("1") => {
            assert!(
                !trace_enabled() && std::env::var("COURIERUST_H2_DATA_TRACE").as_deref() != Ok("1"),
                "run unary phases separately from frame tracing"
            );
            Some(Arc::new(AtomicU64::new(u64::MAX)))
        }
        _ => panic!("BENCH_GRPC_UNARY_PHASES must be 0 or 1"),
    };
    let scan = match std::env::var("BENCH_GRPC_UNARY_SCAN").as_deref() {
        Err(std::env::VarError::NotPresent) | Ok("0") => false,
        Ok("1") => true,
        _ => panic!("BENCH_GRPC_UNARY_SCAN must be 0 or 1"),
    };
    let sizes: &[usize] = if scan { UNARY_SIZES } else { &[1024, 65536] };
    let cases: &[&str] = if scan || receipt.is_some() {
        &["Unary"]
    } else {
        &["Unary", "ServerStream", "ClientStream", "Bidi"]
    };
    let servers: &[&str] = if scan || receipt.is_some() {
        &["tonic"]
    } else {
        &["tonic", "courierust"]
    };
    let filter = CaseFilter::from_env(cases, sizes, servers);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let listener = runtime
        .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
        .unwrap();
    let tonic_address = listener.local_addr().unwrap();
    let server_nodelay = match std::env::var("GRPC_SERVER_NODELAY").as_deref() {
        Err(std::env::VarError::NotPresent) | Ok("1") => true,
        Ok("0") => false,
        _ => panic!("GRPC_SERVER_NODELAY must be 0 or 1"),
    };
    let incoming = TcpListenerStream::new(listener).map(move |accepted| {
        accepted.and_then(|socket| {
            socket.set_nodelay(server_nodelay)?;
            assert_eq!(socket.nodelay()?, server_nodelay);
            Ok(socket)
        })
    });
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let echo = TonicEcho {
        receipt: receipt.clone(),
    };
    let tonic_server = runtime.spawn(async move {
        tonic::transport::Server::builder()
            .add_service(EchoServer::new(echo))
            .serve_with_incoming_shutdown(incoming, async {
                let _ = stopped.await;
            })
            .await
            .unwrap();
    });
    if trace_enabled() {
        assert_eq!(
            std::env::var("COURIERUST_H2_DATA_TRACE").as_deref(),
            Ok("1")
        );
        let client = courierust_client(tonic_address);
        if scan {
            for &size in sizes {
                if filter.includes("Unary", size, "tonic") {
                    trace_unary(&client, size, repetitions);
                }
            }
        } else {
            let message = payload(1024, 0);
            courierust_rpc(&client, "Unary", &message);
            for shape in ["ClientStream", "Bidi"] {
                for round in 1..=repetitions {
                    eprintln!(
                    "GRPC_CALL|event=start|case={shape}|round={round}|messages={messages}|ns={}",
                    timestamp_ns()
                );
                    courierust_rpc(&client, shape, &message);
                    eprintln!(
                        "GRPC_CALL|event=final_status|case={shape}|round={round}|status=ok|ns={}",
                        timestamp_ns()
                    );
                }
            }
        }
        drop(client);
        stop.send(()).unwrap();
        runtime.block_on(tonic_server).unwrap();
        return;
    }
    let server = GrpcServer::bind_streaming_with_config(
        "127.0.0.1:0",
        CourierustEcho,
        ServerConfig {
            threads: 2,
            ..Default::default()
        },
    )
    .unwrap();
    let courierust_address = server.local_addr().unwrap();
    let _courierust_server = server.serve_background().unwrap();
    println!("META|suite=grpc|transport=h2c|tls=off|codec=prost_shared|compression=identity|connections=1|server_threads=2|stream_messages={messages}|order=alternating|validation=bytes_sequence_final_status|load=closed_loop");
    println!("META|tonic_server_tcp_nodelay={server_nodelay}|client_tcp_nodelay=true|courierust_server_tcp_nodelay=true");

    let mut peers = [("tonic", tonic_address), ("courierust", courierust_address)];
    if filter.reverse_order {
        peers.reverse();
    }
    for (server_name, address) in peers {
        if !servers.contains(&server_name) {
            continue;
        }
        let endpoint = tonic::transport::Endpoint::from_shared(format!("http://{address}"))
            .unwrap()
            .tcp_nodelay(true)
            .timeout(Duration::from_secs(10))
            .connect_timeout(Duration::from_secs(5));
        let mut tonic_client = EchoClient::new(runtime.block_on(endpoint.connect()).unwrap());
        let courierust = courierust_client(address);
        let invalid = payload(32, u32::MAX);
        assert_eq!(
            runtime
                .block_on(tonic_client.unary(invalid.clone()))
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );
        assert_eq!(
            courierust
                .call_unary::<_, Payload>(&format!("{PREFIX}Unary"), &invalid)
                .unwrap_err()
                .grpc_code(),
            Some(grpc::status::INVALID_ARGUMENT)
        );
        let mut foreign = runtime
            .block_on(tonic_client.server_stream(invalid.clone()))
            .unwrap()
            .into_inner();
        assert!(runtime.block_on(foreign.message()).unwrap().is_some());
        assert_eq!(
            runtime.block_on(foreign.message()).unwrap_err().code(),
            tonic::Code::DataLoss
        );
        let mut own = courierust
            .call_stream(
                &format!("{PREFIX}ServerStream"),
                Bytes::from(invalid.encode_to_vec()),
            )
            .unwrap();
        assert!(own.next_message().unwrap().is_some());
        assert_eq!(
            own.next_message().unwrap_err().grpc_code(),
            Some(grpc::status::DATA_LOSS)
        );
        println!("INTEROP|case=grpc_status_both_clients_to_{server_name}|ok");

        for &size in sizes {
            let message = payload(size, 0);
            for shape in ["Unary", "ServerStream", "ClientStream", "Bidi"] {
                if !filter.includes(shape, size, server_name) {
                    continue;
                }
                for repetition in 0..repetitions {
                    for ours in if repetition % 2 == 0 {
                        [true, false]
                    } else {
                        [false, true]
                    } {
                        let operation = || {
                            if ours {
                                courierust_rpc(&courierust, shape, &message);
                            } else {
                                runtime.block_on(tonic_rpc(&mut tonic_client, shape, &message));
                            }
                        };
                        let case = Comparison {
                            protocol: "grpc-h2",
                            case: shape,
                            client: if ours { "courierust" } else { "tonic" },
                            server: server_name,
                            mode: "reuse",
                            bytes: size,
                            workers: 1,
                            repetition: repetition + 1,
                            warmup,
                            stream_messages: messages as usize,
                            read_delay_ms: workload.read_delay.as_millis() as u64,
                        };
                        if let Some(receipt) = &receipt {
                            unary_phases(receipt, case, requests, operation);
                        } else {
                            measure_comparison(case, measurement, MAX_SAMPLES, operation);
                        }
                    }
                }
            }
        }
    }
    stop.send(()).unwrap();
    runtime.block_on(tonic_server).unwrap();
}

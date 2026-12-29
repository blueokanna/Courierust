# Courierust - [English Doc](https://github.com/blueokanna/Courierust/blob/main/README.md)

<p align="center">
  <img src="https://raw.githubusercontent.com/blueokanna/Courierust/main/assets/Courierust.png" alt="高性能 Rust 网络传输栈" width="20%" />
</p>

> Courierust 是无第三方依赖的 Rust 网络协议栈，支持 HTTP/1.1、HTTP/2、HTTP/3、WebSocket 和 gRPC。

> [Wiki](https://github.com/blueokanna/Courierust/wiki) 提供中英文使用指南。

`courierust` 的协议核心支持 `no_std + alloc`，不依赖第三方库。默认启用的 `std` 特性提供工作窃取线程池、TCP 和 UDP 适配、TLS 1.2/1.3、流式消息体、客户端、服务器、WebSocket 升级与 gRPC。

## 架构

- 协议核心提供编解码、压缩表、流状态管理和流量控制。应用可提供分配器并自行接入传输层。
- TCP 服务器默认将空闲或请求不完整的明文 HTTP/1 连接交由就绪轮询器管理。每条 HTTP/2 连接由一个工作线程驱动，同一连接上的流共享连接窗口与套接字带宽。
- 客户端及其克隆实例共享连接池。每条 HTTP/2 或 HTTP/3 连接由一个驱动线程管理协议状态。HTTP/3 服务器按连接 ID 分发 UDP 数据报，并将接收完整的请求交给工作线程池。

## 特性

### 协议核心（`no_std + alloc`）

- **HTTP/1.1** 使用 `courierust_http` 表示消息，使用 `courierust_h1` 解析和序列化，支持持久连接、分块传输和 `100-continue`。
- **HTTP/2**（RFC 9113）提供帧编解码、流状态管理、连接与流窗口以及流控额度的批量归还。调度器支持 RFC 9218 的 `Priority` 字段及 `PRIORITY_UPDATE` 帧。
- **HTTP/3 与 QPACK**（RFC 9114、RFC 9204）支持帧编解码、流角色、静态表和动态表。`courierust_h3::QpackConnection` 负责处理编解码指令和阻塞的字段区段。
- **HPACK**（RFC 7541）使用包含 61 项的静态表，每个方向独立维护动态表。HPACK 与 QPACK 共享在编译期生成的只读 Huffman 表，解码一个符号需要一至四次查表。测试覆盖附录 C.2 至 C.6。
- **指纹配置** 描述 TLS ClientHello 参数、JA3 和 JA4 值、HTTP/2 SETTINGS、初始 `WINDOW_UPDATE` 及字段顺序。

### std 网络层

- **任务队列**（`courierust_pool`）。`WorkQueue<T, N>` 使用内联存储，`PermitPool` 可按任务、连接或字节共享配额。两者都支持 `no_std` 和没有指针宽度原子操作的目标。启用 `std` 后，`ThreadPool` 将外部任务送入全局 FIFO，子任务优先留在本地，空闲线程可取走其他线程最早的任务。`try_spawn` 持有名额直到任务结束，超额时原样返回闭包。`join()` 会等待包括子任务在内的全部工作完成。
- **客户端**（`courierust_client`）按目标主机、端口和传输方式缓存 HTTP/1.1 持久连接。
  - HTTP/2 按对端的 `SETTINGS_MAX_CONCURRENT_STREAMS` 限制并发流数。启用 `http3` 后，HTTPS 请求使用池化的 QUIC 连接。
  - 支持配置重定向、传输错误重试、超时和默认请求头。303 将方法改为 GET，301 和 302 仅将 POST 改为 GET。
- **服务器**（`courierust_server`）按协议识别新建的 TCP 连接，批量派发就绪的 HTTP/1.1 连接。TLS 与 HTTP/2 连接由阻塞式工作线程池处理。HTTP/3 使用独立的 UDP 事件循环。
- **WebSocket** 支持 HTTP/1.1 Upgrade、RFC 6455 帧、`permessage-deflate`、Origin 和子协议校验、Ping/Pong 及有界发送队列。详见 [WebSocket 指南](https://github.com/blueokanna/Courierust/blob/main/src/courierust_ws/README_CN.md) 和[基准测试](https://github.com/blueokanna/Courierust/blob/main/benches/WS_BENCHMARK.md)。
- **gRPC**（`courierust_grpc`）基于 HTTP/2，支持一元调用、客户端流、服务端流与双向流。模块提供 protobuf 编解码、代码生成、gzip 协商、截止时间、元数据、拦截器、DNS 目标轮询和 `grpc.health.v1.Health` 服务。
- **流式消息体**（`courierust_body`）通过 `Body::Stream` 支持生产者通知，通过 `Body::Channel` 接入原始接收端。

## 调度与资源限制

### WUCS —— Weighted-Urgency Calendar Scheduler（RFC 9218）

HTTP/2 调度器为 RFC 9218 的八个紧急级别分别分配字节配额。同一级别内，增量流轮转发送，非增量流按入队顺序发送。两类流均有数据可发时交替调度。选择下一条流所需的队列扫描次数为常数。

`Priority { urgency, incremental }` 可以解析自 `Priority` 头 / `PRIORITY_UPDATE` 帧，也可以通过 `Client::execute_priority` 直接指定。

### HTTP/2 客户端连接选择与流控

`max_connections_per_host` 按目标主机、端口和传输方式分别生效。HTTP/1 限制缓存的空闲连接数，HTTP/2 和 HTTP/3 将池中可接收请求的连接与正在建立的连接一并计数。设为零时关闭 HTTP/1 空闲连接缓存，每个多路复用连接池仍允许一条连接。明文 HTTP/2 与 TLS 使用独立连接池。

HTTP/2 优先复用仍有流额度的连接，其中空闲连接优先。全部候选连接均无可用额度且池中仍有名额时，客户端才建立新连接。达到连接上限后，每个驱动最多保留 1,024 个等待流名额的请求。收到响应头后，流在关闭前仍占用名额。`Stats::h2_streams_active_peak` 记录共享同一统计实例的所有连接的并发流峰值，`h2_streams_per_connection_peak` 记录单条连接上的并发流峰值。

`RequestBuilder::timeout` 为单个请求覆盖 `read_timeout`。驱动中等待对端 SETTINGS 或流名额的时间计入首次超时。收到最终响应头或非空 DATA 帧后，按原始间隔重新计时。h2c 升级后的第 1 条流也遵循此规则。单个请求超时后，其余流可继续使用。

客户端通告的**单流接收窗口为 256 KiB，连接接收窗口为 1 MiB**。读取或丢弃数据后，驱动批量归还额度。已结束但仍有未读数据的响应继续占用连接额度。提前丢弃未完成的响应体会请求取消该流。多个未读响应可能耗尽共享窗口，应及时读取或释放不再使用的响应体。

窗口预算只计算队列中的 DATA 载荷。通道条目、头字段、TLS 缓冲区、解压结果和应用保留的数据另占内存。`max_body` 限制单个响应的大小。提取或显式借用原始 `mpsc::Receiver` 会关闭该流的消费跟踪。需要保留背压时，请使用 `ChannelStream` 的接收方法、迭代器或 `Body::collect_limited`。

### 内存分配与请求重放

小写静态字段名直接借用，较短的动态字段名内联存储，较长的字段名在克隆时共享存储。HTTP/1 序列化直接借用有序字段并保留重复项。`max_redirects = 0` 时跳过重定向所需的请求头快照。满足重试条件的请求共享 `Bytes` 存储，最后一次尝试直接使用原请求。流式请求体只发送一次。

复用已有 HTTPS 连接时，客户端跳过 TLS 连接器缓存查询。新建 TCP 连接时，同一主机和端口可复用连接器。`RootStore` 的克隆实例共享证书数据，添加信任锚时才复制。TCP 和 QUIC 握手使用的 `Identity` 副本共享已验证的证书链和私钥。

### HTTP/3 缓冲与调度

地址解析完成后，收集请求体、等待连接和流名额、QUIC 握手及接收响应共用一个截止时间。请求和客户端均未指定间隔时使用 60 秒。调用线程在申请连接前收集请求体，生产者暂停时共享驱动仍可处理其他请求。发送大消息时复用正文的 `Bytes` 存储。接收端直接在重组缓冲区中校验帧，流结束后在原缓冲区合并 DATA 载荷。

数据报到达或工作线程完成处理后，相关连接进入就绪队列，同一连接只入队一次。每条等待中的连接最多保留一个计时器，覆盖握手、空闲回收、ACK、丢包恢复、路径验证和待发送数据。工作线程释放名额后，服务器按连接轮转分派积压请求。QUIC 流控更新在数据包成功发送后才生效。

上传与响应按数据块轮转，每轮最多发送 256 个消息数据包。收到服务端 GOAWAY 后，客户端停止在该连接上发起请求，流 ID 小于截止值的请求仍可完成。缓冲限制和取消行为详见 [HTTP/3 指南](https://github.com/blueokanna/Courierust/blob/main/src/courierust_h3/README_CN.md)。

### TCP 就绪事件与工作线程通知

事件循环通过 Winsock `WSAPoll` 或 POSIX `poll` 同时监听客户端套接字和回环通知套接字。每批最多入队 16 个就绪连接 ID，唤醒一个等待中的工作线程。工作线程先提交完成消息，再通知事件循环。一次唤醒可以处理多条完成消息。没有已注册的客户端套接字时，事件循环直接等待控制通道。

`ServerHandle::stop()` 通知 TCP 接收循环及两个事件循环停止。`join()` 等待服务器释放 TCP 监听套接字及 HTTP/3 的 UDP 套接字。已开始执行的 HTTP/3 处理器仍可能继续运行，其返回结果会被丢弃。

事件循环将尚未接收完整的明文 HTTP/1 请求交回轮询器等待，回收空闲超过 `idle_timeout` 的连接。每个 TCP 监听器在入队前执行 `max_connections` 限制，转交给 TLS、HTTP/2、WebSocket 或隧道后仍保留名额。

事件循环先注销描述符再关闭套接字。等待失败后，事件循环重建等待集合、执行退避，并递增 `Stats::event_wait_errors`。设置 `COURIERUST_H1_TRACE=1` 后，两种 HTTP/1.1 驱动均为写完的处理器响应记录解析、处理器执行及写入耗时。事件驱动路径另行记录就绪任务派发至工作线程接手的等待时间。[服务器指南](https://github.com/blueokanna/Courierust/blob/main/src/courierust_server/README_CN.md)

## 协议校验与信任配置

- **HTTP/1 响应边界。** 客户端执行 `max_header_list` 限制，最终响应前最多接受 32 个信息响应，并拒绝非预期的协议升级。存在未读 HTTP 或 TLS 数据的连接不会进入连接池。一旦收到任何响应字节，后续失败就不能触发失效连接重试。
- **HTTP/1 分帧。** 两种服务端解析器共用分块长度解析和消息定界规则，拒绝相互冲突的 `Content-Length` 以及格式错误的传输编码列表。采用分块传输的请求中，`chunked` 必须位于末尾且只出现一次。
- **TLS 记录。** 记录层校验密文长度、认证标签、填充和内容类型。解密后的握手缓冲区上限为 16 MiB，TCP 上的 TLS 握手默认超时为 10 秒。读取至 EOF 时，若传输连接关闭前未收到 `close_notify`，则返回 `UnexpectedEof`。此规则也适用于以连接关闭定界的 HTTPS 正文。
- **服务端身份。** 证书验证检查证书链、有效期、主机名或 IP 地址、用途约束和信任锚。应保持 `verify` 开启。关闭验证后，客户端无法确认服务端身份，存在冒充风险。
- **HTTP/2。** HPACK 解码器校验整数范围、动态表更新、解码后的字段大小和 Huffman 填充。HTTP/2 检查流状态、流控窗口及正文长度，分别处理流级错误和连接级错误。
- **重定向。** 跨源重定向会从转发的请求头中移除 `Authorization`、`Proxy-Authorization` 和 `Cookie`。已配置的 Cookie 存储仍可为新目标添加适用的 Cookie。
- **WebSocket。** 握手校验密钥、版本、升级标记和来源策略，默认采用 `OriginPolicy::SameOrigin`。仅采信受信代理转发的地址和协议字段。帧、消息、分片和发送队列的上限均可配置。身份认证和授权由应用负责。

## 快速上手

### 客户端

```rust,no_run
use courierust::courierust_client::Client;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let client = Client::new();

    // GET
    let resp = client.get("http://127.0.0.1:8080/")?;
    println!(
        "status={} body={}",
        resp.status,
        String::from_utf8_lossy(&resp.body.collect()?)
    );

    // POST
    let resp = client.post("http://127.0.0.1:8080/submit", "hello".as_bytes())?;
    println!("status={}", resp.status);
    Ok(())
}
```

以下客户端在明文 TCP 连接上直接发送 HTTP/2 连接前言，并为单个请求指定优先级。

```rust,no_run
use courierust::courierust_body::Body;
use courierust::courierust_client::{Client, ClientConfig};
use courierust::courierust_h2::priority::Priority;
use courierust::courierust_http::method::Method;
use courierust::courierust_http::request::Request;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut cfg = ClientConfig::default();
    cfg.http2 = true; // h2c prior knowledge

    let client = Client::with_config(cfg);
    let prio = Priority { urgency: 1, incremental: true };
    let req: Request<Body> = Request::new(Method::from("GET"), "/api");
    let resp = client.execute_priority("http://127.0.0.1:8080/api", req, prio)?;
    println!("status={}", resp.status);
    Ok(())
}
```

### 服务器

```rust,no_run
use courierust::courierust_body::Body;
use courierust::courierust_http::request::Request;
use courierust::courierust_http::response::Response;
use courierust::courierust_server::{Server, ServerConfig};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut cfg = ServerConfig::default();
    cfg.http2 = true; // serves h2c and h1.1 on the same port
    let server = Server::bind_with_config("127.0.0.1:8080", cfg)?;

    server.serve(|req: Request<Body>| -> Response<Body> {
        let mut resp = Response::with_status(200.into());
        resp.body = Body::Bytes(format!("path: {}", req.uri.as_str()).into());
        resp
    })?;
    Ok(())
}
```

### gRPC

```rust,no_run
use courierust::courierust_bytes::Bytes;
use courierust::courierust_grpc::{GrpcClient, GrpcServer};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let server = GrpcServer::bind(
        "127.0.0.1:50051",
        |method: &str, req: Bytes| -> courierust::Result<Bytes> {
            Ok(Bytes::from(format!(
                "echo({method}): {}",
                String::from_utf8_lossy(&req)
            )))
        },
    )?;
    let _handle = server.serve_background()?;

    let client = GrpcClient::new("http://127.0.0.1:50051")?;
    let reply = client.call("helloworld.Greeter/SayHello", Bytes::from("world"))?;
    println!("{}", String::from_utf8_lossy(&reply));
    Ok(())
}
```

### WebSocket

将 `WS_URL` 设为 `wss://` 回显服务的地址，服务端证书须受系统信任。WebSocket 客户端使用 HTTP/1.1 Upgrade。

```rust,no_run
use courierust::courierust_client::{ClientConfig, TlsSettings};
use courierust::courierust_client::ws::WebSocket;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = ClientConfig {
        tls: Some(TlsSettings::with_system_roots().map_err(|e| e.to_string())?),
        ..Default::default()
    };
    let mut ws = WebSocket::connect(&std::env::var("WS_URL")?, &config)?;
    ws.send_text("hello")?;
    println!("{:?}", ws.read_message()?);
    ws.close(1000, "done")?;
    Ok(())
}
```

`Handler::websocket` 对 WebSocket 路由返回 `WsUpgradeReply::Accept(service)`。返回 `WsUpgradeReply::Pass` 时，请求交由 HTTP 处理器处理，HTTP 与 WebSocket 因此可以共用一个端口。

```rust
use courierust::courierust_body::Body;
use courierust::courierust_http::request::Request;
use courierust::courierust_http::response::Response;
use courierust::courierust_server::ws::{WsConn, WsData, WsService, WsUpgradeReply};
use courierust::courierust_server::Handler;
use std::sync::Arc;

struct Echo;

impl WsService for Echo {
    fn on_message(&self, conn: &mut WsConn, msg: WsData) {
        match msg {
            WsData::Text(t) => { let _ = conn.send_text(&t); }
            WsData::Binary(b) => { let _ = conn.send_binary(&b); }
        }
    }
}

struct App;

impl Handler for App {
    fn handle(&self, req: Request<Body>) -> Response<Body> {
        let mut resp = Response::with_status(200.into());
        resp.body = Body::Bytes(format!("path: {}", req.uri.as_str()).into());
        resp
    }

    fn websocket(&self, req: &Request<Body>) -> WsUpgradeReply {
        if req.uri.path() == "/ws" { WsUpgradeReply::Accept(Arc::new(Echo)) }
        else { WsUpgradeReply::Pass }
    }
}

fn main() {
    let _app = App;
}
```

`cargo run --example ws_echo` 启动本地客户端和服务端。`cargo run --example ws_client` 展示子协议、Origin、压缩及读取截止时间的配置。

## HTTPS（内置 TLS 1.2 + TLS 1.3）

以下示例启动本地 HTTPS 服务器，客户端验证服务端身份后发起 HTTP/2 请求。`cert.pem` 需要包含适用于 IP 地址 `127.0.0.1` 的有效证书链，`key.pem` 保存匹配的私钥，`ca.pem` 保存受信任的 CA 证书。客户端创建 TLS 配置时读取系统时间。

```rust,no_run
use courierust::courierust_body::Body;
use courierust::courierust_client::{Client, ClientConfig, TlsSettings as ClientTls};
use courierust::courierust_http::{Request, Response, Version};
use courierust::courierust_server::{Server, ServerConfig, TlsSettings as ServerTls};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let server_cfg = ServerConfig {
        http2: true,
        tls: Some(ServerTls::from_pem_file("cert.pem", "key.pem")
            .map_err(|e| e.to_string())?),
        ..Default::default()
    };

    let mut roots = courierust::courierust_tls::RootStore::new();
    roots.add_pem_file("ca.pem").map_err(|e| e.to_string())?;
    let client = Client::with_config(ClientConfig {
        http2: true,
        tls: Some(ClientTls {
            roots,
            verify: true,
            alpn: vec![b"h2".to_vec()],
            ..Default::default()
        }),
        ..Default::default()
    });
    let server = Server::bind_with_config("127.0.0.1:0", server_cfg)?;
    let url = format!("https://{}/", server.local_addr()?);
    let handle = server.serve_background(|_: Request<Body>| {
        Response::<Body>::with_status(200.into())
    })?;
    let response = client.get(&url)?;
    assert_eq!(response.version, Version::HTTP_2);
    assert_eq!(response.status.as_u16(), 200);
    response.body.collect()?;
    drop(client);
    handle.stop();
    handle.join()?;
    Ok(())
}
```

| 版本 | 密钥交换 | 记录保护 |
|---|---|---|
| TLS 1.3（RFC 8446） | X25519 | AES-128-GCM、AES-256-GCM 或 ChaCha20-Poly1305 |
| TLS 1.2（RFC 5246、RFC 8422） | 使用 P-256 的 ECDHE，客户端也支持 X25519，配合 RSA 或 ECDSA 认证 | AES-128-GCM、AES-256-GCM 或 ChaCha20-Poly1305 |

`TlsSettings::min_version` 和 `max_version` 默认为 `Tls12..=Tls13`，均设为 `Tls13` 时仅允许 TLS 1.3。实现按 RFC 8446 §4.1.3 检查降级标记。TCP 上的 TLS 1.3 支持使用会话票据和 `psk_dhe_ke` 的 1-RTT 会话恢复，未启用早期数据。

`Client::new()` 默认不配置 TLS。`Client::with_system_roots()` 和 `Client::with_tls_roots(roots)` 启用 HTTP/2，使用 TLS 时必须协商 ALPN `h2`。通过 TLS 使用 HTTP/1.1 时，将 `http2` 设为 `false`，ALPN 列表仅保留 `http/1.1`。HTTP/3 需要 QUIC 和 ALPN `h3`。

`https`、`h3` 和 `grpc_streaming` 示例覆盖证书配置、QUIC 连接复用、大响应、并发请求、流式 RPC 与截止时间。可通过 `cargo run --example h3` 运行 HTTP/3 示例。

## TLS 与 HTTP/2 指纹配置

内置 Chrome 配置提供一组固定的 ClientHello 参数及 HTTP/2 设置。下列指纹值对应这组配置，实际观测结果可能随浏览器版本及服务端协商情况变化。

```rust
use courierust::courierust_fingerprint::{chrome_tls_profile, h2::ChromeH2Fingerprint, ja3_hash, ja4};
use courierust::courierust_hpack::HeaderField;

fn main() {
    let profile = chrome_tls_profile();
    assert_eq!(ja3_hash(&profile), "23c2f821fd77de621da85a7d154567cb");
    assert_eq!(ja4(&profile), "t13d1516h2_8daaf6152771_806a8c22fdea");

    // HTTP/2 side: the Chrome-shaped SETTINGS, the connection WINDOW_UPDATE
    // and the header order.
    let fp = ChromeH2Fingerprint::chrome();
    let settings = fp.settings_entries(); // the 5 SETTINGS entries, in Chrome's order
    assert_eq!(settings.len(), 5);
    let _window_update = fp.connection_window_update; // Chrome's ~12 MiB connection WINDOW_UPDATE

    let fields: Vec<HeaderField> = Vec::new();
    let ordered = courierust::courierust_fingerprint::h2::order_headers_chrome(&fields);
    assert!(ordered.is_empty());
}
```

## no_std 用法

在 `Cargo.toml` 中关闭默认特性即可构建不依赖 `std` 的协议核心。

```toml
[dependencies]
courierust = { version = "1.1", default-features = false }
```

`--no-default-features` 构建包含协议核心和 QPACK 连接状态。套接字驱动、时钟、TLS、客户端和服务器运行时需要默认启用的 `std` 特性。

协议核心也支持缺少原子读改写操作的目标，包括 `thumbv6m-none-eabi`。原子操作不可用时，共享字节缓冲区和 WebSocket 关闭标志使用 `Rc`、`Cell`，这些值不能跨线程传递。支持原子操作的目标继续使用线程安全的共享实现。最终程序仍需提供分配器。

`no_std` WebSocket 客户端应通过 `FrameWriter::with_mask_generator` 接入平台的密码学随机源，回调可以持有自身状态。每帧请求一个新掩码，回调失败时停止发送，不降级为可预测掩码。`MaskSource::Fixed` 仅用于测试与模糊测试；`std` 随机掩码路径在初始系统熵不可用时也会返回错误。

CI 检查两个裸机目标，在关闭默认特性的情况下运行协议核心测试，并验证 Rust 1.78 兼容性。

```bash
cargo check --locked --no-default-features --target thumbv6m-none-eabi
cargo check --locked --no-default-features --target x86_64-unknown-none
cargo test --locked --no-default-features --lib
```


## 设计限制

| 范围 | 运行约束 |
|---|---|
| HTTP/3 | 需要 HTTPS、UDP、TLS 1.3、X25519 和 ALPN `h3`。不支持代理传输、0-RTT 或自动回退到 TCP。 |
| TLS | 客户端需配置根证书或加载系统信任库。HTTP/2 over TLS 必须协商 ALPN `h2`。TLS 1.3 支持基于会话票据的 1-RTT 恢复。不支持 TLS 1.2 会话恢复和握手后认证。客户端证书认证仅适用于 TCP 上的 TLS 1.3。 |
| TCP 工作线程 | 默认的 `event_driven` 模式将空闲明文 HTTP/1.1 连接及升级后的 WebSocket 连接交给轮询器。TLS 和 HTTP/2 每条连接占用一个工作线程。阻塞的 HTTP/2 处理器可能延迟同一连接上的其他流。设置 `event_driven = false` 后，每条已接收的 TCP 连接占用一个工作线程。 |
| 请求体 | HTTP/1.1 客户端和首次 h2c 升级请求需要完整请求体。已建立的 HTTP/2 连接支持流式上传。HTTP/3 在 `max_body` 限制下收集完整的请求体和响应体。 |
| gRPC | 服务端缓冲完整请求，内部消息通道无界，应用需限制待处理消息量。反射模块支持列出服务以及按文件名或符号查询描述符。 |
| WebSocket | 使用 HTTP/1.1 Upgrade，不支持 HTTP/2 扩展 CONNECT（RFC 8441）。事件回调应尽快返回，批量推送可在其他线程使用 `WsConn::sender()`。 |

## 目录结构

所有公共模块都以 crate 名做前缀（`courierust_`），这样任何模块路径都不会与第三方 crate（如 `h2`、`http`、`bytes`、`grpc`、`tls`）冲突：

```mermaid
flowchart TB

    %% ==================================================
    %% 协议核心：no_std + alloc，零依赖
    %% ==================================================
    subgraph CORE["no_std + alloc · 协议核心（零依赖）"]
        direction LR

        HTTP["courierust_http<br/>HTTP 消息模型"]
        H1["courierust_h1<br/>HTTP/1.1 线格式编解码"]
        HPACK["courierust_hpack<br/>HPACK"]
        H2["courierust_h2<br/>HTTP/2"]
        QUIC["courierust_quic<br/>QUIC v1"]
        H3["courierust_h3<br/>HTTP/3"]
        WS["courierust_ws<br/>WebSocket（RFC 6455 / 7692）"]
        DEFLATE["courierust_deflate<br/>DEFLATE · gzip"]
        FP["courierust_fingerprint<br/>JA3 · JA4 · Chrome H2"]
        CRYPTO["courierust_crypto<br/>MD5 · SHA-1 · SHA-256 · Base64"]
        BYTES["courierust_bytes<br/>Bytes · BytesMut"]
        IO["courierust_io<br/>Read · Write trait"]
        ERR["courierust_error<br/>统一错误类型"]
        QUEUE["courierust_pool<br/>WorkQueue"]
    end

    %% ==================================================
    %% 运行时：仅 std
    %% ==================================================
    subgraph RUNTIME["std · 运行时与服务"]
        direction LR

        TLS["courierust_tls<br/>TLS 1.2 / 1.3"]
        NET["courierust_net<br/>TCP · poller"]
        POOL["courierust_pool<br/>工作窃取线程池"]
        BODY["courierust_body<br/>channel 流式响应体"]
        CLIENT["courierust_client<br/>h1 连接池 · h2/h3 驱动 · WS 客户端"]
        SERVER["courierust_server<br/>事件调度 · WS 升级"]
        GRPC["courierust_grpc<br/>gRPC"]
    end

    %% ==================================================
    %% 依赖关系
    %% ==================================================
    HTTP --> H1
    HPACK -.-> H2
    QUIC --> H3
    DEFLATE -.-> WS
    CRYPTO -.-> FP

    BYTES -.-> HTTP
    BYTES -.-> H1
    BYTES -.-> H2
    BYTES -.-> H3
    IO -.-> NET
    QUEUE --> POOL

    H1 --> CLIENT
    H1 --> SERVER
    H2 --> CLIENT
    H2 --> GRPC
    H3 --> CLIENT
    TLS --> CLIENT
    TLS --> SERVER
    NET --> CLIENT
    NET --> SERVER
    POOL --> SERVER
    BODY --> CLIENT
    BODY --> SERVER

    classDef core font-weight:bold;
    classDef runtime font-weight:bold;

    class HTTP,H1,HPACK,H2,QUIC,H3,WS,DEFLATE,FP,CRYPTO,BYTES,IO,ERR,QUEUE core;
    class TLS,NET,POOL,BODY,CLIENT,SERVER,GRPC runtime;
```

## 基准测试

`benches/` 工作区测量吞吐量、延迟和内存分配。各套件分别定义采样方法和报告的百分位数。

- HTTP/1.1 客户端对照（`layer=client`）固定 Hyper，使用 1 和 8 个工作线程发送 GET 请求并读取 1 KiB 响应。服务端对照（`layer=server`）固定单工作线程的 reqwest，从两个服务端分别读取 1 KiB 和 64 KiB 响应。设置 `BENCH_H1_ONLY=1` 可单独运行这组对照。另测空闲连接堆内存、低速发送期间的正常请求延迟以及请求头绝对超时。
- HTTP/2 按 Hyper SETTINGS 流额度、载荷、连接上限和工作线程数扫描，记录实际在途流峰值和等待流名额的时间。
- HTTP/3 经 UDP 中继测量新建和复用的 QUIC 连接，按并发度和网络条件记录实际 RTT 与丢包。同一矩阵可对照本地对端和第二台运行器上的远端对端。
- TLS 1.2 与 1.3 使用 rustls 和 AWS-LC 对端，固定证书校验、ALPN、密码套件和密钥交换组。完整握手包含 TCP 建连并禁用恢复。已建连回显和单向传输分开测量。`BENCH_TLS_DIAGNOSTICS=1` 记录两端线程 CPU 时间、Rust 分配请求及传输层读写大小。HTTPS 延迟需要独立的端到端测量。
- `BENCH_GRPC_UNARY_SCAN=1` 固定 tonic 服务端，在 HTTP/2 DATA 边界附近选取九档载荷对照两个客户端。`BENCH_GRPC_UNARY_PHASES=1` 以同一 tonic 处理器入口为界测量请求和响应阶段。独立跟踪请求写出、响应帧、消息组装及最终状态。客户端流和双向流另以 1 KiB 消息逐条记录时间线。
- [WebSocket](https://github.com/blueokanna/Courierust/blob/main/benches/WS_BENCHMARK.md)（`--bench ws`）测量编解码、回显和单向推送。编解码耗时取 15 个样本的中位数，回显耗时取 3 次运行的中位数。
- [复杂度](https://github.com/blueokanna/Courierust/blob/main/benches/COMPLEXITY.md)（`--bench complexity`）按输入规模拟合单次操作开销，另行测量空闲连接的内存占用。预热后，`measure` 取 3 次运行中的最短耗时，分配次数和申请字节数取自第 1 次运行。
- [客户端分配](https://github.com/blueokanna/Courierust/blob/main/benches/src/client_allocations.rs)（`--bench client_allocations`）统计 HTTP/1 调用线程从 `Client::execute` 到收集响应体的内存分配。计数前已构造请求。每组预热 3 次，随后采集 9 次，按分配次数、累计申请字节数和单次申请至少 1 MiB 的次数依次排序，输出居中的整条记录。`realloc` 按新申请大小计数。重试组首次尝试即成功。申请字节数是累计值，峰值存活内存需单独测量。
- 该基准验证每组请求仅使用一条连接。标准错误流单独报告构造 HPACK 解码器（`hpack_decoder_new`）、克隆含一张证书的信任库（`clone_one_root`）、克隆已验证的 TLS 身份（`clone_identity`）以及在已有 HTTPS 连接上发送 GET（`pooled_https_h1_get`）的分配情况。
- [客户端堆内存峰值](https://github.com/blueokanna/Courierust/blob/main/benches/src/client_peak.rs)（`--bench client_peak`）以构造好的 1 MiB HTTP/1.1 PUT 请求为基准，测量执行期间 Rust 堆上存活字节数的最大增量。服务端在独立进程中运行。启用和关闭重试各使用一条连接，分别预热 3 次、采样 9 次。CSV 报告各组峰值的最小值、中位数和最大值。该指标不含分配器开销，也不反映进程常驻内存（RSS）。
- 并发测试测量空闲连接开销、工作线程利用率以及低速发送对服务器的影响。

基准工作流还记录跨机测试、连接与流统计（`STATS`）、TLS 验证结果（`TLSVERIFY`）及 `cargo-fuzz` 解析器测试结果。汇总报告见 [Github_Action_Benchmark.md](https://github.com/blueokanna/Courierust/blob/main/Github_Action_Benchmark.md)。

```bash
cargo bench --manifest-path benches/Cargo.toml --bench throughput
cargo bench --manifest-path benches/Cargo.toml --bench concurrency
cargo bench --manifest-path benches/Cargo.toml --bench ws
cargo bench --manifest-path benches/Cargo.toml --bench complexity
cargo bench --manifest-path benches/Cargo.toml --locked --bench client_allocations
cargo bench --manifest-path benches/Cargo.toml --locked --bench client_peak
cargo bench --manifest-path benches/Cargo.toml --locked --bench compare
cargo bench --manifest-path benches/Cargo.toml --bench interop
cargo bench --manifest-path benches/Cargo.toml --bench network
cargo fuzz run --fuzz-dir fuzz h2_frame -- -max_total_time=20
```

比较延迟百分位数时应保持传输方式、载荷、并发度和连接策略一致。`scripts/generate_benchmark_report.sh` 汇总报告中的百分位数。1 MiB h2c 上传测试验证请求体超过可用发送窗口时的 `WINDOW_UPDATE` 处理。应同时记录吞吐量、实际连接数和并发流数。

对 HTTP/2，Courierust 限制可接收请求的连接数，正在建立的连接也占名额。reqwest 的 `pool_max_idle_per_host` 限制空闲连接数。两者设置相同时，并发负载下的实际连接数仍可能不同。对 HTTP/3，`h3_ack_deferred` 统计推迟发送 ACK 的次数，`h3_credit_stalls` 统计拥塞窗口阻止发送的次数。应结合延迟和数据包跟踪结果解读这两个指标。

## 互操作验证

| 套件 | 测试对端与验证内容 |
|---|---|
| `interop` HTTP/1.1 和 h2c | Courierust 客户端连接 hyper 服务端，hyper-util 和 reqwest 客户端连接 Courierust 服务端。覆盖路径隔离、POST、连接复用、单连接多路复用、1 MiB h2c 双向传输及收到 GOAWAY 后向同一源重新建连。 |
| `interop` TLS 1.3 | Courierust 与 rustls 交替充当 HTTP/1.1 客户端和服务端。rustls 对端核对 ALPN，并确认首条 TCP 连接完成完整握手、第二条连接恢复会话。 |
| `interop` HTTP/3 | Courierust 客户端在同一条连接上向 Quinn/h3 服务端发送 GET 和 64 KiB POST。另有 Courierust 双端回环用例，覆盖连接池复用、双向 256 KiB 传输及并发流。 |
| `compare` HTTP/3 | Quinn/h3 和 Courierust 客户端各自复用一条连接，请求同一 Courierust 服务端。每次校验响应状态码和 1 KiB、64 KiB 正文的全部字节。交换失败时记录 `not_available` 及原因。 |
| `tls-interop.yml` | `scripts/tls_interop.sh` 使用 OpenSSL、curl、nginx 及 rustls 与 hyper 的组合验证 TLS 互操作。rustls 对端报告实际协商的 TLS 版本与 ALPN。 |
| `cross-machine.yml` | 自托管运行器基于同一提交构建。HTTP/3 扫描多组并发、时延和丢包配置，分别测量新建和复用的 QUIC 连接，并记录实测 QUIC RTT 和中继丢包数。 |

若客户端在 `supported_groups` 中列出 X25519，首次 ClientHello 却未提供相应的密钥份额，QUIC 服务端会通过 TLS 1.3 HelloRetryRequest 请求补发一次。以下命令为 `compare` 增加仅启用 X25519 的 Quinn 诊断，结果写入 `DIAGNOSTIC|case=quinn_h3_x25519`，与默认配置的计时和错误分开记录。

```bash
BENCH_H3_X25519=1 cargo +1.98.0 bench --locked --manifest-path benches/Cargo.toml --bench compare
```

[协议对照说明](https://github.com/blueokanna/Courierust/blob/main/benches/README.md) 记录对端版本、负载、校验规则和覆盖范围。对照依赖仅用于基准工作区。

## 测试

| 测试入口 | 覆盖范围 |
|---|---|
| `cargo test --lib` | 协议编解码和状态机、HPACK 与 QPACK、TLS、压缩、调度、连接名额分配、重传和流控。 |
| `tests/integration.rs` | TCP 回环、HTTP/1.1 分帧、h2c Upgrade、TLS 策略、请求构建、重定向、gRPC 流式调用、截止时间和工作线程上限。 |
| `tests/h2_client_flow.rs` | 流名额分配、排队超时、响应取消、并发下载及已完成响应占用的接收额度。 |
| `tests/h2_hardening.rs` | 非法帧和字段区段、窗口溢出、流级和连接级错误、SETTINGS 限制及连接保活。 |
| `tests/h3.rs`、`tests/h3_key_update.rs` | UDP 连接复用、双向传输、并发流、独立截止时间、证书校验、密钥更新及关停后重新绑定 TCP 和 UDP 端口。 |
| `tests/retry.rs`、`tests/proxy.rs` | 重放条件、重复上传、代理请求目标、CONNECT 及凭据作用域。 |
| `tests/ws.rs` | 升级握手、掩码、分片、压缩、UTF-8 校验、连接关闭及队列上限。 |
| `tests/readme_parity.rs`、`cargo test --doc` | 双语代码和结构图一致性、根 README 链接以及英文 README 和 wiki 中 Rust 示例的编译。 |
| `fuzz/fuzz_targets` | HTTP/1 请求解析、HPACK、HTTP/2 帧及连接、WebSocket 帧、握手和会话。 |

`benches/` 和 `fuzz/` 各有独立的锁文件，使用 Rust 1.98.0。根目录的 Cargo 命令不会覆盖这两个工作区。VS Code 任务 `ci: preflight` 会执行下列格式检查、Clippy 检查和全部 fuzz 目标的编译检查。`--workspace` 让协议基准和线程池基准一起接受检查。测试需单独运行。

```bash
export RUSTFLAGS="-D warnings"
cargo +1.78.0 fmt --all -- --check
cargo +1.78.0 clippy --locked --all-targets -- -D warnings
cargo +1.78.0 clippy --locked --no-default-features --lib -- -D warnings
cargo +stable clippy --locked --all-targets -- -D warnings
cargo +stable clippy --locked --no-default-features --lib -- -D warnings
cargo +1.98.0 fmt --manifest-path benches/Cargo.toml --all -- --check
cargo +1.98.0 clippy --manifest-path benches/Cargo.toml --locked --workspace --all-targets -- -D warnings
cargo +1.98.0 check --manifest-path fuzz/Cargo.toml --locked --all-targets
cargo +1.78.0 test --locked --all-targets
cargo +1.78.0 test --locked --doc
cargo +1.98.0 test --manifest-path benches/Cargo.toml --locked --lib
pwsh -File scripts/test_protocol_summary.ps1
```

发布新版本时，在更新包版本号的同一次提交中更新三个锁文件。根锁文件使用 Cargo v3 格式以兼容 Rust 1.78。基准与模糊测试工作区的独立锁文件可使用 v4。CI 使用最低支持版本和稳定版工具链运行 Clippy，构建时通过 `--locked` 检测过期的锁文件。

```bash
cargo +1.78.0 generate-lockfile
cargo +1.98.0 update --manifest-path benches/Cargo.toml -p courierust
cargo +1.98.0 update --manifest-path fuzz/Cargo.toml -p courierust
cargo +1.78.0 metadata --locked --format-version 1
cargo +1.98.0 metadata --manifest-path benches/Cargo.toml --locked --format-version 1
cargo +1.98.0 metadata --manifest-path fuzz/Cargo.toml --locked --format-version 1
```

## 许可

**Courierust Public Attribution License** 纳入完整的 Apache 2.0 正文，并要求在对外分发或提供对外网络服务时公开署名。

- **对外分发。** 向外部提供 Courierust、其修改版本、其中的部分代码，或集成、依赖这些代码的项目或产品时，须在该项目或产品的公开 README、文档、下载页或第三方声明中展示署名。
- **对外网络服务。** 使用 Courierust 或其修改版本向外部用户提供网络服务时，须在公开服务文档中展示署名，或展示在服务站点或文档链接的公开关于页、法律声明或致谢页。通过后端使用 Courierust 的服务和需要账号登录的服务均适用。
- **内部使用。** 仅供个人或组织内部使用且无外部用户、无对外分发时，免于公开署名。

> Uses Courierust by blueokanna and HyphenTeam.

署名须在无需登录或付费的情况下可读。可调整措辞，但须保留项目名及两项作者署名。

遵守许可条款即可商用或闭源分发。分发 Courierust 或其衍生作品时，须向接收方提供完整许可，并按第 4 条保留适用声明。此前授予的权利适用当时的许可条款。[许可全文](https://github.com/blueokanna/Courierust/blob/main/LICENSE) · [版权与署名声明](https://github.com/blueokanna/Courierust/blob/main/NOTICE)


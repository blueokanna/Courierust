# Courierust - [English Doc](https://github.com/blueokanna/Courierust/blob/main/README.md)

<p align="center">
  <img src="https://raw.githubusercontent.com/blueokanna/Courierust/main/assets/Courierust.png" alt="高性能 Rust 网络传输栈" width="20%" />
</p>

> 一个零依赖、协议自研的 HTTP/1.1 + HTTP/2 + HTTP/3 + WebSocket + gRPC 协议栈。

> 中英文手把手教程见 [Wiki](https://github.com/blueokanna/Courierust/wiki)。

`courierust` 的协议核心（`courierust_http` / `courierust_h1` / `courierust_hpack` / `courierust_h2` / `courierust_ws` / `courierust_deflate` / `courierust_quic` / `courierust_h3` / `courierust_fingerprint` / `courierust_crypto` / `courierust_bytes` / `courierust_io` / `courierust_error`）在 `no_std + alloc` 下即可编译，**不依赖任何第三方库**。`std` feature（默认开启）在此基础上补上多线程网络层：工作窃取线程池、TCP 适配、从零实现的 TLS 1.2/1.3 栈、channel 背靠背的流式响应体、客户端（h1 连接池、h2/h3 驱动与 WebSocket 客户端）、服务器（事件驱动调度器 + WebSocket 升级）与 gRPC。

这不是对某个现成库的封装：帧编解码、HPACK/QPACK 头压缩、QUIC 包保护、WebSocket 组帧/掩码/DEFLATE、流状态机、流控、优先级调度、指纹构造全部从头实现，不依赖任何其他 HTTP 栈。

## 为什么会有这个项目

常见的 Rust HTTP 生态（hyper / h2 / h3 等）能力很强，但依赖树很深，且往往把 `no_std`、多核亲和、以及「客户端看起来像什么浏览器」这类问题留给使用者自己解决。这个仓库的目标是：

- 协议层与平台完全解耦：核心代码不碰 `std`，`std` 只负责线程、TCP 和时钟；
- 多核是真的多核（在模型范围内）：服务端连接通过工作窃取池调度，并配有**事件驱动调度器（全平台默认）**把空闲/半截明文 HTTP 连接挂在就绪轮询器上，慢连接羊群不再耗尽 worker；`idle_timeout` 回收空转连接，`max_connections` 封顶驻留连接数。客户端连接池按 authority 共享，HTTP/2 请求多路复用，连接不足时按**加权负载**（活跃流数 + 在途请求体字节 + 封顶的 EWMA 服务时间）选连接，并由 `max_connections_per_host` 控制独立连接上限。**worker 占用按连接计**：一条 HTTP/2 连接上的任意多个流（慢流、SSE、gRPC 服务端流）只占同一个 worker，流之间互不阻塞。
- 协议细节按 RFC 实现并对照公开测试向量验证过，不是「能跑就行」的玩具。

## 特性

### 协议核心（no_std + alloc，零依赖）

- **HTTP/1.1**（`courierust_http` 消息模型 + `courierust_h1` 线格式编解码）：请求/响应解析与序列化，keep-alive、分块传输、`100-continue` 等语义。
- **HTTP/2（RFC 9113）**：
  - 完整帧编解码（DATA / HEADERS / PRIORITY / RST_STREAM / SETTINGS / PUSH_PROMISE / PING / GOAWAY / WINDOW_UPDATE / CONTINUATION）；
  - 每流与连接两级流控，窗口按帧推进；
  - 流状态机严格按 §5.1 迁移，非法迁移直接 `PROTOCOL_ERROR`；
  - 流优先级（RFC 9218）：解析 `Priority` 头 / `PRIORITY_UPDATE` 帧（类型 `0x10`），配合自研 **WUCS 调度器**（见下）。
- **HPACK（RFC 7541）**：
  - 静态表 61 项 + 动态表 + 哈希加速索引查找；
  - 8-bit 两级查表 Huffman 解码（构建期查表），解码走快速路径；
  - 对照 RFC C.2–C.6 全部官方向量逐字节验证。
- **指纹**：
  - `TlsProfile` 描述一次 TLS ClientHello 的关键参数；自带的 MD5 / SHA-256 实现（无依赖）；
  - **JA3**：`ja3_hash()` 产出标准 32 位十六进制指纹，与公开的 Chrome 记录一致；
  - **JA4**：`ja4()` 产出 `t13d1516h2_…` 四段式指纹，与规范示例一致；
  - **Chrome HTTP/2 指纹**：SETTINGS 项、WINDOW_UPDATE 初值、帧序、头字段排序都按 Chrome 行为复刻，可直接喂给外置 TLS 层。

### std 网络层

- **任务队列**（`courierust_pool`）。`WorkQueue<T, N>` 使用内联存储，`PermitPool` 可按任务、连接或字节共享配额。两者都支持 `no_std` 和没有指针宽度原子操作的目标。启用 `std` 后，`ThreadPool` 将外部任务送入全局 FIFO，子任务优先留在本地，空闲线程可取走其他线程最早的任务。`try_spawn` 持有名额直到任务结束，超额时原样返回闭包。`join()` 会等待包括子任务在内的全部工作完成。
- **客户端**（`courierust_client`）：
  - HTTP/1.1 keep-alive 连接池按 authority 分组并有上限；
  - HTTP/2 连接由独立 driver 多路复用；连接数达到 `max_connections_per_host` 上限时按**加权负载**选连接（活跃流 + 在途请求体字节 + 封顶的 EWMA 服务时间）；
  - 重定向跟随（301/302/303 自动转 GET）、超时、`User-Agent` 等配置项。
- **服务器**（`courierust_server`）：默认是**事件驱动调度器**——accept 线程只负责 accept，事件循环把连接按前几个字节分类（TLS / h2 / h1），把空闲的明文 HTTP 连接挂在就绪轮询器（Winsock `select` / POSIX `poll`）上，就绪的连接按批交给 event worker。TLS 与 HTTP/2 连接走阻塞工作窃取池。`event_driven: false` 可恢复旧的「每连接一池任务」模型，供对比与调试。
- **WebSocket**（`courierust_ws` + 服务端/客户端接入）：RFC 6455 组帧、掩码、UTF-8 校验、握手、分片重组、关闭握手，以及 RFC 7692 `permessage-deflate` —— 全部从头实现。服务端在 handler 钩子里把一条活着的 HTTP/1.1 连接升级（`Handler::websocket` → `WsService` + `WsConfig`：Origin 策略、子协议、帧/消息/分片上限、有界发送队列、Ping/Pong 保活），并且**两条驱动路径都支持升级**——事件 reactor 里一个空闲 WebSocket 只占一个 poller 槽位，不占线程。客户端是 `courierust_client::ws::WebSocket`，`ws://` 与 `wss://`（复用本 crate 自带的 TLS 栈）。引擎细节、部署配方与诚实的基准行：[`src/courierust_ws/README_CN.md`](https://github.com/blueokanna/Courierust/blob/main/src/courierust_ws/README_CN.md) 与 [`benches/WS_BENCHMARK.md`](https://github.com/blueokanna/Courierust/blob/main/benches/WS_BENCHMARK.md)。
- **gRPC**（`courierust_grpc`）：HTTP/2 + 长度前缀消息帧 + `grpc-status` / `grpc-message` 处理，两端都支持 unary、服务端流、客户端流与双向流。`gzip` 消息压缩从头实现（RFC 1951/1952：可解压任意标准生产者的 DEFLATE，定长 Huffman LZ77 压缩），并按 gRPC A6 协商。服务端执行 `grpc-timeout` deadline，支持 metadata 与拦截器，`dns:///` 目标可轮询，`grpc.health.v1.Health` 同时提供 `Check` 与 `Watch`。protobuf 刻意留给你（实现 `EncodeMessage` / `DecodeMessage`，或直接用原始字节 API）。
- **流式响应**（`courierust_body`）：channel 背靠背的 `Body::Channel`，服务器可跨线程推送响应体块。

## 多核与调度：真正花心思的地方

纯 `no_std` 协议核心很多人写过，真正难的是让它在多核上有真实收益。

### WUCS —— Weighted-Urgency Calendar Scheduler（RFC 9218）

RFC 9218 用 8 个 urgency 级别替代了旧版依赖树。我们把它实现为 8 个 bucket 的日历式调度器：

- 每个 bucket 是一个 **DRR（Deficit Round Robin）** 类别，配额按字节累计，高 urgency 再忙也饿不死低 urgency（RFC 9218 §10 明确要求防饥饿）；
- bucket 内 **incremental** 流轮流调度（带宽随数据到达共享），**非 incremental** 流按流 ID FIFO——与 RFC 建议的升序一致；
- 每帧选择是 **O(1)**：固定 8 桶扫描，不做任何排序或堆操作，这在热连接上每帧都付得起。

`Priority { urgency, incremental }` 可以解析自 `Priority` 头 / `PRIORITY_UPDATE` 帧，也可以通过 `Client::execute_priority` 直接指定。

### BCR —— Batched Credit Reflow 流控

传统实现每收一帧就回一个 `WINDOW_UPDATE`，控制帧开销占比可观。BCR 把已收数据批量累积，攒够一批再回一次信用，控制帧数量降一个量级。

### 连接池所有权与调度

每条客户端连接拥有自己的 codec 缓冲区；HTTP/2 连接还拥有一个串行化 wire 访问并复用 stream 的 driver。连接池按 authority 与 `max_connections_per_host` 记账，这并不等于「一条 HTTP/2 连接会随调用线程线性扩展」。给部署选连接数之前，请先看并发基准与完整延迟尾部。

### 事件调度器是 self-pipe，而不是 sleep-and-scan 循环

默认服务端路径是 accept 线程 + 事件循环线程 + 若干 event worker。陷阱在于：事件循环会阻塞在 `select`/`poll` 上，而*控制消息*（新连接、worker 刚服务完需要重新注册的连接）走 mpsc 通道。如果事件循环只在下一次 poll tick 才看到它们，每个 keep-alive 往返就要多付一整个 poll 超时（这就是当初那个 ~5 ms 的 P99 尖峰）。修法是一条 **self-pipe**：一对回环 socket，读端注册进 poller，于是 accept 线程和任何 worker 都能在消息入队的*那一刻*用一个字节打断阻塞的 poll。socket 就绪（客户端发数据）本来就会立刻唤醒 poll；有了 self-pipe，*消息*唤醒也是即时的，poll 超时只在完全没有事情发生时限定等待长度——它不在请求延迟路径上。就绪连接按**批**派发给 worker（每 16 个 id 一条通道消息），Windows 上 `select` 分批后每个后续批次都用零超时，因此第 k 批里就绪的 socket 不会被第 0..k-1 批的超时拖累。

未收完整的请求挂在 poller 上，不占用工作线程。空闲超过 `idle_timeout` 的连接会被回收。每个 TCP 监听器在入队前执行 `max_connections` 限制，转交给 TLS、HTTP/2、WebSocket 或隧道后仍保留名额。

等待集合的诚实性是构造保证的：连接结束时 worker 把 socket 句柄交给事件循环，事件循环**先注销描述符再关闭它**，所以等待集合里永远不会出现已关闭的 socket（Winsock 的 `select` 会因一个坏描述符让整个等待集合失败，而 POSIX `poll` 只为该项报错）。万一等待仍然失败，事件循环会按连接注册表重建等待集合并退避，而不是空转——自愈次数计入 `Stats::event_wait_errors`，健康运行恒为 0（详见 [`src/courierust_server/README_CN.md`](https://github.com/blueokanna/Courierust/blob/main/src/courierust_server/README_CN.md)）。

每请求**分段计时**内置在事件路径里：`COURIERUST_H1_TRACE=1` 输出 `H1SEG|...` 行，把一个请求拆成 accept→注册、注册→首次拾取、keep-alive 的 reactor 往返、worker→首字节读取、解析、handler、构建、写出。环回上占主导的是 reactor 往返与 socket 写出——解析器与 handler 都是个位微秒，这就是「时间花在解析器还是花在交接上」的实测答案。详见 `courierust_server` README。

## 安全加固

这个仓库把解析器当作攻击面来对待。除了到处都有的大小上限（头/行/正文），几个值得特别指出的防御：

- **HTTP/1 响应边界。** 客户端执行 `max_header_list` 限制，最终响应前最多接受 32 个信息响应，并拒绝非预期的协议升级。存在未读 HTTP 或 TLS 数据的连接不会进入连接池。一旦收到任何响应字节，后续失败就不能触发失效连接重试。
- **TLS 截断与失败状态。** TLS 1.2 和 1.3 只有收到经过认证的 `close_notify` 才会报告正常 EOF。缺少该告警的传输层关闭返回 `UnexpectedEof`，因此依靠连接关闭定界的 HTTPS 正文不会把截断数据作为成功结果返回。致命记录错误会禁止后续读写；读超时则保留部分记录，允许下次读取继续。
- **请求走私（CWE-444）。** 值不一致的重复 `Content-Length` 直接拒绝；`Transfer-Encoding` 按码字列表解析，`chunked` 必须是最后一个且只出现一次（`Transfer-Encoding: notchunked`、`chunked, gzip`、空码字全部拒绝）；请求行必须恰好三个 token。关键在于**阻塞式解析器与事件驱动增量解析器共享同一套 chunk-size 解析与分帧规则**——两条路径对同一个请求的含义产生分歧，正是代理后面发生走私的根源，所以这里只有一个权威。
- **TLS 记录层。** 密文长度边界、padding 校验、内层 content-type 检查、按方向独立序号（被篡改的记录以 `bad_record_mac` 失败）。TLS 1.2 沿用同一套 AEAD 纪律：只实现 AEAD 套件（RFC 5246 §6.2.3.3 的 AAD 构造；CBC/HMAC、RC4、静态 RSA 从不提供），Finished 的 `verify_data` 在两个版本上都用常量时间比较。解密后的握手缓冲区按协议上限封顶在 16 MiB，对端连发握手记录也无法无限增长内存。握手在两个方向都跑在专用的 `handshake_timeout`（默认 10 s）下，因此连接后卡在握手中的对端会释放 worker/调用方，而不是占满整个读超时。
- **TLS 信任。** 证书链校验（有效期、名称链、签名、CA/key-usage、信任锚）、RFC 6125 主机名匹配（含 IP SAN 与单通配符）、EKU 强制（叶子证书带 EKU 扩展时必须允许 `serverAuth`）。`verify: false` 仅为测试与确无锚点的对端存在，且仍会校验 `CertificateVerify` + `Finished`——握手在密码学上依然成立。
- **HTTP/2。** HPACK 炸弹（整数溢出、头列表上限、动态表大小、Huffman EOS/padding）全部拒绝；流控窗口按帧在流与连接两级检查（溢出即 `FLOW_CONTROL_ERROR`）；无正文消息上的 DATA、流结束时的 `content-length` 不一致、空闲流上的 RST 都是流/连接错误；`SETTINGS_TIMEOUT` 与 keepalive 死对端检测会关闭静默的对端。
- **WebSocket。** 掩码方向双向强制（服务端拒绝未掩码的客户端帧，客户端拒绝被掩码的服务端帧，§5.1）；默认 `OriginPolicy::SameOrigin`，其他站点的页面无法带着会话 Cookie 打开已认证的 socket；`X-Forwarded-For` / `X-Forwarded-Proto` 只在来自 `trusted_proxies` 网段时才被采信，客户端无法伪造自己的地址或声称走了 TLS；握手只接受恰好一个规范长度的 `Sec-WebSocket-Key`、`Version: 13`、按 token 列表匹配的 `Connection: Upgrade`，RSV 位需协商后才允许，长度编码必须最短；所有上限（`max_frame` / `max_message` / `max_fragments` / `max_send_queue`）都以 RFC 规定的错误码（1009/1007/1002）失败而不是先缓冲，解压炸弹同样得到 1009 而不是 OOM。掩码密钥来自平台熵播种的 ChaCha20 流——每帧一个，不是计数器。
- **重定向从不跨 origin 转发 `Authorization` / `Cookie`**（RFC 9110 §15.4）。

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

指定 HTTP/2（h2c 前导知识）与优先级：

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
    // Server side: implement `Service`, or just pass a closure.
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

    // Client side
    let client = GrpcClient::new("http://127.0.0.1:50051")?;
    let reply = client.call("helloworld.Greeter/SayHello", Bytes::from("world"))?;
    println!("{}", String::from_utf8_lossy(&reply));
    Ok(())
}
```

### WebSocket

```rust,no_run
use courierust::courierust_client::ClientConfig;
use courierust::courierust_client::ws::WebSocket;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // ws:// or wss:// — the TLS leg is the crate's own stack.
    let mut ws = WebSocket::connect("wss://example.com/ws", &ClientConfig::default())?;
    ws.send_text("hello")?;
    println!("{:?}", ws.read_message()?); // Event::Text("hello")
    ws.close(1000, "done")?;
    Ok(())
}
```

服务端是在 handler 钩子里把一条活着的 HTTP/1.1 连接升级：`Handler::websocket` 对自己负责的路由返回 `WsUpgradeReply::Accept(service)`，其余返回 `WsUpgradeReply::Pass`，于是明文 HTTP 与 WebSocket 共用同一端口、同一个 handler。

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
        else { WsUpgradeReply::Pass }   // the HTTP handler answers 404
    }
}

fn main() {
    // `App` is what you hand to `Server::serve`.
    let _app = App;
}
```

`cargo run --example ws_echo` 会在一个进程里同时跑服务端与客户端（升级、文本/二进制往返、同一连接上的服务端主动推送、子协议协商、干净关闭）；`cargo run --example ws_client` 则用生产级配置（子协议、Origin、压缩偏好、读超时）连任意 `ws://` / `wss://` 端点。

## HTTPS（内置 TLS 1.2 + TLS 1.3）

自 0.1 起，本 crate 自带一套零依赖、从零实现的 TLS 栈——**TLS 1.3（RFC 8446）与 TLS 1.2（RFC 5246 / RFC 8422）**——因此 `https://` 成为同一套客户端/服务端的一等公民能力：

```rust,no_run
use courierust::courierust_client::{Client, ClientConfig, TlsSettings as ClientTls};
use courierust::courierust_server::{Server, ServerConfig, TlsSettings as ServerTls};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Server: serve HTTPS from your certificate chain + private key.
    // `from_pem_file` parses the chain and the key (PKCS#8, PKCS#1 or SEC1)
    // and proves they belong together — a mismatched pair fails here, at
    // startup, not on every handshake. Use `Identity::from_pem(cert, key)`
    // or `Identity::from_der(chain, key)` when the pair comes from memory.
    let server_cfg = ServerConfig {
        http2: true, // h2 + HTTP/1.1 over TLS (ALPN)
        tls: Some(ServerTls::from_pem_file("cert.pem", "key.pem")
            .map_err(|e| e.to_string())?),
        ..Default::default()
    };

    // Client: trust your roots and enable TLS.
    let mut roots = courierust::courierust_tls::RootStore::new();
    roots.add_pem_file("ca.pem").map_err(|e| e.to_string())?; // or add_der / add_pem
    let client = Client::with_config(ClientConfig {
        tls: Some(ClientTls {
            roots,
            verify: true,
            alpn: vec![b"h2".to_vec(), b"http/1.1".to_vec()],
            now: 1_700_000_000, // certificate validity checks use this
            ..Default::default()
        }),
        ..Default::default()
    });
    let resp = client.get("https://example.com/")?;
    println!("status={}", resp.status);

    // The same config is what a server binds with.
    let _server = Server::bind_with_config("127.0.0.1:8443", server_cfg)?;
    Ok(())
}
```

支持的 TLS 配置：

- **TLS 1.3（RFC 8446）：** `TLS_CHACHA20_POLY1305_SHA256`、
  `TLS_AES_128_GCM_SHA256`、`TLS_AES_256_GCM_SHA384`；X25519 密钥交换。
- **TLS 1.2（RFC 5246 / RFC 8422）：** 仅 AEAD 的 ECDHE 套件——
  `ECDHE-ECDSA-AES128-GCM-SHA256`、`ECDHE-ECDSA-AES256-GCM-SHA384`、
  `ECDHE-ECDSA-CHACHA20-POLY1305-SHA256` 以及对应的三个 `ECDHE-RSA-*`（
  secp256r1 ECDHE）。CBC/HMAC、静态 RSA 与 RC4 套件永不提供——记录层只
  实现 AEAD。RFC 5746 `renegotiation_info` 指示器会发送并回显；X25519
  只在同时提供 TLS 1.3 时声明（纯 TLS 1.2 的 ClientHello 只声明
  secp256r1，TLS 1.2 服务器永远不会选出客户端无法完成的群）。

两个版本共享同一套身份、证书链校验与信任模型：RSA-PSS /
RSA-PKCS#1 v1.5 / ECDSA P-256 / P-384 / Ed25519 证书签名；完整的 X.509
链校验（有效期、名称链、签名验证、basic-constraints / key-usage、RFC
6125 主机名校验含 IP SAN 与 CVE-2025-61727 排除子树通配符规则、可插拔
根证书库）。

**版本窗口完全可配置。** 客户端与服务端的 `TlsSettings::min_version` /
`max_version`（默认 `Tls12..=Tls13`）控制提供与协商的范围。两端都钉到
`Tls13` 即恢复纯 TLS 1.3 策略。支持 TLS 1.3 的服务端协商 TLS 1.2 时，
必须在 ServerHello.random 中写入 RFC 8446 §4.1.3 降级标记；仅支持 TLS 1.2
的服务端不写入该标记。提供 TLS 1.3 的客户端会拒绝两种降级标记，但在版本
策略允许、证书验证通过时接受正常的 TLS 1.2 服务端。纯 TLS 1.3 客户端会
拒绝 TLS 1.2 ServerHello。
从不提供 0-RTT / early data；TLS 1.3 会话恢复走标准 1-RTT PSK
路径（服务端签发 session ticket，`psk_dhe_ke`）。QUIC 必须协商 ALPN `h3`；HTTPS
的 ALPN 必须是 `h2` 或 `http/1.1`。
`cargo run --example https` 可跑一个自签名证书的端到端示例；`cargo run --example h3` 是 HTTP/3（QUIC v1 + TLS 1.3）端到端示例（冷连接 vs 池化复用、大响应流控、并发多路复用、证书拒绝）；`cargo run --example grpc_streaming` 演示 gRPC 服务端流/客户端流/双向流、deadline、gzip 压缩协商与元数据/拦截器；`cargo run --example ws_echo` / `cargo run --example ws_client` 则是 WebSocket 的服务端+客户端组合与生产级客户端配置。

## 指纹：让连接「看起来像」 Chrome

TLS 握手参数完全由你掌控（包括内置 TLS 层）：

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

协议核心不依赖 `std`。在你的 `Cargo.toml` 里：

```toml
[dependencies]
courierust = { version = "1.1", default-features = false }
```

`--no-default-features` 构建只编译协议核心，可用于嵌入式 / 内核态。网络层需要 `std` feature（默认开启）。

协议核心也支持缺少原子读改写操作的目标，包括 `thumbv6m-none-eabi`。原子操作不可用时，共享字节缓冲区和 WebSocket 关闭标志使用 `Rc`、`Cell`，这些值不能跨线程传递；支持原子操作的目标继续使用线程安全的共享实现。最终程序仍需提供分配器。

`no_std` WebSocket 客户端应通过 `FrameWriter::with_mask_generator` 接入平台的密码学随机源，回调可以持有自身状态。每帧请求一个新掩码，回调失败时停止发送，不降级为可预测掩码。`MaskSource::Fixed` 仅用于测试与模糊测试；`std` 随机掩码路径在初始系统熵不可用时也会返回错误。

CI 检查这两个裸机目标，在关闭默认特性的情况下运行协议核心测试，并继续验证 Rust 1.78 兼容性：

```bash
cargo check --locked --no-default-features --target thumbv6m-none-eabi
cargo check --locked --no-default-features --target x86_64-unknown-none
cargo test --locked --no-default-features --lib
```


## 设计限制

这个仓库刻意不做的，以及你接手前应该知道的：

- **HTTP/3 / QUIC 已有零依赖的内置路径，但协议边界必须如实理解**。`courierust_h3` 通过 std UDP reactor 运行 HTTP/3 请求/响应，包含 QUIC v1 包保护、内置 TLS 1.3、ALPN `h3`、有界 CRYPTO/stream 重组、Retry 完整性校验与 token 绑定的地址验证、Version Negotiation、验证前 3x anti-amplification、ACK range、使用新包号的重传、RTT/RTO 采样、有界拥塞窗口、控制/QPACK 流、trailer 与 GOAWAY 校验。它还不是完整的互联网级 QUIC 实现的含义是：0-RTT 与独立互操作仍开放，但传输长尾已实现并有测试覆盖：完整 PTO/时间阈值丢包恢复、动态本地 `MAX_DATA`/`MAX_STREAM_DATA`/`MAX_STREAMS` credit 更新、连接迁移与路径验证（PATH_CHALLENGE/RESPONSE）、stateless reset（生成与校验）、带单次保护的双向自动 key update、QPACK blocked-stream acknowledgement（解码器流上的 Section Acknowledgment / Stream Cancellation / Insert Count Increment）。刻意不做：0-RTT / early data（不承担重放防护的复杂度），以及独立实现互操作（quinn+h3 握手互操作缺口在基准套件里如实上报而非造假）。这两项是宣称对外普遍互通前的剩余事项。
- **TLS 无 0-RTT；双向 mTLS 仅限 TLS 1.3 over TCP**。TLS 1.3 会话恢复已在 TLS 层实现（服务端签发 session ticket、1-RTT PSK `psk_dhe_ke`、按主机名分键的客户端会话缓存），池化客户端按 authority 缓存 connector，一条连接上拿到的 ticket 会在下一条连接上提供（基准行仍报告 `session_resumption=n/a`，那是基准的问题，不是实现的问题）。0-RTT / early data 从不提供。TLS 1.2 session id 会携带但从不用于恢复。客户端认证**已实现**，限 TLS 1.3 over TCP：服务端 `ClientAuth::required`/`optional`，客户端 `TlsSettings::identity`，证书链按 client-auth 信任根 + 有效期 + `clientAuth` EKU 校验，由 `CertificateVerify` 证明持有私钥；要求认证而客户端拒绝时发送 `certificate_required`——拒绝是线上的告警，而不是默默关闭套接字。与 TLS 1.2 的组合（握手建立时）和与 HTTP/3 的组合（启动时）都会被拒绝而非半服务；握手后认证超出范围。两个方向都有单元测试，并有经公共 `TlsSettings`/`client_auth` 接口的集成测试。
- **事件驱动服务器全平台默认开启，只处理 HTTP/1.1**。`ServerConfig::event_driven`（默认 `true`）把空闲明文 HTTP 连接挂在轮询器上（Winsock `select` / POSIX `poll`），少量 worker 即可服务大量 idle keep-alive / SSE / 长轮询连接；TLS 与 HTTP/2 连接仍走阻塞池模型（由 `handshake_timeout`、`h2_idle_timeout` 与 worker 数共同约束）。设为 `false` 恢复旧的**每连接一池任务**模型；该路径已不建议用于生产——空闲/慢连接群会耗尽池——仅作对比与调试，默认事件路径用 `max_connections`（连接上限）与 `idle_timeout` 约束资源。
- **请求体流式上传目前只在 HTTP/2 下可靠**（h2 天然分帧）。HTTP/1.1 的请求体要么一次性给全（`Body::Bytes`），要么你自己拼 chunked。
- **gRPC 包含 protobuf codec 和代码生成，但不提供 reflection 服务**。自定义消息可以实现公开 codec trait。服务端目前缓冲完整请求体，内部消息通道无界；有限的客户端流/双向流不等于具备有界背压的交互式端到端流。
- **长时间阻塞的同步 handler 会占住一个 worker**（事件驱动与否都一样）——任何同步服务器的通病；流式场景用 channel 响应体。worker 占用**按连接而非按流**：一条连接上的任意空闲流只占同一个 worker，慢流不阻塞同连接其他流——两者均有集成测试覆盖。
- **WebSocket 只实现 RFC 6455 与 RFC 7692。** 未实现 RFC 8441（WebSocket over HTTP/2）：`ws://`/`wss://` 客户端在 ALPN 中**只**提供 `http/1.1`（即使 `ClientConfig::http2 = true`），并在读到任何一帧之前拒绝落在 h2 上的连接；而在已建立的 h2 连接上尝试 WebSocket 会被服务端按畸形消息处理——**流级错误 `PROTOCOL_ERROR`**（RFC 9113 §8.1.1），RFC 8441 扩展 CONNECT（`:protocol = websocket`，即 RFC 8441 §3 定义的拒绝）与 HTTP/1.1 式的 `Upgrade`/`Connection` 字段（§8.2.2）两种形式都如此——因此连接与其它流保持可用。绝不会发生的是：对一个不可能成为 WebSocket 的请求回 `200`，或建立一条看似成功却不承载任何帧的连接。事件驱动驱动中服务回调运行在 reactor 工作线程上，因此在 `on_message` 里做批量推送会阻塞 reactor，最终触发有界发送队列；扇出的正确路径是其他线程使用 `WsConn::sender()`。本 crate 两端之间传输 256 KiB 消息比 tungstenite 的组合慢（原因定位与 Windows socket deadline 的发现见 [`benches/WS_BENCHMARK.md`](https://github.com/blueokanna/Courierust/blob/main/benches/WS_BENCHMARK.md)）——小消息与中等消息为持平或领先。
- **HTTPS 是一等公民**：客户端与服务端内置从零实现的 TLS 1.2 + TLS 1.3；`https://` 需要自备根证书库（无内置 CA）。**ALPN 强制一致**：配置 h2 的客户端连到协商出 `http/1.1` 的服务器，或对方**完全未协商 ALPN**（RFC 9113 §3.3 要求 TLS 上必须用 ALPN `h2`），都会得到明确错误而非静默协议错乱。
- 客户端重定向、keep-alive 复用等策略以「正确」为先，未做激进调优。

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

`benches/` 是一个自包含基准套件（不依赖 criterion），每个用例都输出吞吐与完整延迟尾部分布——**P50 / P75 / P90 / P95 / P99**：

- HTTP/1.1 keep-alive，顺序与多 worker 并行；
- HTTP/2 多 worker 多路复用；
- HTTPS（TLS 1.2/1.3 + h2）经本仓库自带 TLS 栈的端到端；
- WebSocket（`--bench ws`）：编解码（编码/掩码/解码/UTF-8）、回显往返与单向推送，与 `tungstenite 0.30`、`tokio-tungstenite 0.30` 在同一进程内对比 —— 代码、方法论与诚实行都写在 [`benches/WS_BENCHMARK.md`](https://github.com/blueokanna/Courierust/blob/main/benches/WS_BENCHMARK.md)；
- 复杂度（`--bench complexity`）：**时间与空间复杂度**——每操作的耗时与分配量随规模拟合（`cost = a + b·n`，并以相邻规模对的指数中位数命名量级、同时给出最差的一对；每个测量点取三次重复的最小值），以及一条空闲连接在事件驱动、阻塞与 hyper/tokio 三种服务端形态下的内存代价；有公平对端的地方都与 `tungstenite` / `reqwest`+hyper 对比 —— 方法、一次实测与每条热路径的算法量级见 [`benches/COMPLEXITY.md`](https://github.com/blueokanna/Courierust/blob/main/benches/COMPLEXITY.md)；
- RFC 9218 优先级调度；
- 并发模型对比（空闲连接群 vs worker 池）与慢发送者群基准。

Workflow 还记录跨机 endpoint（含 TLS 与进程内限速场景）、reactor/连接/流证据（`STATS` 行）、TLS 验证证据（`TLSVERIFY` 行：`cert_verified` / `hostname_verified` / `negotiated_alpn` / `session_resumption`）和 `cargo-fuzz` parser 运行结果。生成的 `Github_Action_Benchmark.md` 会在 main 分支 push 后提交到仓库本身，不只存在于 Actions 摘要或 artifact 中。h2c 大 body 行（对同一 hyper h2 服务端的 1 MiB POST）受服务端 64 KiB 初始流控窗口（WINDOW_UPDATE 往返）限速，**不能用于比例论断**——即便换成 **async** reqwest 客户端，固定等待仍然存在，因此早前“blocking 客户端 harness 配置异常”的说法不成立。h2c 结果只适用于对应连接策略和负载，不能据此宣称全面领先。

**连接池语义两个客户端不同，不可混为一谈：** Courierust 的 `max_connections_per_host` 限制的是每个 authority 的*存活*连接数；reqwest 的 `pool_max_idle_per_host` 限制的是*空闲池化*连接数。两者设为相同的 N 只在顺序负载下等价——并发时 reqwest 可能建立超过 N 条存活连接。

**worker 数建议（由 `STATS` 行实测支持）：** HTTP/2 多路复用把所有流都放在一条连接、由一个 driver 线程串行处理。`max_connections_per_host = 1` 时吞吐在 4–8 worker 后随 worker 数**回退**：32 个 worker 争抢共享池锁与单一 driver 命令通道的速度超过 driver 的消化速度。`STATS` 行显示 `h2_connections=1` 且 `workers` 个并发流——这就是串行化点。每条 h2 连接建议 4–8 个客户端 worker，再往上应加连接而不是加 worker。当 per-authority 连接 cap 逼你选择时，池按**加权负载**选连接——活跃流数加在途请求体字节（64 KiB 单位）加封顶的 EWMA 服务时间项——一条拖着 1 MiB 上传的连接不再被当成只拖着一个 header-only RPC 来选（见 `courierust_client` README）。

**HTTP/3 延迟长尾（实测，`benches/src/h3.rs`）：** reactor 是 poller 驱动的事件循环，poll timeout 是*绝对协议 deadline* 而非固定节拍，ACK 路径是交互式的——每个 burst 的第一个包立即回 ACK，其余包合并进同一个 ACK。这很关键，因为固定 poll tick 曾经门控每个 cwnd-limited round：每个 ACK 都被压在 `ack_delay()` *再加*下一次 poll 唤醒后面，环回上 64 KiB 流每轮约 5 ms。改成即时 ACK + deadline 折叠后，`h3_sequential` 是 p50 ~115 µs / max ~0.2 ms，`h3_parallel`×4 是 p50 ~180 µs / p99 ~0.35 ms，64 KiB 上传 p50 ~1.15 ms，64 KiB 下载 p99 ~0.74 ms（cwnd 长起来后单 burst 完成）。`Stats` 里的 `h3_ack_deferred` / `h3_credit_stalls` 可以证明到底是批次窗口还是拥塞窗口在给一条流限速。这些是单台 runner 的 loopback 数字——对比请在相同 runner 上进行，就像 `network` bench 跨主机做的那样。

```bash
cargo bench --manifest-path benches/Cargo.toml --bench throughput
cargo bench --manifest-path benches/Cargo.toml --bench concurrency
cargo bench --manifest-path benches/Cargo.toml --bench ws
cargo bench --manifest-path benches/Cargo.toml --bench complexity
cargo bench --manifest-path benches/Cargo.toml --bench interop
cargo bench --manifest-path benches/Cargo.toml --bench network
cargo fuzz run --fuzz-dir fuzz h2_frame -- -max_total_time=20
```

每条 `RESULT|...` 都带 `p50_us` … `p99_us`，报告脚本（`scripts/generate_benchmark_report.sh`）可生成分位表。这些是 loopback 测量；WAN / TLS / 真实 handler 的数字取决于你的部署——这正是套件要报完整尾部而非单一均值的原因。

## 互操作证据

`benches` 工作区还附带一套专门的**互操作验证**（`cargo bench --manifest-path benches/Cargo.toml --bench interop`）：在真实 socket 上让 Courierust 与主流 Rust HTTP 栈互通并断言语义正确（而非只测性能）：

- Courierust h1/h2c **客户端** → hyper h1/h2 **服务端**：路径回显、POST 回显、keep-alive 复用、h2 多路复用（并发不同路径不得串线）；
- hyper-util h1/h2c **客户端** → Courierust **服务端**，以及 reqwest（blocking，h1 与 h2c prior knowledge）→ Courierust **服务端**；
- 对真实 hyper 服务端的 1 MiB 请求/响应往返（双向流控窗口补充）与慢读 sanity 检查；
- **HTTP/3 自互操作**（H3 客户端与服务器均为本 crate 实现；独立 Quinn/h3 对照另行运行）：GET/POST 往返、池化连接复用、双向 256 KiB 请求/响应流控、单条 QUIC 连接上的并发流多路复用——作为 H3 路径的环回回归门（同样接入 `benchmark.yml`）。

该套件在每个 PR 的 CI（`benchmark.yml`）中运行，真实互操作回归会让流水线失败。主流 crate 仅是 bench 工作区的 dev 依赖；`courierust` 库本身保持零依赖。

`compare` bench 还跑一个 **HTTP/3 对比**，对端是业界标准的 **quinn + h3 crate**：两个客户端都复用同一条池化 QUIC 连接、面向同一个 Courierust H3 服务端，测量热路径每请求延迟（1 KiB / 64 KiB）。quinn 行只在独立的 quinn/rustls QUIC/TLS 握手真正与 Courierust 服务端完成时才报告——完成时两行都带实测 p50/p99；不能完成时（真实的跨实现互操作缺口）quinn 行如实报告 `not_available` 并附失败原因，绝不造假。应比较同一次运行的实测值，不将某台机器的时延当成固定基准。

自互操作只能证明 Courierust 的 TLS 与*自己*一致。为了对照独立实现验证 TLS 层，另一个工作流（`tls-interop.yml`，脚本 `scripts/tls_interop.sh`）用一次性 CA 签发的证书驱动 **OpenSSL `s_server`**（Courierust 客户端 → OpenSSL）、**`curl` / `openssl s_client`**（独立栈 → Courierust 服务端，h1 + h2 ALPN）、**带 HTTP/2 的 nginx**（Courierust h2 客户端 → nginx）以及 **rustls + hyper 对端**（`benches/src/tls_peer.rs`，h1 双向）。rustls 行里的 TLS 版本与 ALPN 取自对端自己打印的协商结果——绝不会出现「握手没选的版本被写进行里」。

环回数字永远说明不了线缆代价。`cross-machine.yml` 在两台**不同物理机上的自托管 runner**（标签 `courierust-server` / `courierust-client`）上运行同一个 `network` bench 二进制，并把得到的 `NETWORK|...` 行与同一二进制的环回基线对比——两次运行之间的 rps/p99 差距就是网络路径，而不是协议栈。

完整的 [协议对照说明](https://github.com/blueokanna/Courierust/blob/main/benches/README.md) 记录 H1/H2/H3、rustls TLS、tonic gRPC 和 tungstenite WebSocket 的矩阵、配置、复现命令及覆盖边界。

## 测试

下面的数量按测试二进制区分，可与一次实际运行一一对应：

- **单元测试**（`cargo test --lib`）：覆盖 HPACK 全部 RFC 向量（C.2/C.3/C.4/C.5/C.6）、Huffman 编解码（含解码输出上限）、帧编解码、状态机、流控、WUCS 调度、JA3/JA4 公开记录比对、指纹解析、TLS 1.3 握手与 RFC 8448 密钥调度、TLS 1.2 握手（ECDHE-RSA/ECDSA AEAD 套件、PRF、RFC 5746 重协商回显、Ed25519 ServerKeyExchange 签名/验证）、X25519/Ed25519/ECDSA/RSA 原语、DEFLATE/gzip 编解码（往返、CRC-32 向量、损坏拒绝、输出上限、与 Python zlib 输出交叉验证，以及覆盖距离码 22-29 的远距离向量）、**WebSocket 引擎**（掩码相位表、最短长度编码、控制帧规则、增量 UTF-8 校验、握手解析、共享关闭标志、RFC 7692 协商）、轮询器 self-pipe（唤醒描述符）语义与「已关闭描述符」契约、h2 池的加权负载记账、`application/x-www-form-urlencoded` 编解码（WHATWG 透传集、`+`/`%XX` 往返、拒绝畸形转义与非 UTF-8）、h1/h2/h3 共用的字段值字符类，以及按 RFC 8446 §4.6.1 逐字段走线的 `NewSessionTicket` 线格式（空的扩展向量仍然是向量）与「武装的读截止时间在每个平台都表现为 `Timeout`」这条契约，PEM 读取器（护甲规则、三种私钥容器）、`Identity` 加载（PEM/DER 校验、私钥与证书不匹配、`Debug` 只打印私钥长度而非字节）、同时带两种分帧时的拒绝判定（RFC 9112 §6.1 / CWE-444），以及按 RFC 3986 §5.4 参考向量核对的重定向解析。
- **集成测试**（`tests/integration.rs`）覆盖 TLS、排队中的 HTTP/2 和独立 `CONNECT` 隧道的连接上限、真实 TCP 环回上的 h1/h2/HTTPS 请求往返、keep-alive 复用、chunked、重定向、h2 并发多路复用、流式响应、大体积流控往返、gRPC unary/服务端流/客户端流/双向流与错误状态/trailers/deadline 执行、gzip 往返、`grpc.health.v1.Health` `Check` + `Watch`、RFC 7540 §3.2 `h2c` Upgrade、并发证明（慢流不阻塞同连接其他流；大量空闲流按连接而非按流占 worker；空闲连接羊群不阻塞新请求；事件调度器回收 slow-loris 并执行 `max_connections`；服务端流式响应按短节奏冲刷；单条 h2 连接并发突发不饥饿）、**请求构建**（`Client::request` 与快捷方法发全部动词、`query`/`form` 编码、basic/bearer 认证、客户端默认头与请求自身字段的优先级、跨源重定向不被带回默认凭据、h1 与 h2 上的每请求截止时间且连接仍可复用、含 CR/LF 的头值在 h1/h2 均被拒绝）、**h1 分帧回归**（`Content-Length: 0` 必须被应答而不是挂起；HEAD 响应到头部块就结束），以及 **TLS 策略/加固**（信任拒绝、过期证书、不可信签发链、自签名但显式信任、主机名不匹配、ALPN 一致、TLS 1.2 与 TLS 1.3 分别用 RSA / P-384 / Ed25519 身份的完整往返、纯 TLS 1.3 客户端拒绝 TLS 1.2 服务器——绝不静默降级——与 RFC 8446 降级哨兵、握手中断失败、畸形 TLS 输入存活、`verify:false`），以及 **PEM 身份加载**（用 `tests/certs/*.pem` 的 OpenSSL 夹具启动的服务端能真的服务请求；带中间证书的链加载为两张证书；取自另一张证书的私钥在加载时被拒绝），以及 **请求走私防护**（同时带两种分帧的请求被**两个驱动**同样以 `400` 回答，其后面流水线发送的字节绝不会被当作第二个请求解析）和相对 `Location` 按请求路径解析（RFC 3986 §5.2）。
- **HTTP/3 测试 14 个**（`tests/h3.rs` + `tests/h3_key_update.rs`）：QUIC v1 + TLS 1.3 真实 UDP 套接字、走公共 `Client`/`Server`：GET/POST 往返、池化连接复用、双向 256 KiB 请求/响应流控、并发多路复用、每请求 deadline 执行、HEAD 响应不等 handler 的流式 body、双向 key update，以及 H3 TLS 安全（不信任 / 过期 / 错误证书链 / 主机名不匹配证书均在握手阶段拒绝）。
- **HTTP/2 加固测试 39 个**（`tests/h2_hardening.rs`）：恶意帧输入（超长帧、畸形 SETTINGS/PING/WINDOW_UPDATE、填充越界的 PADDED HEADERS、流级零增量 `WINDOW_UPDATE` 必须停留在流级错误、空闲流上的 `WINDOW_UPDATE`、流控窗口溢出、HPACK 头表与 Huffman 炸弹、截断/EOS Huffman、伪头顺序、`content-length` 不一致、非法 `transfer-encoding`/`connection` 系头、含 NUL/CR/LF 的字段值报流错误而非连接错误、两端 `SETTINGS_MAX_CONCURRENT_STREAMS` 强制、`h2c` 存活检测：SETTINGS_TIMEOUT 与 keepalive 死对端检测）。
- **WebSocket 端到端测试 37 个**（`tests/ws.rs`）：真实服务端 + 真实客户端 + 真实 socket，覆盖升级握手（含 RFC 6455 accept-key 官方向量）、双向掩码、带交错控制帧的分片重组、`permessage-deflate` 协商与 RFC 7692 互操作、UTF-8 失败码、关闭握手的干净性、本 crate TLS 上的 `wss://`、其他线程推送、握手上携带客户端默认头、Origin / 子协议策略、帧/消息/队列上限，以及 reactor 回归（一条连接关闭后仍打开的连接必须继续被服务；健康 reactor 的等待自愈次数为 0）。
- **代理测试 6 个**（`tests/proxy.rs`）：客户端对上一个只用标准库写成的 HTTP 代理——被测实现只有客户端自身。`https://` 走 `CONNECT` 隧道且凭据对代理可见、对源站不可见；`http://` 使用绝对请求形式（含 `OPTIONS *` 以空路径绝对形式出行，RFC 9110 §9.3.7）；请求自带的 `Proxy-Authorization` 优先于配置凭据，且该跳上只会出现一个；被拒绝的 `CONNECT` 会带回代理的 `403`；`http3`/`h2c` + 代理在开套接字之前就被拒绝。
- **7 个 fuzz 目标**（`cargo-fuzz`，`fuzz/fuzz_targets`）：`h2_frame`、`hpack_block`、`h1_request`（两个服务端解析器共用的 request/header/chunked 路径）、`h2_connection`（用恶意帧流在两种角色下驱动完整 h2 状态机）、`ws_frame`、`ws_handshake` 与 `ws_session`。七个目标全部进 CI：`benchmark.yml` 的 PR 期冒烟给每个 20 秒墙钟，nightly 的 `fuzz-long.yml` 每个目标一个独立作业、30–120 分钟预算；卫星作业另外对全部目标做类型检查，三个 WebSocket 目标的断言在 `tests/ws.rs` 的确定性属性测试里有对应实现。
- **文档一致性测试 5 个**（`tests/readme_parity.rs`）：`README.md` 与 `README_CN.md` 必须包含完全相同的可复制代码块（逐字节）、同一张结构图，且只能使用绝对链接（crates.io/docs.rs 不提供相对目标的文件）；每个 `src/<模块>/README.md` / `README_CN.md` 对、以及每个 `wiki/en/*.md` / `wiki/zh/*.md` 对都必须包含相同的代码（注释可翻译）。
- **README / wiki doctest**：`README.md`、每个 `src/<模块>/README.md` 以及每个 `wiki/en/*.md` 页面里的所有 `rust` 代码块都由 `cargo test --doc` 编译，因此示例一旦失效会在 CI 失败，而不是让用户照抄到坏代码。

`benches/` 与 `fuzz/` 是各自独立的 workspace（自己的 lockfile 与 target 目录）——根目录的 `cargo test` / `cargo check --all-targets` **不会**覆盖它们，而 CI 两个都会构建（`cargo bench --manifest-path benches/Cargo.toml --locked --no-run`、`cargo check --manifest-path fuzz/Cargo.toml --locked --all-targets`）。它们依赖对标的第三方 crate，因此用固定版本的新工具链（1.98.0）而非 1.78 MSRV 构建。给公开结构体加字段时，必须把这两个工作区也编译一遍；编辑器任务 `ci: benches all targets (locked)` 与 `ci: fuzz all targets` 就是干这个的，两者都带 `--locked`，所以 lockfile 过期在本地就会失败，而不是拖到 CI。根 crate 同时是两个工作区的路径依赖，所以根 `Cargo.toml` 一升版本号，它们的 lockfile 立即失效：在同一次提交里用 `cargo update --manifest-path benches/Cargo.toml -p courierust`（`fuzz/Cargo.toml` 同理）重新生成。

```bash
cargo +1.78.0 test --locked --all-targets
cargo +1.78.0 test --locked --doc
cargo +1.78.0 clippy --locked --no-default-features --lib -- -D warnings
cargo +1.98.0 clippy --manifest-path benches/Cargo.toml --locked --all-targets -- -D warnings
cargo +1.98.0 check --manifest-path fuzz/Cargo.toml --locked --all-targets
```

发版时，三个锁文件必须与包版本号在同一次提交中更新。根锁文件保留 Cargo v3 格式，保证 Rust 1.78 可以读取；bench 和 fuzz 的独立锁文件可以使用 v4。CI 同时检查最低支持版本与 stable Clippy，构建统一使用 `--locked`，避免构建过程悄悄修复过期的锁文件。

```bash
cargo +1.78.0 generate-lockfile
cargo +1.98.0 update --manifest-path benches/Cargo.toml -p courierust
cargo +1.98.0 update --manifest-path fuzz/Cargo.toml -p courierust
cargo +1.78.0 metadata --locked --format-version 1
cargo +1.98.0 metadata --manifest-path benches/Cargo.toml --locked --format-version 1
cargo +1.98.0 metadata --manifest-path fuzz/Cargo.toml --locked --format-version 1
```

## 许可

**PolyForm Perimeter License 1.0.1**——见 [`LICENSE`](https://github.com/blueokanna/Courierust/blob/main/LICENSE)：正文是官方 [PolyForm Perimeter
1.0.1](https://polyformproject.org/licenses/perimeter/1.0.1)，末尾多出一段由许可人自己增加的附加条款。

实际含义：

- **可免费用于除「竞争产品」之外的任何目的。** 阅读、构建、修改、自托管、内嵌进公司内部或客户系统、教学使用、随非竞争软件分发：都允许。不允许的是向他人提供替代本软件功能或价值的产品——包括以服务接口形式提供，也包括移植到其它语言（见
  [Noncompete](https://polyformproject.org/licenses/perimeter/1.0.1/#noncompete) 与
  [Competition](https://polyformproject.org/licenses/perimeter/1.0.1/#competition)）。
- **不是 OSI 认可的开源许可**，而是 *source-available（源码可获取）* 许可：源码可以按上面的条款阅读和修改，而且你转发出去的副本，接收方也同时得到这份条款（见 *Notices*：分发时保留本文件）。
- **无担保、无责任**（在法律允许范围内），并且末尾那段附加条款把同样的限制延伸到「他人用本软件（或其改动/衍生作品）从事违法行为」的情形（见 `LICENSE` 末尾
  *Additional Term Adopted by the Licensor*）。


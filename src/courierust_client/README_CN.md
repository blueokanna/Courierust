# courierust_client

`Client` 提供同步 HTTP 请求和流式 HTTP/2 响应。克隆实例共享配置、连接池和 TLS 连接器缓存。跨请求复用客户端可以保留已建立的连接。

## 协议选择

| 配置 | 传输方式 | 每个目标主机和端口的连接上限 |
|---|---|---|
| 默认 | HTTP/1.1 使用 TCP，配置 TLS 后支持 HTTPS | 空闲连接数 |
| `http2 = true` | 明文 HTTP 直接发送 HTTP/2 前言，HTTPS 通过 ALPN 协商 `h2` | 可接收请求的连接数与正在建立的连接数之和 |
| `http2 = true`、`h2c_upgrade = true` | 明文请求通过 HTTP/1.1 Upgrade 升级 | 升级成功后进入明文 HTTP/2 连接池。升级被拒绝后，满足复用条件的连接进入 HTTP/1 连接池。 |
| `http3 = true` | HTTPS 使用 QUIC v1、TLS 1.3 和 ALPN `h3` | 可接收请求的连接数与正在建立的连接数之和 |

`max_connections_per_host` 默认为 4。设为零时关闭 HTTP/1 空闲连接缓存，每个多路复用连接池仍允许一条连接。明文与 TLS 连接分别入池。建连期间保留名额并释放池锁，建连成功或失败均会唤醒等待者。HTTP/3 需要 TLS 配置，优先级高于 HTTP/2，失败后不会自动回退到 TCP。

## HTTP/2 连接选择与背压

每个驱动线程管理一条连接。连接池统计已预留但尚未交给驱动的请求、等待流名额的请求和已打开的流，半关闭流也计入总数。收到对端 SETTINGS 前，可用流额度为零。选择连接时，先检查流额度，再优先选择空闲连接，最后按加权负载从低到高选择。全部候选连接均无可用流额度且池中仍有名额时，客户端才建立新连接。

加权负载由流计数、已知请求体大小和从派发到返回响应的耗时移动平均值组成。请求体每 64 KiB 计一个单位，不足 64 KiB 的部分向上取整，每个请求最多计 256 个单位。耗时取整毫秒数，最多计 10 个单位。流式上传不计大小权重。调用方收到响应头或错误时释放请求体权重，流名额保留到协议流关闭。

每个驱动的待分配流队列最多容纳 1,024 个请求。队列已满时，新到的等待请求收到 `REFUSED_STREAM`。`execute_priority` 与 `RequestBuilder::priority` 支持 RFC 9218 的紧急程度和增量传输设置。

驱动根据应用读取进度归还接收额度。单流窗口为 256 KiB，每条连接最多缓存 1 MiB 未读 DATA 载荷，已完成响应的未读数据也占用额度。提前释放未完成的响应体会请求取消该流。使用 `ChannelStream` 的接收方法和迭代器可保留消费跟踪。提取或显式借用原始 `mpsc::Receiver` 会关闭该流的跟踪。应用持有的数据和通道元数据需要另行限制。

## 超时

`connect_timeout` 与 `handshake_timeout` 分别控制 TCP 建连和 TLS 握手。`RequestBuilder::timeout` 为单个请求覆盖 `read_timeout`。每次重试或重定向独立计时。

- HTTP/1 使用套接字 I/O 超时。连续读取成功时，总时长可超过该间隔。连接回池前须恢复配置的超时值。每个响应头块受 `max_header_list` 限制，最终响应前最多允许 32 个信息响应。以连接关闭定界的 HTTPS 响应必须收到 TLS `close_notify`。
- HTTP/2 在驱动取出命令时开始首次计时，等待 SETTINGS 或流名额的时间计入该间隔。收到最终响应头或非空 DATA 帧后重新按完整间隔计时。h2c 升级后的第 1 条流也遵循此规则。`h2_streams_timed_out` 统计已打开后超时的流，分配流之前超时的请求不计入该指标。
- HTTP/3 在地址解析后确定绝对截止时间，覆盖调用线程收集请求体、等待连接或流名额、QUIC 握手及接收响应。请求和客户端均未设置超时时使用 60 秒。同一连接上的各个请求独立计时。

## 请求处理

- `Client::request` 支持请求头、`query`、`form`、`basic_auth`、`bearer_auth`、请求体和请求级选项。快捷方法使用相同的派发流程。`default_headers` 只在首跳合入，请求显式设置的字段优先。
- 303 将请求方法改为 GET，301 和 302 仅将 POST 改为 GET。若保持原方法跟随重定向需要重放请求体，客户端直接返回该响应。无请求体的后续请求移除分帧和内容类型字段。跨源重定向另行移除 `Authorization`、`Proxy-Authorization` 和 `Cookie`。重定向上限设为零时跳过请求头快照。
- `RetryPolicy` 默认关闭。`attempts` 包含首次尝试。符合条件的传输错误可触发有上限的指数退避重试。`Body::Bytes` 在各次尝试之间共享存储，流式请求体只发送一次。非幂等方法需要显式启用 `retry_non_idempotent`。此外，复用的 HTTP/1 连接在收到任何响应字节前失效时，幂等请求可换用新连接重试一次。
- 启用 `accept_encoding` 时，若调用方未提供该字段，客户端声明支持 `gzip, deflate`。已缓冲响应的受支持编码在 `max_body` 限制下解码。流式响应和不支持的编码保留原始载荷及编码信息。关闭该选项会同时停用自动声明和解码。
- `proxy` 接受 `http://`、`socks5://` 和 `socks5h://` 地址。HTTP 代理对明文 HTTP/1 使用绝对形式的请求目标，对 HTTPS 使用 CONNECT。`socks5` 在本地解析域名，`socks5h` 交由代理解析。HTTP 代理不支持 h2c。HTTP/3 拒绝代理配置。`no_proxy` 指定绕过代理的规则。
- `courierust_client::ws::WebSocket` 通过 `ws://` 或 `wss://` 执行 HTTP/1.1 Upgrade，支持子协议、Origin、压缩、读超时、文本与二进制消息、Ping 和关闭握手。

## 用法

```rust,no_run
use courierust::courierust_client::Client;

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let client = Client::new();
let resp = client.get("http://127.0.0.1:8080/")?;
println!("{}", String::from_utf8_lossy(&resp.body.collect()?));

let resp = client.post("http://127.0.0.1:8080/submit", "hello")?;
println!("status={}", resp.status);

let resp = client
    .request("http://127.0.0.1:8080/api/items", courierust::courierust_http::Method::POST)
    .query([("page", "2")])
    .header("accept", "application/json")
    .basic_auth("user", "secret")
    .timeout(std::time::Duration::from_secs(5))
    .body(r#"{"name":"widget"}"#)
    .send()?;
println!("{}", String::from_utf8_lossy(&resp.body.collect()?));
# Ok(())
# }
```

### HTTPS 信任锚

`Client::new()` 默认不配置 TLS。`Client::with_system_roots()` 加载系统信任库并启用 HTTP/2。自定义信任库可使用 `Client::with_tls_roots(roots)`，也可直接配置 `TlsSettings`。基于 TCP 的 TLS 1.3 可通过 `TlsSettings::identity` 配置客户端身份认证。

客户端只在新建 TCP 连接时查询 TLS 连接器，按主机和端口最多缓存 256 个连接器。超过上限的目标使用临时连接器。克隆 `RootStore` 时共享信任锚，写入时才复制。向副本添加根证书不会改变已有客户端的信任策略。

```rust,no_run
use courierust::courierust_client::Client;

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let client = Client::with_system_roots().map_err(|e| e.to_string())?;
let resp = client.get("https://example.com/")?;
println!("status={}", resp.status);
# Ok(())
# }
```

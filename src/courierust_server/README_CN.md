# courierust_server

`Server` 通过 TCP 提供 HTTP/1.1 和 HTTP/2 服务。启用 HTTP/3 后，服务器在相同端口号上通过 UDP 提供 QUIC 服务。两种传输方式共用同一个 `Handler`。实现 `handle_connected` 可以获取对端地址和 `secure` 标志，默认实现调用 `handle`。

## 绑定与关停

`Server::bind_with_config` 绑定配置所需的套接字。启用 HTTP/3 并指定端口 `0` 时，服务器先选择 UDP 端口，最多尝试 16 次以取得 TCP 和 UDP 均可使用的端口。`Server::from_listener` 接管已有的 TCP 监听套接字，UDP 必须绑定到同一端口。`serve_connection` 只接收一条 TCP 连接，因缺少 UDP 监听套接字而拒绝 `http3 = true` 的配置。

`serve_background` 启动后台服务并报告 HTTP/3 配置和启动错误。丢弃返回的句柄后服务仍会运行。调用 `stop()` 唤醒接收循环及已启用的事件循环，再调用 `join()` 等待服务释放监听套接字。应用自行管理线程并调用 `serve_with_stop` 时，可保留一份 `ServerStop` 副本并通过 `request()` 发出关停信号。关停请求可以重复发送，也可以在接收循环启动前发出。

关停可能中断正在传输的响应。阻塞的 TCP 连接或同步 TCP 处理器可能延迟 `join()` 返回。HTTP/3 事件循环丢弃等待处理的任务和迟到的结果。已经开始执行处理器或收集响应体的工作线程可能晚于 `join()` 返回，应用应为这些操作设置时限。

## 调度与资源限制

| 传输方式 | 调度方式 |
|---|---|
| 明文 HTTP/1.1 | 默认启用 `event_driven`，事件循环每批最多分派 16 个就绪连接 ID。请求尚未收齐、连接空闲或响应体等待下一块数据时，连接交回轮询器。 |
| TLS 和 HTTP/2 | 每条连接由一个阻塞工作线程驱动。HTTP/2 在该线程上复用多条流，同步处理器可能延迟同一连接上的其他流。 |
| HTTP/3 | UDP 事件循环按连接 ID 路由数据报。独立线程池在连接间轮转处理已收齐的请求。已分派且尚未完成的任务数最多为工作线程数的两倍。 |

`event_driven = false` 时，每条 TCP 连接占用一个阻塞工作线程。两种模式均支持在明文 TCP 上直接发送 HTTP/2 连接前言。通过 HTTP/1.1 的 `Upgrade: h2c` 握手升级时，服务端需选择阻塞模式。`threads` 分别设置阻塞线程池和 HTTP/3 线程池的大小，`event_workers` 设置明文事件驱动路径的工作线程数。设为零时，各线程池按可用并行度分配线程，最多八个。

| 配置项 | 默认值 | 适用范围 |
|---|---|---|
| `max_connections` | 1,024 | 每个 TCP 监听器独立计数，UDP 另设同等上限。零表示不限。TCP 名额覆盖排队和活动连接、协议升级与隧道。 |
| `max_header_list`、`max_body` | 1 MiB、16 MiB | 首部列表与消息体上限。HTTP/3 另有[连接缓冲限制](../courierust_h3/README_CN.md)。 |
| `request_header_timeout` | 15 秒 | HTTP/1 请求行和首部的绝对截止时间，分次读取不会延长时限。 |
| `handshake_timeout`、`read_timeout` | 10 秒、120 秒 | TCP 上的 TLS 握手及后续读取。未设置握手超时时，握手使用 `read_timeout`。 |
| `idle_timeout`、`h2_idle_timeout` | 各 300 秒 | 分别限制交由轮询器等待的 TCP 连接和没有活动请求的 HTTP/2 连接的空闲时间。 |
| `h2_max_concurrent_streams` | 1,024 | 每条 HTTP/2 连接允许对端同时打开的流数。零表示禁止新流。 |

## 传输策略

设置 `ServerConfig::tls` 后，TCP 监听器要求使用 HTTPS，拒绝明文 HTTP。HTTP/2 和 HTTP/1.1 的 ALPN 标识分别为 `h2` 和 `http/1.1`。启用 `http3` 后还需加入 `h3` 并允许 TLS 1.3。UDP 端点协商 `h3`，TCP 端点会从 ALPN 列表中移除该标识。创建服务器时会拒绝身份为空的 TLS 配置。

客户端证书认证要求使用 TCP 上的 TLS 1.3。将 `min_version` 设为 `TlsVersion::Tls13`，并在 `TlsSettings::client_auth` 中配置客户端信任锚及是否强制认证。强制认证时，缺少证书将触发 `certificate_required` 告警（116）。启动时会拒绝同时启用 `client_auth` 和 HTTP/3 的配置。

`Handler::websocket` 可以接受或拒绝 HTTP/1.1 升级，也可以交由普通 HTTP 处理器继续处理。两种驱动使用相同的 `WsConfig` 设置来源校验、子协议、帧和消息上限、发送队列及保活策略。在明文事件驱动路径中，`WsConn::sender()` 将消息入队并唤醒事件循环。协议接口详见 [WebSocket 指南](../courierust_ws/README_CN.md)。`Handler::tunnel` 可以将连接及请求结束后预读的字节交给 `TunnelService`。

## 就绪通知与诊断

TCP 事件循环使用 Winsock `WSAPoll` 或 POSIX `poll`。新连接、工作线程完成及关停通知通过一对回环套接字唤醒事件循环。事件循环先注销套接字，再关闭连接或移交所有权。等待失败时，事件循环递增 `Stats::event_wait_errors` 并重建等待集合。连续失败 64 次后开始退避。

每批就绪连接唤醒一个等待共享队列的工作线程。工作线程先提交处理结果，再通知事件循环，一次唤醒可处理多条完成消息。没有已注册的客户端套接字时，事件循环直接等待控制通道。保活连接先处理缓冲中已有的流水线请求，再交回轮询器。等待期间，下一个请求的首部截止时间仍然生效。

明文 HTTP/1.1 解析器按需分配输入缓冲区并复用行缓冲区。`Body::Bytes` 响应体超过 4 KiB 时，工作线程通过向量写一起提交响应头与正文，短写后保留尚未发送的部分。这样可以避免大响应长期占用连接的首部缓冲区。`HEAD` 只发送响应头。

使用 `courierust_body::channel()` 创建流式响应体时，生产者可唤醒事件循环。对于没有唤醒机制的原始 `Body::Channel`，轮询间隔从 1 毫秒逐步增加到 16 毫秒。收到 `Connection: close` 时，服务器在响应体发送完成后关闭连接。

设置 `ServerConfig::stats` 可记录连接、流和唤醒次数。`connections_accepted` 包括因达到上限而拒绝的 TCP 连接和已接纳的 QUIC 连接。`connections_active` 统计已接纳且尚未释放的连接。多个监听器可共用 `Stats` 汇总计数，各自独立执行连接上限。

启动前设置 `COURIERUST_H1_TRACE=1` 后，每个写完的处理器响应均产生一条 `H1SEG` 记录。各项耗时以纳秒计，覆盖收到或取得缓冲中的请求数据至解析完成、进入处理器、处理器执行、响应构建及最终写入。流式响应的 `write_ns` 包含等待生产者及套接字的时间。事件驱动报告进入处理器之前最后一次派发的 `worker_queue_ns`，阻塞驱动在该字段输出 `na`。

## 后台服务

```rust
use courierust::courierust_body::Body;
use courierust::courierust_client::Client;
use courierust::courierust_http::{Request, Response};
use courierust::courierust_server::Server;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let server = Server::bind("127.0.0.1:0")?;
    let url = format!("http://{}/health", server.local_addr()?);
    let handle = server.serve_background(|_: Request<Body>| {
        Response::<Body>::with_status(200.into()).with_body(Body::from("ok"))
    })?;
    let response = Client::new().get(&url);
    handle.stop();
    handle.join()?;
    assert_eq!(response?.text()?, "ok");
    Ok(())
}
```

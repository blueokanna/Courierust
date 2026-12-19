# HTTP 服务器

默认采用**事件驱动调度器**：accept 线程把 socket 交给事件循环，事件循环用就绪轮询器（Winsock `select` / POSIX `poll`）挂起空闲/半截的明文 HTTP 连接——大量 keep-alive / SSE / slow-loris 连接**零 worker 占用**。就绪连接交给少量事件 worker，由**增量式请求解析器**从断点继续解析；慢发送方重新挂回轮询器，不占 worker。TLS 与 HTTP/2 连接走**工作窃取线程池**，连接处理跨核并行。handler 就是一个普通函数，不需要实现任何框架类型。

## handler

handler 是任意 `Fn(Request<Body>) -> Response<Body> + Send + Sync + 'static`。闭包直接可用：

```rust
use courierust::courierust_body::Body;
use courierust::courierust_bytes::Bytes;
use courierust::courierust_http::request::Request;
use courierust::courierust_http::response::Response;

let handler = |req: Request<Body>| -> Response<Body> {
    let mut resp = Response::with_status(200.into());
    resp.body = Body::Bytes(Bytes::from(format!("path: {}", req.uri.as_str())));
    resp
};
```

复杂逻辑用结构体实现 `Handler` trait（字段是你自己的应用状态）：

```rust
use courierust::courierust_body::Body;
use courierust::courierust_bytes::Bytes;
use courierust::courierust_http::request::Request;
use courierust::courierust_http::response::Response;
use std::sync::Arc;

// `Db` 是你自己的应用类型，不是 crate 提供的。
// Handler 要求 Send + Sync，所以 Db 也必须满足。
# #[allow(dead_code)]
# trait Db: Send + Sync {}
struct App {
    db: Arc<dyn Db>,
}

impl courierust::courierust_server::Handler for App {
    fn handle(&self, req: Request<Body>) -> Response<Body> {
        match req.uri.as_str() {
            "/health" => Response::with_status(200.into()),
            _ => {
                let mut resp = Response::with_status(404.into());
                resp.body = Body::Bytes(Bytes::from_static(b"not found"));
                resp
            }
        }
    }
}
```

## 配置

```rust
use courierust::courierust_server::{Server, ServerConfig};
use std::time::Duration;

let cfg = ServerConfig {
    // 同一端口同时服务 HTTP/2（前导知识）与 HTTP/1.1。
    http2: true,
    // worker 线程数；0 = 有上限的自动设置（1-8）。
    threads: 0,
    read_timeout: Some(Duration::from_secs(120)),
    max_header_list: 1 << 20,
    max_body: 16 * 1024 * 1024,
    ..Default::default()
};
```

## 阻塞式运行

```rust,no_run
# use courierust::courierust_body::Body;
# use courierust::courierust_http::request::Request;
# use courierust::courierust_http::response::Response;
# use courierust::courierust_server::{Handler, Server, ServerConfig};
# struct App;
# impl Handler for App {
#     fn handle(&self, _req: Request<Body>) -> Response<Body> {
#         Response::<Body>::with_status(200.into())
#     }
# }
# fn main() -> Result<(), Box<dyn std::error::Error>> {
# let app = App;
# let cfg = ServerConfig::default();
let server = Server::bind_with_config("0.0.0.0:8080", cfg)?;
server.serve(app)?; // 永久阻塞
# Ok(())
# }
```

## 后台运行（测试 / 嵌入场景）

```rust,no_run
# use courierust::courierust_body::Body;
# use courierust::courierust_http::request::Request;
# use courierust::courierust_http::response::Response;
# use courierust::courierust_server::{Handler, Server, ServerConfig};
# struct App;
# impl Handler for App {
#     fn handle(&self, _req: Request<Body>) -> Response<Body> {
#         Response::<Body>::with_status(200.into())
#     }
# }
# fn main() -> Result<(), Box<dyn std::error::Error>> {
# let app = App;
# let cfg = ServerConfig::default();
let server = Server::bind_with_config("127.0.0.1:0", cfg)?;
let addr = server.local_addr()?;      // 实际绑定端口
let handle = server.serve_background(app)?;

// ... 继续做别的事 / 跑测试 ...
// 丢弃句柄即停止 accept；已建立的连接正常排空。
drop(handle);
# let _ = addr;
# Ok(())
# }
```

## 流式响应体

返回 `Body::Channel`，服务器带流控背压地流式发送：只有连接有发送窗口时才从 channel 取块。慢客户端不会撑爆内存。

```rust,no_run
# use courierust::courierust_body::Body;
# use courierust::courierust_bytes::Bytes;
# use courierust::courierust_http::request::Request;
# use courierust::courierust_http::response::Response;
# fn main() {
let handler = |_req: Request<Body>| -> Response<Body> {
    let (tx, body) = courierust::courierust_body::channel();
    std::thread::spawn(move || {
        for i in 0..100 {
            // tx.send 在接收端被丢弃时失败，返回 Result。
            let _ = tx.send(Bytes::from(format!("event {i}\n")));
        }
        drop(tx); // 关闭发送端 = 流结束
    });
    let mut resp = Response::with_status(200.into());
    resp.body = body;
    resp
};
#     let _ = handler;
# }
```

中途出错用 `tx.fail(err)` —— 连接会以 `INTERNAL_ERROR` 重置该流。

## 注意

- 默认启用事件驱动连接路径。不完整或低速的明文 HTTP/1.1 连接会停放在轮询器中，不会一连接占用一个 worker。`max_connections` 默认是 1024，`0` 才是显式的无限制设置。`event_driven: false` 是旧版兼容模式，暴露到生产网络时必须配合有限的 `max_connections`。

- 无响应体的 HTTP/1.1 响应会显式补 `Content-Length: 0`；长度未知时发 chunked。
- 明文 HTTP/1.1 默认走事件调度器。未收完整的请求挂在轮询器上，不占用工作线程。空闲超过 `ServerConfig::idle_timeout` 的连接会被回收。每个 TCP 监听器在入队前执行 `max_connections` 限制，转交给 TLS、HTTP/2、WebSocket 或隧道后仍保留名额。TLS 与 HTTP/2 走阻塞池，受 `handshake_timeout` 和 `h2_idle_timeout` 约束。设 `event_driven: false` 恢复每连接一个池任务的模型，同样受连接上限约束。
- **同步 handler** 阻塞多久就占住事件 worker 多久——与任何同步服务器一致。流式场景用 channel body（`Body::Channel`，或 `courierust_body::channel()`），worker 可及时归还：生产者两块钱之间连接是挂起的，生产者的 `send` 直接唤醒 reactor（`Body::Stream`）；裸 `Body::Channel` 没有生产者侧唤醒，则转为轮询。对 `Connection: close` 请求的流式响应会完整写完再关连接。
- gRPC 服务器就是这层之上的薄封装，见 [gRPC 使用指南](gRPC-使用指南)。

## WebSocket

同一个服务器把 HTTP/1.1 连接就地升级成 WebSocket：实现 `Handler::websocket`，对自己负责的路径返回 `WsUpgradeReply::Accept(service)`（`Pass` 则保持在 HTTP 路径上）。不需要第二个端口、第二个监听线程，也不需要每连接一线程：默认的事件驱动路径下，一个空闲 WebSocket 只占一个 poller 槽位、**零 worker**。

```rust
# use courierust::courierust_body::Body;
# use courierust::courierust_http::request::Request;
# use courierust::courierust_http::response::Response;
# use courierust::courierust_server::ws::{WsConn, WsData, WsService};
# use courierust::courierust_server::Handler;
# struct App;
# struct Echo;
# impl WsService for Echo {
#     fn on_message(&self, _conn: &mut WsConn, _msg: WsData) {}
# }
use courierust::courierust_server::ws::WsUpgradeReply;
use std::sync::Arc;

impl Handler for App {
#     fn handle(&self, _req: Request<Body>) -> Response<Body> {
#         Response::<Body>::with_status(200.into())
#     }
    // ... handle() 照旧 ...
    fn websocket(&self, req: &Request<Body>) -> WsUpgradeReply {
        if req.uri.path() == "/ws" {
            WsUpgradeReply::Accept(Arc::new(Echo))
        } else {
            WsUpgradeReply::Pass
        }
    }
}
```

`WsConfig` 覆盖 Origin 策略、子协议、帧/消息/分片/发送队列上限、`permessage-deflate`、Ping/Pong 保活与 `trusted_proxies`；两条驱动路径跑的是同一套引擎，所以策略不会因为跑在哪条路径上而不同。完整教程（服务端钩子、客户端、代理部署、替你强制的规则）见 [WebSocket 使用指南](WebSocket-使用指南)。

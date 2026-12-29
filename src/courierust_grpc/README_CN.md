# courierust_grpc

gRPC 客户端和服务端使用 Courierust 的 HTTP/2 实现、带长度前缀的消息和 `grpc-status` 元数据。

## 调用与服务

- 两端均支持一元调用、服务端流、客户端流和双向流。
- 服务端校验 `grpc-timeout`。格式错误时返回 `INVALID_ARGUMENT`，超过截止时间时返回 `DEADLINE_EXCEEDED`。
- 客户端支持元数据、`Interceptor` 拦截器以及对 `dns:///` 目标解析地址的轮询。
- `grpc.health.v1.Health` 实现 `Check` 和 `Watch`。
- `reflection::ReflectionService` 使用构建时生成的描述符，支持 v1alpha 的 `list_services`、`file_containing_symbol` 和 `file_by_filename`。扩展查询返回 `UNIMPLEMENTED`。
- 两端协商使用 `gzip` 或 `identity`，通过 `max_message_size` 限制解压后的消息大小。单条消息默认上限为 4 MiB。

## Protobuf 与代码生成

`proto` 支持变长整数、定宽值、长度分隔值、打包的重复字段、ZigZag 编码及有界嵌套。自定义消息类型可实现 `codec::EncodeMessage` 和 `codec::DecodeMessage`。

`build.rs` 读取 Courierust 源码树中的 `proto/*.proto`，在 `generated` 模块下生成消息类型、编解码器、描述符，以及一元调用和服务端流的类型化客户端方法。支持的 proto3 子集包括标量、同一文件中声明的消息及重复字段。构建时拒绝 `import`。

## 缓冲与调用完成

服务端先缓冲完整请求体，再调用服务，因此客户端流和双向流的请求必须是有限消息序列。响应可增量读取。内部消息通道无界，应用应限制待处理消息数量及并发调用数。

客户端以非阻塞方式预读最多 32 条未压缩的请求消息，组帧后的前缀上限取 16 KiB 和 `max_body` 的较小值。若生产者已关闭且此时读到末尾，客户端将前缀作为一个 HTTP/2 请求体发送，无需创建转发线程。生产者仍打开时，后续消息继续增量传输。

`MessageStream` 支持跨 DATA 帧读取五字节消息头。连续的未压缩消息与接收块共享 `Bytes` 存储。跨块消息使用独立缓冲区，随数据到达逐步扩容。解码器在组装前检查声明长度，并单独限制 gzip 解压后的大小。组帧、解压或传输错误会终止响应流。

一元调用读取最终状态并拒绝多余的响应消息。流式调用应读到最终状态，以识别尾部字段中报告的错误或超时。

## 用法

```rust,no_run
use courierust::courierust_bytes::Bytes;
use courierust::courierust_grpc::{GrpcClient, GrpcServer};

# fn main() -> Result<(), Box<dyn std::error::Error>> {
// 服务端：实现 `Service`，或直接传闭包
let server = GrpcServer::bind(
    "127.0.0.1:50051",
    |method: &str, req: Bytes| -> courierust::Result<Bytes> {
        Ok(Bytes::from(format!("echo({method}): {}", String::from_utf8_lossy(&req))))
    },
)?;
let _handle = server.serve_background()?;

// 客户端
let client = GrpcClient::new("http://127.0.0.1:50051")?;
let reply = client.call("helloworld.Greeter/SayHello", Bytes::from("world"))?;
println!("{}", String::from_utf8_lossy(&reply));
# Ok(())
# }
```

`examples/grpc_streaming.rs` 演示四种调用形态、deadline、gzip 协商、元数据与拦截器；`examples/grpc_health.rs` 演示 `Check` + `Watch`。

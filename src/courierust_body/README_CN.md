# courierust_body

`std` 消息体支持 `Empty`、`Bytes`、`Channel` 和 `Stream`。`Body::into_stream` 可将两种流式消息体统一转换为 `ChannelStream`。

## 分块发送

`channel()` 返回 `BodySender` 和 `Body::Stream`。生产者可在其他线程发送数据块，并在发送或关闭时唤醒传输层。`Body::Channel` 接受已有的 `mpsc::Receiver`，需要轮询。HTTP/1.1 服务端使用分块编码发送流式响应，客户端要求提供完整请求体。HTTP/2 使用 DATA 帧。HTTP/3 由调用线程缓冲请求体，服务端由工作线程缓冲响应体，两端均受 `max_body` 限制。

HTTP/2 服务端发送缓冲区已满时，传输层暂停从生产者通道读取数据。使用无界生产者通道的应用还需自行限制待发送数据量。

## 接收 HTTP/2 响应

通过 `recv`、`try_recv`、`recv_timeout`、`iter`、`try_iter`、`try_next_chunk` 或 `collect_limited` 读取数据会释放队列额度。只含一个数据块时，收集操作复用原始 `Bytes`。丢弃未完成的响应体会请求取消该流，并归还未读字节占用的额度。调用 `into_receiver` 或解引用为 `&Receiver` 会关闭该流的消费跟踪。

客户端对队列中的 DATA 载荷设定单流 256 KiB、单连接 1 MiB 的上限，已完成但尚未读取的响应也计入连接预算。应用读取后继续保留的数据块应另外计入内存预算。

## 用法

```rust
use courierust::courierust_body::channel;
use courierust::Result;

# fn main() -> Result<()> {
let (tx, body) = channel();
tx.send_bytes(b"chunk 1").unwrap();
drop(tx);
assert_eq!(&body.collect_limited(1024)?[..], b"chunk 1");
# Ok(())
# }
```

通道的每一项均为 `Result<Bytes>`。生产者可在发送部分数据后报告错误，收集消息体时会将该错误返回给调用方。

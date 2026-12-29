# courierust_h2

HTTP/2 协议核心实现 RFC 9113 帧编解码、流状态管理、HPACK 集成、流控和 RFC 9218 优先级。`connection::Connection` 使用本库的 `Read` 与 `Write` 接口，支持 `no_std + alloc`。启用 `std` 后，客户端和服务端负责轮询、套接字及 TLS。

## 连接状态

| 模块 | 职责 |
|---|---|
| `connection.rs` | 连接前言、流表、字段校验、事件交付与发送调度 |
| `frame.rs` | 帧编解码，包括 CONTINUATION 与 PRIORITY_UPDATE |
| `stream.rs`、`flow.rs` | 流状态迁移、收发窗口与 DATA 缓冲 |
| `settings.rs` | 本地和对端 SETTINGS、确认与窗口调整 |
| `priority.rs` | 解析 `Priority`，通过 WUCS 调度八个紧急级别的流 |
| `error.rs` | HTTP/2 错误码与本库 `Error` 类型之间的映射 |

客户端收到对端 SETTINGS 后才打开新流。半关闭流仍占用 `SETTINGS_MAX_CONCURRENT_STREAMS` 规定的并发名额。没有可用名额时，驱动将请求排队并检查等待期间的截止时间。

## 接收额度

读取遇到 `WouldBlock` 时保留已收到的帧头与载荷。无填充 DATA 达到 4 KiB 且缓冲区容量不超过载荷两倍时，接收缓冲区可直接移交给事件。小帧复用临时缓冲区。填充字节仍计入连接和流的窗口。

编解码器批量发送 `WINDOW_UPDATE`。设置 `auto_release_credit = false` 后，应用在读取仍开放的流时调用 `release_data(stream_id, n)` 归还 DATA 额度。填充字节由编解码器处理。窗口为零时，即使归还的字节数未达到批量更新阈值，也可以恢复传输。

`set_receive_budget(bytes)` 限制同一连接上各流未读 DATA 载荷的总量，须在首次轮询前调用。协议规定初始连接窗口至少为 65,535 字节。启用此预算后，应用须通过 `release_buffered(n)` 为每个已读取或丢弃的载荷字节归还一次额度，流关闭后也适用。连接额度与单流额度分别归还。

`std` 客户端使用 256 KiB 单流窗口和 1 MiB 连接预算。`ChannelStream` 上报读取进度，提前释放时请求取消未完成的流。已完成响应的未读数据仍占用连接额度，直到应用读取或丢弃该响应。应用已接收的数据块和传输元数据另占内存。

在上述默认配置下，驱动每轮处理消费者反馈，连接额度累计到 128 KiB 时批量归还。窗口降至零时可以提前归还较小的额度。取消或窗口耗尽时，消费者可以立即唤醒驱动。发送 DATA 时遵循对端通告的额度。

## 协议错误

伪首部顺序错误、禁用的连接专用字段和非法尾部字段会触发流错误。HTTP/2 连接不支持 HTTP/1.1 WebSocket Upgrade 和 RFC 8441 扩展 CONNECT。HPACK 解码失败可能导致压缩状态失步并关闭连接。协议测试覆盖字段大小限制、Huffman 填充、窗口溢出、内容长度不一致、SETTINGS 超时和连接保活。

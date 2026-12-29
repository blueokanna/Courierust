# courierust_h1

HTTP/1.x 编解码器解析起始行和首部字段，确定消息边界，序列化请求头与响应头，并提供分块编码。模块支持 `no_std + alloc`，使用 `courierust_http` 定义的消息类型。

## 解析与限制

- `parse_request_line` 要求请求行由三个以空格分隔的部分组成，格式为 `METHOD SP target SP HTTP/x.y`。仅 `CONNECT` 接受 authority 形式的目标。主机使用 ASCII 名称或方括号包围的 IPv6 地址，必须显式指定 1 至 65535 的十进制端口，例如 `example.test:443` 或 `[::1]:443`。
- `read_headers_scratch` 在不同请求间复用行缓冲区。每行含行尾符须小于 64 KiB，每个首部块最多包含 1,024 个字段，默认大小上限为 1 MiB。HTTP 客户端通过 `max_header_list` 限制每个响应首部块的大小。
- `body_length` 先识别没有正文的响应，包括 HEAD 请求的响应、信息响应、204 和 304 响应。在确定正文边界时，若多个 `Content-Length` 值不一致，或同时存在 `Transfer-Encoding` 与 `Content-Length`，解析器将拒绝消息。传输编码列表中的 `chunked` 必须恰好出现一次且位于末尾。
- `read_body_fixed_scratch` 和 `read_body_chunked_scratch` 按传入的上限读取正文。阻塞式和事件驱动式服务端共用块大小解析器。块大小至少包含一个十六进制数字，不允许符号或前导空白。
- `keep_alive_requested` 和 `wants_close` 在所有 `Connection` 字段中匹配完整令牌。`close` 优先于 `keep-alive`。HTTP/1.0 请求须显式声明 `keep-alive` 才能保持连接。

## 序列化与连接复用

HTTP/1 请求指定 `Connection: close` 时，客户端只发送一个 `close` 选项。即使对端声明 `keep-alive`，客户端也会在读完响应后关闭连接。在 h2c Upgrade 模式下，该请求使用 HTTP/1.1，已有的 HTTP/2 连接仍可用于其他请求。

`write_request_head` 和 `write_response_head` 将数据追加到调用方提供的缓冲区。序列化时按顺序借用字段，保留重复项，跳过伪首部，并在写入每个字段前校验名称和值。出错时应丢弃本次写入的不完整内容。`encode_chunk` 写入数据块，`CHUNKED_END` 用于结束不含尾部字段的分块正文。

普通 HTTP/1.1 请求和 h2c Upgrade 共用请求序列化和响应解析流程，均要求提供完整请求体。显式声明的 `Content-Length` 必须与正文长度一致。最终响应前最多接受 32 个信息响应。收到有效的 `101 Switching Protocols` 后，HTTP/2 驱动接管套接字以及已预读的后续字节。服务端拒绝升级时，客户端按本次请求的超时设置读完 HTTP/1 响应，恢复原有超时设置后可复用连接。

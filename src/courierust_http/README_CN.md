# courierust_http

本模块定义 HTTP/1、HTTP/2、HTTP/3 编解码器及客户端、服务端和 gRPC 共用的 HTTP 消息类型，支持 `no_std + alloc`。

## 消息与请求目标

- `Request<B>` 和 `Response<B>` 可指定消息体类型。默认的 `courierust_http::Body` 包含 `Empty` 和 `Bytes`。启用 `std` 后，`courierust_body::Body` 还支持通道和流式传输。
- `Method`、`StatusCode` 和 `Version` 分别表示方法、状态码和协议版本。`PathAndQuery` 保存请求目标。`uri::Url` 将绝对 URL 解析为协议方案、主机、端口和请求目标。
- `form` 为查询字符串和表单正文提供 `application/x-www-form-urlencoded` 编解码。值可能包含非 UTF-8 数据时，可使用 `decode_bytes`。

## 字段存储与校验

`HeaderName::from_bytes` 按 RFC 9110 的 token 规则校验字段名，并将 ASCII 字母转为小写。`from_hpack_bytes` 要求输入为小写，允许伪首部使用前导冒号。已知合法的普通字段名可用 `from_static` 构造，小写静态字符串直接借用。解析得到的短名称采用内联存储，64 位目标最多容纳 22 字节，32 位目标最多容纳 10 字节。更长的名称在克隆时共享存储。

`HeaderValue::from_bytes` 校验字段值并保留原始字节。`header::is_valid_field_value` 接受水平制表符、空格、可见 ASCII 字符及 `0x80` 至 `0xff` 的字节，拒绝 CR、LF、NUL、DEL 和其余控制字符。`HeaderValue::from_static` 假定输入有效。读取原始值使用 `as_bytes()`，需要 UTF-8 字符串时使用 `to_str()`。

`HeaderMap` 按顺序保存字段名和值。字段名查找不区分大小写，耗时与字段数成正比。克隆非空映射会分配新的字段列表，字段值及长名称仍共享底层存储。

| 操作 | 行为 |
|---|---|
| `append` | 在末尾添加字段，保留同名字段。 |
| `insert` | 移除所有同名字段后在末尾添加一个新字段，返回最后一个被替换的值。 |
| `insert_pseudo` | 在第一个普通字段之前插入伪首部。 |
| `get` / `get_all` | 返回首个匹配值或按顺序遍历全部匹配值的迭代器。 |
| `remove` | 移除所有同名字段，返回第一个被移除的值。 |
| `iter` / `as_vec` | 按顺序借用字段，无需复制。 |
| `into_vec` | 转移底层向量的所有权。 |

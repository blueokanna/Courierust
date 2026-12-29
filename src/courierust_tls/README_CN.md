# courierust_tls

`courierust_tls` 基于本库的 `Read` 和 `Write` 接口实现 TLS 1.2 和 TLS 1.3。HTTP/3 运行时在 QUIC 上使用独立的 TLS 1.3 握手流程。两种传输方式均依赖 `std`，共用 `crypto/` 中的密码算法实现。

## 协议与协商

| 传输方式 | 密钥交换 | 记录或数据包保护 | 应用协议 |
|---|---|---|---|
| TCP 与 TLS 1.2 | secp256r1 上的 ECDHE，使用 RSA 或 ECDSA 认证 | AES-128-GCM、AES-256-GCM、ChaCha20-Poly1305 | HTTP/1.1、HTTP/2 |
| TCP 与 TLS 1.3 | X25519 | AES-128-GCM、AES-256-GCM、ChaCha20-Poly1305 | HTTP/1.1、HTTP/2 |
| QUIC v1 与 TLS 1.3 | X25519 | RFC 9001 规定的 QUIC 数据包保护 | HTTP/3 |

HTTP/2 通过 TLS 传输时必须协商 ALPN `h2`。HTTP/1.1 客户端应设置 `http2 = false` 并提供 `http/1.1`。HTTP/3 需要 ALPN `h3` 和 UDP。如果 QUIC 客户端声明支持 X25519 但未提供对应的密钥份额，服务端可发送一次 HelloRetryRequest。第二次 ClientHello 必须携带所需的密钥份额并保持协商参数一致。

TCP 默认允许 TLS 1.2 和 TLS 1.3。如需强制使用 TLS 1.3，将 `min_version` 和 `max_version` 均设为 `TlsVersion::Tls13`。TCP 协议栈检查 RFC 8446 §4.1.3 规定的降级标记。TCP 握手的 I/O 超时默认为 10 秒，解密后的握手缓冲区上限为 16 MiB。

TLS 1.2 和 TLS 1.3 在发送缓冲区内加密 AES-GCM 载荷，并在认证标签验证成功后于接收缓冲区内解密。AES 轮密钥使用固定大小的存储。在 x86-64 上，运行时根据 CPU 特性为 AES 轮函数选用 AES-NI，为 GHASH 选用 PCLMULQDQ，并提供可移植实现作为回退。

## 信任锚与证书验证

`RootStore::new()` 创建空信任库。使用 `load_system()`、`add_der`、`add_pem` 或 `add_pem_file` 添加信任锚。空信任库无需堆分配。克隆实例共享证书数据，向共享的信任库添加证书时先复制原有内容，其他副本的信任策略保持不变。

`Identity` 在构造时检查证书链格式并验证私钥与叶证书是否匹配。TCP 和 QUIC 握手使用的身份副本共享只读的 DER 缓冲区和密钥类型。最后一个副本释放时，缓冲区随之释放。`Debug` 输出不包含证书和私钥内容。

启用 `verify` 后，客户端根据信任锚验证证书链，并检查有效期、签名、用途约束及请求的 DNS 名称或 IP 地址。服务端证书若包含扩展密钥用途，必须允许 `serverAuth`。关闭验证会导致服务端身份可能被冒用。HTTP 客户端的 `TlsSettings::default()` 在创建时读取系统时间。直接使用底层 `courierust_tls::ClientConfig` 验证证书时，需通过 `now` 显式提供以秒为单位的 Unix 时间戳。

## 会话恢复与密钥更新

基于 TCP 的 TLS 1.3 使用会话票据和 `psk_dhe_ke` 支持 1-RTT 会话恢复。每个 `TlsConnector` 最多为八个主机名各保留一张最新可用票据。发起恢复握手前，连接器从缓存取出票据，避免并发建连时重复使用。客户端通过单调时钟计算票据年龄，有效期取服务端声明值与七天中的较短者。有效期为零的票据直接丢弃。

HTTP 客户端按主机和端口缓存连接器，建立新 TCP 连接时查询缓存，复用已有连接时跳过该查询。自定义 ClientHello 配置会关闭会话恢复。早期数据处于禁用状态。要求客户端提供证书的服务端会对每条新连接执行完整握手。

`TlsStream::request_key_update()` 可主动发起 TLS 1.3 密钥更新。连接会处理对端请求，并在达到单个密钥的记录数上限前更新写入密钥。QUIC 使用 RFC 9001 §6 定义的密钥阶段位。

## 双向认证（mTLS，TLS 1.3）

基于 TCP 的 TLS 1.3 可通过 `courierust_server::TlsSettings::client_auth` 配置 `ClientAuth::required(roots)` 或 `ClientAuth::optional(roots)`。客户端通过 `courierust_client::TlsSettings::identity` 提供证书，未配置身份时发送空证书列表。服务端根据客户端信任锚验证证书链，检查有效期和 `clientAuth` 用途，并验证客户端持有对应的私钥。

缺少必需的证书时返回 `certificate_required`（116），证书链无效时返回 `bad_certificate`（42），客户端未经请求发送证书时返回 `unexpected_message`（10）。

启用客户端认证时，服务端会拒绝 TLS 1.2 握手，HTTP/3 服务也会拒绝启动。当前不支持握手后认证。

## 用法

```rust,no_run
use courierust::courierust_tls::{Identity, RootStore};

# fn main() -> courierust::courierust_tls::TlsResult<()> {
let mut roots = RootStore::new();
roots.add_pem_file("ca.pem")?;

let identity = Identity::from_pem_file("cert.pem", "key.pem")?;
# let _ = (roots, identity);
# Ok(())
# }
```

`Identity::from_pem_file`、`from_pem` 和 `from_der` 要求叶证书排在证书链首位，并验证私钥与叶证书是否匹配。支持未加密的 PKCS#8、PKCS#1 和 SEC1 私钥容器。`Identity` 的 `Debug` 输出会隐藏私钥内容。

客户端和服务端配置参见 `examples/https.rs` 和 `examples/h3.rs`。

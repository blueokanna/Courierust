# courierust_hpack

HPACK 模块按 RFC 7541 实现 HTTP/2 字段压缩，支持 `no_std + alloc`，无第三方依赖。

## 连接状态

每条连接使用一个 `Encoder` 编码发送的字段块，使用一个 `Decoder` 解码接收的字段块。同一方向的所有流共享动态表。字段块须按传输顺序处理，包括应用已放弃的流上的字段块。

包含 61 项的静态表和各方向的动态表共用从 1 开始的索引空间。查找时先按字段名哈希筛选，再逐字节比较。完全匹配时使用索引表示，仅字段名匹配时可在字面量中引用已有名称。长度为 1 至 256 字节的字段值可参与增量索引。

`HeaderField::never_indexed` 保留发送方禁止索引的标记。编码器还会为 `authorization`、`proxy-authorization`、`cookie` 和 `set-cookie` 设置该标记。

## 内存与校验

HPACK 和 QPACK 共享依据 RFC 7541 附录 B 在编译期生成的只读 Huffman 表。解码一个符号需要一至四次查表。编码器预先计算填充后的长度，压缩可以节省空间时直接将编码结果写入目标缓冲区。索引字段值借用静态存储或共享动态表条目的 `Bytes`，条目被淘汰后已返回的字段值仍然有效。

`Decoder::new(max_table_size, max_header_list_size)` 分别限制动态表和解码后的字段列表。每个字段按名称与值的字节数之和再加 32 字节计费。解码器在展开 Huffman 字面量时执行剩余预算限制，拒绝整数溢出、非法索引、位置错误或超限的动态表更新、显式 EOS 符号和非法填充。

`cargo test --lib courierust_hpack` 覆盖 RFC 7541 附录 C.2 至 C.6、全部字节值、动态表更新、条目淘汰及解码上限。`client_allocations` 基准分别统计解码器构造和 HTTP 请求的内存分配。

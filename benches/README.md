# 协议对照与证据

基准用于发现实现差距和协议错误。对照对象选用各协议的主流独立实现；不存在脱离负载、配置和部署条件的“最好”。不能用 HTTP/1.1 请求速率证明 HTTP/2 更快，也不能把 TLS 握手、连接复用和纯 HTTP 混成一个排名。

根库仍然没有第三方依赖。对照库、protobuf 生成工具及其锁文件均属于本工作区；使用 Rust 1.98.0 和 `--locked`。具体版本见 `Cargo.lock` 及每次保存的依赖清单。

## 对照矩阵

| 协议 | 独立对照 | 实际覆盖与控制条件 | 尚未证明的能力 |
| --- | --- | --- | --- |
| HTTP/1.1 | [hyper](https://hyper.rs/) 服务端、reqwest 客户端 | 两客户端对同一 hyper 服务端；同一 reqwest 客户端对两个服务端；明文、1 KiB / 64 KiB、串行与并发分别报告，完整消费响应 | TLS 成本、跨机拥塞、慢客户端长期占用 |
| HTTP/2 | [hyper](https://github.com/hyperium/hyper) / h2、reqwest async | h2c prior knowledge；同对端矩阵；1 KiB / 64 KiB；连接数和并发扫描；校验协议、状态与全部字节 | 两客户端连接池策略不等价；大请求流控用例是诊断，不能直接作为速度排名 |
| HTTP/3 | [Quinn](https://github.com/quinn-rs/quinn) + [h3](https://github.com/hyperium/h3) | 两个 H3 客户端复用连接请求同一 Courierust H3 服务端，1 KiB / 64 KiB；真实握手及正文校验；失败保留 `not_available` | 尚无 Courierust 客户端对 Quinn/h3 服务端的性能行；没有完整的真实丢包、重排、迁移对照 |
| TLS 1.2 | [rustls](https://github.com/rustls/rustls)，aws-lc provider | 客户端 × 服务端 2 × 2；ECDHE-ECDSA-AES128-GCM-SHA256、P-256；同证书、校验开启、恢复关闭、相同 ALPN；完整握手和 1 KiB / 64 KiB 回显分开 | 其他密码套件、双向认证、恢复性能；互通不是密码安全审计 |
| TLS 1.3 | 同上 | 独立的 2 × 2 矩阵；AES128-GCM-SHA256、X25519，其余策略同上 | 0-RTT、长期密钥轮换和不同密码套件的性能 |
| gRPC | [tonic](https://github.com/grpc/grpc-rust) + prost | 两客户端 × 两服务端 × 四种调用形态 × 1 KiB / 64 KiB；h2c、共享 schema/编码器、identity 压缩、单连接；校验序号、字节和最终状态 | 有限消息流不证明交互式全双工；Courierust 服务端目前收齐请求再调用服务，尚无端到端流式背压 |
| WebSocket | [tungstenite / tokio-tungstenite](https://github.com/snapview/tungstenite-rs) | 三客户端 × 两服务端；64 B / 1 KiB / 16 KiB / 256 KiB 二进制回显；ws、无压缩、单连接、NODELAY、两端无 socket 超时；校验 opcode 与全部字节 | 本矩阵未测 wss、压缩、推送和慢消费者；Tokio 每次操作的 runtime 入口成本包含在计时内 |

`interop` 在回环套接字上验证路径隔离、POST、连接复用、多路复用和流控。每个用例单独启动并关闭对端。HTTP/2 双向并发测试检查实际连接数和流数。Courierust 客户端在一条连接上发送 242 个请求，Hyper 客户端在一条连接上先预热一次，再分 15 批并发提交每批 4 个请求。GOAWAY 用例在同一地址上接受第二条连接，并核对两次响应内容。

`courierust_resumes_with_rustls` 和 `rustls_resumes_with_courierust` 分别让 rustls 充当服务端和客户端。每个方向使用两条独立的 TCP 连接，验证 TLS 1.3、ALPN `http/1.1`、状态码和响应体，并通过 rustls 的 `handshake_kind()` 确认第二次握手恢复了会话。`tls-interop.yml` 另行验证 OpenSSL、curl、nginx 和 rustls/hyper 的 TLS 互操作。

`courierust_h3_client_to_quinn` 让 Quinn/h3 服务端仅接受一条 QUIC 连接，校验 Courierust 客户端的 GET 路径和 64 KiB POST 回显。`h3_self_*` 用例的两端均使用 Courierust。

`compare` 默认使用 rustls 的 aws-lc 密钥交换组配置。若对端声明支持 X25519 但首次 ClientHello 未提供该密钥份额，Courierust 的 QUIC 服务端会发送一次 TLS 1.3 HelloRetryRequest。运行 `compare` 前设置 `$env:BENCH_H3_X25519='1'`，可额外验证仅启用 X25519 的 Quinn/h3 客户端。每种载荷预热一次，再发送两次请求，逐次校验状态码、长度和正文内容。结果写入 `DIAGNOSTIC|case=quinn_h3_x25519`，默认配置的计时和错误记录保持独立。

## 工作线程池对照

从仓库根目录执行 `cargo bench --locked --manifest-path benches\pool\Cargo.toml --bench pool`。这个成员与协议基准共用锁文件，单独运行时只构建线程池对照需要的依赖。

| 实现 | 提交接口 | 与本次测试有关的能力 |
| --- | --- | --- |
| [Courierust](../src/courierust_pool/README_CN.md) | `spawn` | 同池子任务优先留在本地，全局 FIFO 接收外部任务和溢出任务，`join()` 等待全池空闲。`no_std` 下可用队列和共享配额。本基准未启用 `try_spawn` 限额 |
| [rayon-core](https://docs.rs/rayon-core/1.13.0/rayon_core/struct.ThreadPool.html) | `spawn` | 另有 `spawn_fifo`、`scope` 和并行执行两个闭包的 `join`，本次只测 `spawn` |
| [threadpool](https://docs.rs/threadpool/1.8.1/threadpool/struct.ThreadPool.html) | `execute` | 提供 `join()`、排队数量和活跃线程数查询 |

每个实现使用 1 或 4 个工作线程，预热一轮后轮换顺序测量 12 轮。每轮完成 32,768 个叶任务。`fanout=0` 表示从池外逐个提交，`8`、`64`、`256` 表示每个父任务提交的子任务数。不同扇出下父任务数量不同，应在同一配置内比较。

`elapsed_ns` 从第一次提交计到收到最后一个叶任务的完成信号，包含闭包分配、原子计数及通知成本。创建池和准备校验数组在计时前，逐项检查每个任务恰好执行一次在计时后。缺失任务导致超时或校验失败。每行 `POOL|` 对应一个批次，保留全部轮次。这些结果只反映调度微基准，无法推断 HTTP 吞吐、连接尾延迟或阻塞任务的公平性。

### 同进程加入历史版本

在另一个目录检出要对照的版本，使用相同的 Rust 工具链运行 `cargo build --locked --release --lib`。若对照版本与当前版本号相同，可以在单独的 PowerShell 进程中先设置 `$env:RUSTFLAGS='-C metadata=courierust_pool_before_next'` 再构建对照库，以区分 Rust crate 标识。把生成的 `libcourierust.rlib` 的绝对路径赋给 PowerShell 变量 `$baseline`，然后在当前仓库根目录用默认编译参数运行以下命令。旧版本需要提供 `ThreadPool::with_size` 和 `spawn`。

```powershell
$artifacts = cargo rustc --locked --manifest-path .\benches\pool\Cargo.toml --profile bench --bench pool --message-format=json -- --cfg pool_baseline --extern "before=$baseline"
if ($LASTEXITCODE -ne 0) { throw "Benchmark build failed" }
$exe = $artifacts | ForEach-Object { $_ | ConvertFrom-Json } |
    Where-Object { $_.executable -and $_.target.name -eq 'pool' } |
    Select-Object -ExpandProperty executable
& $exe
if ($LASTEXITCODE -ne 0) { throw "Benchmark failed" }
```

历史版本的输出标为 `engine=baseline`。记录其提交号、工作树状态、编译器、CPU、系统与完整输出。建议独立运行多次，先计算每次运行的中位数，再报告这些中位数的中位数和范围。范围反映本机波动，不能用作置信区间。

## 运行与复核

Windows 在仓库根目录运行，需要 Rust 工具链和 Git Bash。protobuf 编译器由锁定的构建依赖提供。

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/run_protocol_comparisons.ps1 -Requests 128 -Repetitions 4 -Warmup 8
```

脚本先构建，再串行运行六个 release suite，避免编译抢占测试资源。它从 Cargo JSON 产物中读取实际可执行文件路径，不猜测旧文件。失败或超时会保留日志、写出报告并使脚本失败。默认输出 `target/protocol-comparison`：

| 文件 | 用途 |
| --- | --- |
| `REPORT.md` | 对照表、逐轮结果、样本数、退出状态、未运行项 |
| `*.log` / `*.stderr.log` | 原始数据和诊断，不能只保留最快一次 |
| `suite-status.json` | 每个 suite 的退出码；成功行不能覆盖失败 |
| `benchmark-environment.log` | UTC、OS、CPU、工具链、Git 状态、参数、锁文件哈希 |
| `source-sha256.txt` | 工作树文件哈希，包含未提交修改 |
| `benchmark-dependencies.json` | Cargo 解析的依赖版本及来源 |
| `build-artifacts.jsonl` | 本次构建产生的可执行文件及编译信息 |
| `suite-timing.json` | 各 suite 的实际开始时间与耗时 |

独立运行完成后，用 `powershell -File scripts/summarize_protocol_study.ps1 -Directory target/protocol-study` 生成 `statistics.json`。汇总要求至少两次运行、源码清单一致、所选 suite 一致且全部成功、每个有效配置的重复数一致；失败日志不能截取成功行后混入排名。输出保留每次运行的中位数及范围，不将范围当作置信区间。

单独运行协议：

```bash
cargo +1.98.0 bench --manifest-path benches/Cargo.toml --locked --bench grpc
cargo +1.98.0 bench --manifest-path benches/Cargo.toml --locked --bench tls
WS_BENCH_SECTION=compare cargo +1.98.0 bench --manifest-path benches/Cargo.toml --locked --bench ws
cargo +1.98.0 bench --manifest-path benches/Cargo.toml --locked --bench compare
cargo +1.98.0 bench --manifest-path benches/Cargo.toml --locked --bench interop
cargo +1.98.0 bench --manifest-path benches/Cargo.toml --locked --bench client_allocations
cargo +1.98.0 bench --manifest-path benches/Cargo.toml --locked --bench client_peak
```

`client_allocations` 在 HTTP/1 回环连接上测量调用线程从 `Client::execute` 到收集响应体的分配。每组预热 3 次，随后采集 9 次，按分配次数、累计申请字节数、单次申请至少 1 MiB 的次数依次排序，输出居中的整条记录。`realloc` 按新申请大小计数。请求构造、服务端线程和连接预热均不计入结果。所有请求首次尝试即成功，重试组测量启用策略的额外开销。累计申请字节数与峰值存活内存应分开解读。

每组 HTTP 请求都通过服务端的 `connections_accepted` 计数验证连接复用。明文 HTTP/1.1 请求结果以 CSV 写入标准输出。以下四项采用相同的采样方式，结果写入标准错误流。

| 记录 | 计量范围 |
| --- | --- |
| `CODEC\|case=hpack_decoder_new` | 构造 `Decoder::new(4096, 65536)` 的堆分配。静态表及后续解码不计入该项。 |
| `TLS\|case=clone_one_root` | 克隆包含一张 DER 证书的 `RootStore`，不修改克隆后的信任库。 |
| `TLS\|case=clone_identity` | 克隆已验证的 `Identity`，其中包含一张 Ed25519 证书和对应的私钥。PEM 解析和证书密钥匹配校验在测量前完成。 |
| `TLS\|case=pooled_https_h1_get` | 在已验证证书并协商 `http/1.1` 的本地 TLS 连接上执行 GET，响应体为空。初次握手发生在预热阶段。 |

`client_peak` 在客户端进程中按 Rust 全局分配器收到的布局大小统计存活字节数。成功分配时增加计数，释放时扣减，`realloc` 成功后按新旧大小的差值调整。每次发送 1 MiB PUT 前先构造请求并记录当前值，从 `Client::execute` 至收集完响应体期间的最高值减去该值，即为该次请求的额外堆内存峰值。该指标不含分配器元数据、移动分配时的内部临时副本和内核缓冲区，不能用于推算进程 RSS。

服务端在子进程中只接受一条回环连接，逐次核对方法、长度和正文的每个字节。启用和关闭重试分别预热 3 次、采样 9 次，首次尝试均成功。CSV 中的 `min_extra_live_bytes`、`median_extra_live_bytes` 和 `max_extra_live_bytes` 分别为 9 个峰值的最小值、中位数和最大值。比较版本时应使用同一份基准源码、工具链、构建参数和分配器。

`BENCH_REPETITIONS` 设置进程内重复次数。gRPC/TLS 默认每行测量至少 1 秒，使用 `BENCH_DURATION_MS` 调整；只有显式设为 `0` 才以 `BENCH_REQUESTS` 限定调用数。其他 suite 仍使用请求数预算，不能把它们写成定时负载。gRPC/TLS/WS 用 `BENCH_WARMUP`，预热不计时；HTTP 对照保留各用例自己的预热逻辑。HTTP 大请求诊断默认每轮至多 32 次。`h3` 诊断使用 `BENCH_RUNS`，与矩阵的重复参数不同。运行环境和日志 `META` 是实际配置依据。

独立进程重复和大响应扫描：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/run_protocol_study.ps1 -Runs 5 -DurationMs 1000 -Requests 128 -Repetitions 4 -ResponseSweep
```

每次运行分别保存六个 suite 的报告，不把进程内重复冒充独立实验。`suite-timing.json` 保留开始时间及包含预热、连接建立和退出的进程总时长；行内 `elapsed_ms` 才是该负载的计时区间。`BENCH_RESPONSE_SWEEP=1` 增加 256 KiB、384 KiB、512 KiB、768 KiB、1 MiB、2 MiB、4 MiB 的 H1/H2 响应，保持同对端和完整字节校验。每组 HTTP 对照结束时关闭对应服务端。

### TLS 记录层

下面的常规对照命令固定 rustls-aws-lc 服务端、证书与主机名验证、ALPN `courierust-benchmark` 和 AES-128-GCM。TLS 1.2 使用 P-256，TLS 1.3 使用 X25519。完整握手包含 TCP 建连，禁用会话恢复。回显使用已建立的连接。常规回显请求先写四字节长度和正文，服务端按长度读取并回传正文。独立记录诊断使用预先约定的字节数，省去长度前缀，因此 64 KiB 正好对应四条完整记录。评估 HTTPS 需要实际的端到端请求，不能把明文 HTTP 与 TLS 回显的分位数相加。

```bash
BENCH_SERVERS=rustls-aws-lc BENCH_REPETITIONS=4 cargo +1.98.0 bench --locked --manifest-path benches/Cargo.toml --bench tls
BENCH_TLS_DIAGNOSTICS=1 BENCH_REQUESTS=128 BENCH_REPETITIONS=3 BENCH_WARMUP=8 cargo +1.98.0 bench --locked --manifest-path benches/Cargo.toml --bench tls
```

`BENCH_TLS_DIAGNOSTICS=1` 单独测量回显、客户端单向发送及客户端单向接收，均使用预热后的连接。载荷为 1、4、16、32、64、256 KiB，另测 16,380、16,383、16,385 和 16,388 字节。诊断默认覆盖两种客户端与两种服务端的全部组合。每次只改变一端。`complete_wall_ns / requests` 给出两端完成整轮传输的平均耗时，常规矩阵另报单次操作的分位数。

每轮各记录客户端和服务端的线程 CPU 时间、墙钟时间、Rust 分配次数及累计申请字节数。Windows 另报线程周期，短轮次的 CPU 时间可能因系统计量粒度而取零。`socket_read_sizes` 与 `socket_write_sizes` 按 `字节数:次数` 记录实际传输字节。计数界面为 `TcpStream` API。读写墙钟时间包含等待对端，外部原生库的分配不计入 Rust 全局分配器统计。性能对照使用关闭记录诊断的 `tls` 矩阵。

gRPC 的自定义 tonic incoming 流逐连接设置并读取验证 `TCP_NODELAY`。正常比较强制开启；单独运行 `grpc` 时可用 `GRPC_SERVER_NODELAY=0` 做控制实验，不能将这种配置的不对称结果列入公平排名。没有同环境抓包及时间线，不能仅凭约 40 ms 的延迟认定是 delayed ACK。

gRPC 流式用例默认每次 RPC 有四条消息，`bytes` 是单条业务 payload 长度，`requests` 是完成的 RPC 数，不是消息数。TLS 完整握手包含 TCP 连接、socket 设置及握手验证；记录回显在已建立连接上计时，`bytes` 是单方向应用长度。WS 一次请求是一次完整回显。

### HTTP 与 gRPC 诊断

```bash
BENCH_H1_ONLY=1 BENCH_REQUESTS=2500 BENCH_PARALLEL_REQUESTS=4096 BENCH_REPETITIONS=2 cargo +1.98.0 bench --locked --manifest-path benches/Cargo.toml --bench compare
COURIERUST_H1_TRACE=1 BENCH_H1_TRACE_CASES=1 cargo +1.98.0 bench --locked --manifest-path benches/Cargo.toml --bench compare
BENCH_H2_CAPACITY_SWEEP=1 BENCH_REQUESTS=512 cargo +1.98.0 bench --locked --manifest-path benches/Cargo.toml --bench compare
BENCH_GRPC_UNARY_SCAN=1 BENCH_DURATION_MS=300 BENCH_REPETITIONS=4 cargo +1.98.0 bench --locked --manifest-path benches/Cargo.toml --bench grpc
BENCH_GRPC_UNARY_PHASES=1 BENCH_REQUESTS=1536 BENCH_REPETITIONS=4 BENCH_WARMUP=16 cargo +1.98.0 bench --locked --manifest-path benches/Cargo.toml --bench grpc
COURIERUST_H2_DATA_TRACE=1 BENCH_GRPC_TRACE=1 BENCH_GRPC_UNARY_SCAN=1 BENCH_REPETITIONS=32 cargo +1.98.0 bench --locked --manifest-path benches/Cargo.toml --bench grpc > grpc-unary-trace.log 2>&1
python3 scripts/grpc_message_timings.py --unary-rounds 32 grpc-unary-trace.log
COURIERUST_H2_DATA_TRACE=1 BENCH_GRPC_TRACE=1 cargo +1.98.0 bench --locked --manifest-path benches/Cargo.toml --bench grpc > grpc-trace.log 2>&1
python3 scripts/grpc_message_timings.py grpc-trace.log
```

- HTTP/1.1 服务端只配对 `layer=server`、同一载荷、单 worker 的 reqwest 行。客户端只配对 `layer=client`、同一 Hyper 服务端的 1 KiB 单 worker 和 8 workers 行。`compare` 显式使用四个服务端工作线程。进程内的重复合并到一行，独立进程的结果应分开保留。阶段诊断另测事件驱动和阻塞驱动，`worker_queue_ns` 独立于 `read_to_written_ns`。`COMPLEXITY_FAMILY=connections` 测量空闲保活连接内存，`concurrency` 核对正常请求延迟、低速发送和两个驱动的 408 响应。
- HTTP/2 扫描 1、16、64 KiB，限制 1、2、4 条连接，Hyper 通告 4、8、16、32 条并发流额度，负载使用 4、8、16、32 个工作线程。在途流峰值包含预热。等待队列峰值和已获准请求的累计等待时间取预热后。排队时间从驱动将请求移入待分配队列开始。
- gRPC 诊断固定 tonic 服务端。脚本按 DATA 帧字节偏移关联每条 1 KiB 请求消息入队、最后一个字节被传输层接收、对端解码和最终状态。线程共享单调时钟。同一批写入中的消息可共享完成时间，写入返回与对端读取也可能因线程调度而交错。
- `BENCH_GRPC_UNARY_SCAN=1` 在 1,024、16,376、16,377、32,759、49,143、65,526、65,527、65,536、98,304 字节对照两个客户端。65,536 字节加上 protobuf 字段和 gRPC 头共 65,545 字节。在默认帧长下需要四个完整 DATA 帧和最后 9 字节。`--unary-rounds` 核对双向 DATA 字节、请求结束、响应头与尾部及每档轮数。`body_requested_bytes` 只统计调用线程读取首条消息期间向 Rust 分配器累计申请的字节，排除后续 protobuf 解码和独立驱动线程。
- `BENCH_GRPC_UNARY_PHASES=1` 关闭逐帧日志，在同一 tonic 处理器入口记录已完成请求解码的时间。`to_handler` 包含客户端准备、请求传输、调度和服务端解码，`from_handler` 覆盖余下处理、响应传输、客户端解码和完整校验。每轮 `BENCH_REQUESTS` 为 1 至 2,048，按实际样本单独计算 `total`。各段分位数不能相加。诊断和普通对照分进程运行。
- WebSocket 复杂度测试在复用缓冲区的掩码编码路径上校验线路字节，并要求预热后的新增分配为零。

### HTTP/3 跨机矩阵

在两台 Linux 自托管运行器上调度 `cross-machine.yml`，设置 `http3_only` 与 `server_host`，并允许客户端访问服务端的 TCP、UDP 18084。客户端经本地 UDP 中继访问远端。QUIC 仍验证测试证书与 `127.0.0.1` 的身份，握手使用同一端口的 UDP。

矩阵使用 1、8、32 个工作线程，分别测量每请求新建连接和单连接复用。中继在两个方向施加指定延迟和随机丢包，逐轮报告收到和丢弃的数据报数量。客户端同时记录 QUIC ACK 推导的 RTT 和判丢数。RTT 含对端 ACK 延迟，判丢数按 QUIC 恢复逻辑统计。失败轮次保留错误和中继计数。跨机与同一客户端运行器上的回环对照使用相同矩阵，分别保存原始记录。

服务端验证客户端的 TLS Finished 后启用 1-RTT 密钥。服务端丢弃提前到达的应用数据包，等待发送端按 QUIC 恢复机制重传。[RFC 9001 §5.7](https://www.rfc-editor.org/rfc/rfc9001.html#section-5.7)

## 定时复测与持续传输

定时模式在完成当前操作、校验正文和最终状态后检查预算，不会在半个 RPC 中截断结果；阻塞操作仍由协议超时终止。因此实际 `elapsed_ms` 可以略超过 `target_ms`，`requests` 是实际完成数。汇总按预算分组，不按实际完成数分组。计数模式用于快速检查，不适合据此解释几个百分点的差距。

每行最多保留 2,048 个延迟样本，使用固定种子的 reservoir sampling 覆盖整个计时区间；分位数是样本估计，不是所有请求的精确分位数。`WINDOW` 保留约一秒一段的完成数、耗时、吞吐和最后一个不足一秒的窗口；窗口在计时结束后输出。`started_unix_ms` 加 `offset_ms` 可与资源日志对齐。`*.resources.json` 约每秒记录整个基准进程的累计 CPU 时间、工作集、私有字节、线程数和句柄数，包含两个客户端及服务端，不能用于单独归因某个服务端的 CPU。

gRPC/TLS 的独立运行交替服务端顺序，进程内交替客户端顺序。HTTP 仅在配对比较中交替双方，服务端组顺序固定。脚本拒绝覆盖非空证据目录，并保留失败、超时和所有重复。下面的聚焦运行只选择 gRPC；省略 `Cases`、`Bytes`、`Servers` 则运行该 suite 的完整矩阵。过滤值拼写错误会失败。

```powershell
./scripts/run_protocol_study.ps1 -Runs 5 -Suites grpc -Cases 'ClientStream,Bidi' -Bytes 1024 -DurationMs 5000 -Repetitions 2 -OutputDirectory target/grpc-duration
./scripts/summarize_protocol_study.ps1 -Directory target/grpc-duration
```

TLS 完整握手的 `bytes` 为 `0`。同时测握手和 64 KiB 回显时，应使用 `-Cases 'full_handshake,record_echo' -Bytes '0,65536'`；只选 `65536` 会排除握手。完整握手不断建立新 TCP 连接，独立进程也共享主机的临时端口和 TIME_WAIT 状态。Windows 复测曾因 `10048 / AddrInUse` 失败，这不是 TLS 记录层错误。可显式使用 `-CooldownSeconds 60` 在独立运行间冷却，并在 `study-settings.json` 中保留间隔；具体间隔需结合主机状态，不能保证所有负载都不耗尽端口。脚本不自动重试失败或修改系统网络配置。

TLS 测试对端通过取消信号停止等待连接，不再新建 TCP 连接唤醒监听线程，避免端口不足时清理过程再次失败并卡住。失败批次保留原始退出码；有人工干预的运行应记录 `intervention.json`，汇总器会拒绝将它作为正常重复。

可用 `-StreamMessages 64 -ReadDelayMs 1` 增加每次 RPC 的消息数，并在双方客户端的每次流式接收前施加消费延迟。该延迟属于负载本身，不应与零延迟结果混合排名；同步和异步定时器也可能有不同粒度。每条返回消息校验顺序和正文，最后必须读到成功状态。请求仍是预先准备后上传，当前 Courierust 服务端仍会收集请求体；这不是交互式全双工能力或有界内存证明。

这些脚本依然产生闭环本机流量。增加运行时间不能替代跨机网络、外部恒定到达率、长时间 fuzz、故障注入或独立安全审计。吞吐曲线与 CPU/内存同步变化只是线索；若没有调用栈或受控实验，不把相关性写成根因。

## 结果判读

1. 先看 suite 退出状态，再看行状态和完成数。`not_available`、诊断行、缺失日志不能参与“更快”的结论；失败不能换成空正文或成功计数。
2. 固定 server、协议、载荷、并发和安全策略，再比 client；比较 server 时固定 client。不能选择不同对端或关闭一方证书校验。
3. gRPC/TLS/WS 保留每轮并轮换客户端顺序。HTTP 保留现有的多轮合并统计，不能当成独立单轮样本。没有跨协议总分。
4. 分位数用 nearest-rank。并发采样采用一个全局上限并分配给 worker。少于 1,000 个样本时 p99 标为探索性；超过门槛也不是置信区间或稳定性证明。
5. 这是闭环 loopback 负载，没有 coordinated-omission 校正；等待响应会漏掉开环过载的排队效应。不能直接推导线上 p99 SLO、容量和故障恢复时间。
6. 测量时停止编译、扫描和其他压测，保留环境及多次独立运行。跨机结果还需网络、CPU 配额、电源策略和丢包/延迟模型。

## 独立对照发现的错误

- 指纹 ClientHello 的两个 GREASE 扩展可能重名，rustls 拒绝握手。现保证类型不同，回归覆盖 256 种重复随机字节输入。[RFC 8446 §4.2](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.2)
- TLS 应用数据曾按密文容量分片，使大包超过 16 KiB 明文边界。现按明文上限切分，每条记录检查密钥预算，写入失败后终止流。[RFC 8446 §5.1](https://www.rfc-editor.org/rfc/rfc8446.html#section-5.1)
- gRPC unary 现在消费最终状态并拒绝多余消息；首条响应后的错误和 deadline 由最终 trailers 传递。`grpc-timeout` 小时换算、非整数秒精度、ASCII/位数校验也已修复。[gRPC HTTP/2 协议](https://github.com/grpc/grpc/blob/master/doc/PROTOCOL-HTTP2.md)
- H3 下载路径、字节计数和错误处理已校正；WS 使用实际连接的 NODELAY，流水线等全部响应后才停表，重复测量取真实中位数。
- HTTP/2 会先发送已就绪的流式请求数据，再进入 socket 读取；每批限制消费消息数。请求数据源错误会重置对应流并传回调用者，不能把已发送前缀当作完整请求成功处理。

## 生产采用边界

通过测试只说明已覆盖用例满足断言。自研 TLS 密码实现、H3 复杂网络行为、gRPC 请求缓冲和无界消息通道，不能凭本地吞吐量宣称达到成熟实现的全部能力。这里没有独立安全审计证明或“零漏洞”认证。

HTTP/2 客户端和服务端共用 socket 就绪等待，`Body::Stream` 的数据和结束通知直接唤醒驱动；原始 `Body::Channel` 保留 5 ms 轮询回退，部分帧读取也保留有界超时。每条 HTTP/2 连接仍有驱动线程，并新增一对本地通知 socket，不能将此路径描述成单 reactor 管理所有连接。请求缓冲、无界通道和慢消费者的内存上界仍需单独评估。

AES-GCM 在支持 PCLMULQDQ 的 x86_64 上使用无查表的字段乘法，其他 CPU 保留逐位实现。标准向量、全部基向量组合和部分块差分测试验证算法一致性；这不是密码实现整体的独立审计。加速结果必须注明 CPU 特性，不能外推为 ARM 性能。

这次 GHASH 改动也没有消除 AES 其他路径的侧信道风险：当前 AES 软件轮函数和密钥扩展仍有依赖秘密数据的 S-box 查表。不能把硬件 GHASH 或 AES-NI 的局部属性写成整个 TLS 实现的恒定时间保证；这些路径仍需整改及独立密码审计。

HTTP/2 `SETTINGS_MAX_CONCURRENT_STREAMS=0` 现在阻止新流；此前将其作为“无限制”不符合 [RFC 9113 §6.5.2](https://www.rfc-editor.org/rfc/rfc9113.html#section-6.5.2)。默认无实际约束使用 `u32::MAX`，显式配置零的调用方应检查这一行为修正。

发送窗口耗尽时，空 DATA 的 `END_STREAM` 和 trailing HEADERS 仍须能够发送；它们不消耗流控额度。回归测试覆盖连接窗口为零、流窗口为零或负数，以及最后一段 DATA 恰好耗尽额度的情况。客户端和服务端的 channel 适配器共用按剩余缓冲容量分段入队的实现，保留未接收的后缀；服务端不再因入队失败而丢弃已取出的数据。此处限制的是传输发送队列，并没有把无界生产者通道变成端到端有界通道。

H2 在 socket 拒绝写入后先刷新旧批次，再编码新帧。此前缓冲写入器刷新旧尾部失败时尚未接收新数据，而连接层误以为新数据已被保留并清空了暂存，造成丢帧。回归测试以连续拒绝写入、期间追加多个流、随后恢复的顺序验证完整线缆字节；不依赖操作系统偶发超时来触发。

等待对端流名额的请求也执行超时预算，队列后方的短期限请求不会被前方请求遮挡。H1 已知长度正文直接读入最终分配，保留预读字节和下一条消息的边界；截断或读取失败不会把预先初始化的尾部作为正文返回。

H1 每次最多初始化并读取 64 KiB，不在第一次接收前初始化整个大正文。正文构建仍有分配，转成当前 `Bytes` 的共享存储仍有复制；这条路径不能称为端到端零拷贝。整块预初始化的候选实现曾在 4 MiB 复测中退化，未作为最终实现保留。

发布证据应包含 MSRV/stable 检查、Linux/macOS/Windows 测试、独立互通、持续 fuzz、长时间资源稳定性、慢读写与取消测试，以及部署环境负载结果。每项保留日志、版本和退出状态；未执行的项目不能补造结论。

HTTP/2 调度器现在对增量流和非增量流都记账，连接每次消费一个调度项，仅在仍有可发送数据时重新入队；优先级更新不会创建未就绪项。回归覆盖 10,000 次入队/出队、增量流防饥饿，以及 1,000 轮持续上传。帧大小超过配置 quantum 时仍能前进。这修复调度状态错误，不代表已经解释所有 gRPC 吞吐波动。

gRPC 服务端对未压缩消息使用收集正文的共享切片，去掉整段正文和逐消息的重复复制；压缩消息仍单独分配解压结果。服务若长期保留其中一条切片，也会保留该请求的整个正文存储。请求缓冲与每 RPC 线程创建的架构没有因此消失。

64 条消息的 Bidi 检查曾抓到末条消息重复，原始 HTTP/2 字节也包含重复 DATA。明文 H2 现在使用非阻塞 socket 和就绪通知；阻塞发送超时会结束连接，不能把无法确认的发送结果重试成重复字节。[Winsock 对 SO_SNDTIMEO 的说明](https://learn.microsoft.com/en-us/windows/win32/winsock/sol-socket-socket-options)明确指出，超时后的连接状态不确定。TLS 保留原有写入期限，不再将 5 ms 的读取轮询间隔同时设为写入期限。

客户端在收到初始 SETTINGS 后才分配新请求流，避免依靠阻塞读取的偶然等待来获得并发限制。H2 接收额度按实际消费量返还，关闭流不会再次返还已经记账的字节；小窗口也能及时发送 WINDOW_UPDATE。回归分别检查发送超时不可重放、额度守恒、部分消费、padding 和小窗口进展。

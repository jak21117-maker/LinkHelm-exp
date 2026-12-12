# LinkHelm-exp v0.7.7 — 统一会话结束归因、DNS 修复与可选 TCP I/O 复用

## 基线与边界
- 输入：用户上传的 `LinkHelm-exp-v0.7.6-source.zip`（SHA-256 `bb10f2a2b357e90a1f5842b51d0a09a0ea3cbaedb3da9e6c96fa7f724d078b8b`），以及上一轮 v0.7.6 日志/审计报告。旧现场日志没有启用 TcpIoMux，DNS fail=8、target timeout=1，不能归咎于 WSAPoll；不能仅凭累计数确定 8 次 DNS 失败的全部原因。
- Windows v0.7.7、Android v0.7.7 / versionCode 112。生产构建目标、安装 allowlist、第三方 AAR/驱动/DLL、认证、线协议、捕获过滤器、NAT/回注算法、系统路由/DNS 操作、手机 Wi-Fi Direct/签名工具链均不新增或更换。Android 原 SOCKS5 接纳和 Pipe 转发不重写；只新增 quota-balance 诊断并升级版本。
- 不引入 QUIC、自建流帧、WFP、TUN、HTTP/2、外部包或监听端口。不将多个业务流拼进一个 TCP 连接。LinkCoord 仍只协调现有接纳/生命周期、观测健康与诊断，不负责拨号、自动重连、自动切换网络或收发业务字节。

## 已集成修改
1. `deadline_recv.h`（生产与测试共用）及 `exp_socks5.cpp/.h`：绝对单调时钟截止时间控制 DNS 长度/正文的累计读取。一次 1000 ms select/poll 等待片到期后继续等，真实读超时、EOF、socket error、显式 Stop 取消分别返回；保存实际错误码及已收字节数。保留已有 socket 所有权。读操作的 Stop 观测在等待片边界，不能取消已经进行的原 SOCKS5 dial/auth/CONNECT；没有声称整个 query 在任意 OS/provider 情况下严格 20 秒内返回。
2. `exp_engine.cpp` DNS：区分查询终态和尝试计数；旧 `ok/fail` 仍保留，显式取消、有效 DNS RCODE 非零、接纳拒绝分开计数。缓存注入失败独立；本地 AAAA 抑制成功归 local。原 endpoint-keyed DNS pool、缓存校验、UDP reply injection 与至多一次 stale-pool 补偿保留。选择初始 **3 秒池复用响应窗口**（未经实机调优），不超过原 20 秒读取截止时间；fresh 读取使用剩余时间，避免静默池连接耗尽所有时间。总截止时间到达或 Stop 后不启动新尝试；原 fresh dial/auth/CONNECT 预算不变，可能本身跨过读取截止时间。没有新增 TCP 业务重拨或协议重连。受限日志含 gen/qid、resolver、pooled/fresh、attempt、stage、WSA、字节和耗时；不记录完整 DNS 域名或认证凭据。
3. `link_coord.h` / `exp_engine.cpp`：保留 TCP/DNS/UDP admission gate 和现有预算；新增跨协议终态分类。旧 Pump 记录第一处真正的 recv/send/half-close 错误，之后 sibling shutdown 不覆盖原始原因；显式停止取消与正常结束分离。TCP 每个已 CONNECT 且发布成功的会话最终进入 clean/cancel/socket/poll/handoff 之一；拨号失败仍属于独立拨号计数。target fail 默认采用单独限频类别（首条/30 秒），不改变目标连接结果或自动重拨。TCP 成功 send 才累计转发字节，不再把尚未写出的缓冲数据计为已发送；这不等于已获对端应用确认。
4. `tcp_io_lane.h`：继续使用原 v0.7.6 真正本地 I/O 复用：Windows WSAPoll 单 worker / Linux poll 测试，最多 16 独立已 CONNECT socket 对、双向 32 KiB 有界缓存，原握手、半关闭、背压、部分写入和失败隔离策略不变。Start/Stop 串行，启动检查没有上代残留并重置计数。`bypass_closed/full/setup` 仅表示未接管且可用旧 Pump，`unusable` 表示阻塞模式恢复失败（单流终止），`errors` 只含已接管流错误。记录阶段/方向/系统错误码/revents。系统 poll 错误停止新接管，新流继续旧 Pump；已接管的活动流不能无损回放或迁移。实际网络故障仍会产生错误，绝不人为改成成功。64 条固定近期事件环由已有 stats/Stop owner 排空，避免 lane 同步写日志；FlowLog=0 保留异常事件、FlowLog=1 同时记录正常事件，溢出显示 overwritten，累计数仍完整。记录 dst、CONNECT 耗时、总历时与实际 send 字节。
5. UDP：内部可重建状态由 `kUdpFailed` 更名 `kUdpInactive`，所有读写/重建条件同步更新；状态存量与握手失败累计数分离。结束原因 stop/idle/control close/recv error/timeout setup/associate fail，真实 recv 与 ctrl 终止保存错误码，0 可表示对端 EOF 或未取得系统错误码。原 UDP worker、队列交接、datagram 驱动的关联重建和退避不变；并未另加统一重连逻辑。
6. 代次：在已排空条件下创建新 EngineStats，清零日志限流计时器。Lane Start 清零自身累计计数；实时统计是独立采样，可能瞬时不对齐，完整排空后核对恒等式。手机诊断 quota-balance = reservedSlots - activeConnections - udpReservedSlots，应为 0；原双名额口径不变。

## 本机真实测试
- 环境 Linux，g++ C++17 / JVM Kotlin；命令 `bash tests/run_local.sh`，完整执行成功。新增头文件与生产共享，非伪造结果。`tests/coord_test.cpp` 12 组 PASS（含 2700 决策组合、12000 并发接纳、100 轮关闭、100 轮 UDP queue 交接、第一错误保留、DNS/UDP 分类、64 条 ring 溢出和 800 次并发事件）。
- `tests/tcp_io_lane_test.cpp` 6 组 PASS：16 个真实 loopback TCP 双向会话同时传输二进制数据，逐字节一致、慢读背压/部分写/EOF/半关闭；满载仍可使用原 socket；非阻塞切换失败恢复；真实 RST 隔离并验证错误详情；Stop、迟到交接拒绝、完整计数对账；同一 Lane 对象重启清零并完成新业务。测试使用 POSIX poll，不是 Windows WSAPoll 实机证据。
- `tests/deadline_recv_test.cpp` 7 组 PASS：延迟 1300 ms；两片间隔 1200 ms；1500 ms 总截止时间；部分数据后 EOF；真实 TCP RST / native errno；静默池读取 3 秒退出后 fresh 回环模拟利用剩余 deadline；停止取消等待读取约 1 秒。最后一个池场景验证共享 deadline/read helper，不等于 Windows DnsWorker + WinDivert 完整链路实测。
- 三组 C++ 测试均以 `-fsanitize=address,undefined -fno-omit-frame-pointer` 重新编译运行，退出码 0。不是 ThreadSanitizer，也不是 Windows 全工程 sanitizer。
- Android JVM：原真实 SOCKS5 回环 8/8、主辅监听 10 轮共 120 次混合接纳竞争通过，统计没有超额/负数，结束归零；测试包含独立 JVM Selector 实验，Android 生产端仍使用原 Pipe。编译存在三条既有 warning；使用原测试 Log/SystemClock shim，不是 APK 或真实手机 Wi-Fi Direct 测试。
- 原始测试输出保存在 `LOCAL_TEST_v0.7.7.txt`；命令见 `tests/run_local.sh`。Windows CI/本地 CMake 测试目标增加 `deadline_recv_test`，仅 `LH_BUILD_TESTS=ON`；不进入发布包 install 清单。

## 实机验收（用户沿用原打包工具链）
1. 默认 `TcpIoMux=0`，启动日志必须有 `[coord] TCP I/O requested=0 effective=legacy (TcpIoMux=0)`。首先验证正常网页、下载、视频、UDP、DNS、手动 Stop，不把日志故障强行压成零。
2. EXE 同目录的真实 `exp_policy.ini`（不是 .example/.txt），在已有 `[LinkHelm-exp]` 节加入或修改：

```ini
[LinkHelm-exp]
TcpIoMux=1
CoordShadow=0
FlowLog=1
StatsIntervalSec=10
FastHandshake=0
```

手动断开再连接后生效；无在线迁移。正常启动应见 `TCP I/O multiplexing enabled: requested=1 effective=WSAPoll`，随后 `accepted` 增加才证明实际接管。`TRANSPORT active=legacy` 仍表示 SOCKS5 线协议，与 I/O 调度模式不同。统计出现 `TCP end clean/cancel/socket/poll/handoff`、`DNS terminal`、`DNS attempt`、`UDP phase .../inactive`、`UDP end`，便于分层归因。
3. 同手机同场景做 A/B；超过 16 会话验证 `bypass_full`，其它流不受影响。真实业务错误可出现，不能仅看 fail 累计值或把 165 秒不同负载样本直接比较。验证 10 轮手动 Stop、`active=0`、各 budget 归零；排空后 lane `accepted=completed+errors+cancelled`，`bypass=bypass_closed+bypass_full+bypass_setup`；unusable 独立。DNS 查询终态成功/失败与尝试计数不同；admission reject 与 cancel 不进入 fail。UDP inactive 与累计 handshake fail 不同。
4. 短时上游不可达：健康探测只能提示，不得自动 Stop/Connect。发现载荷错误、遗留资源、旧路径受影响时，手动 Stop 后改回 `TcpIoMux=0` 再连接。诊断结束后可恢复 `FlowLog=0` / 30 秒统计。不要修改其他策略来掩盖错误。

## 未验证及决策说明
- Linux 环境无 Windows SDK、MinGW/Wine、WinDivert 实机、Android SDK 或真机；未执行 Windows 全工程编译（含 exp_selftest/relay_policy_test）、真实 WSAPoll、WinDivert、APK 构建和 Wi-Fi Direct 联合测试。新 C++ 共享组件和 Android 核心 JVM 源码已测试，Windows 集成代码已检查但仍需用户工具链编译验证。这是源码候选版，不是已实机验证的发行版。
- 3 秒 pool 窗口、64 条 ring、16 流/32 KiB（后两项复用容量承自 v0.7.6）是保守工程选择，不是吞吐最佳值。真实 DNS upstream 的尾延迟、DNS slot 占用、极高 UDP 输入和异常驱动停止必须实机检查。Stop 对 DNS wait 可较快取消，原 dial/auth/CONNECT 仍可能占用较长时间；不承诺所有停止在一秒内完成。未实测 CPU、速度、能耗增益。真实 socket/provider/上游故障无法保证活动流不断；不会由 LinkCoord 发起重连。
- 此版本不调整手机 15s upstream 或 PC 18s CONNECT 预算，不尝试隐藏 10051/target timeout，不扩大 lane 接管容量，不修改 WinDivert 捕获/NAT 算法。更早的失效历史附件不影响本次：本次准确的 v0.7.6 基线仍可读取，无需重传。

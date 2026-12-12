# LinkHelm-exp v0.7.6 — 双端源码候选版与本地验证

基线：本轮用户上传的 `LinkHelm-exp-v0.7.5-source.zip`。Windows UI v0.7.6；Android versionName v0.7.6 / versionCode 111。未修改签名、生产构建目标、既有 AAR/第三方包、WinDivert DLL/SYS、SOCKS5 编解码及认证、捕获过滤器、NAT 地址映射/回注算法、系统路由/DNS 配置、Android HostService/Wi-Fi Direct 接入逻辑。本版无 QUIC、无自建帧协议、无新端口或新生产依赖。

## 1. 实际改动

- `src/link_coord.h`：继续保留只读健康判断及显式 Start/Stop 接纳门；新增 TCP 生命周期分类、UDP 队列交接的纯辅助函数。既有影子分组仍可选，但不作为真实复用。LinkCoord 不拨号、不重连、不关闭会话、不处理数据包。
- `src/tcp_io_lane.h`：生产与测试共用的原生 I/O 调度器。Windows 使用 WSAPoll，Linux 测试使用 poll；单个工作线程、16 条独立已建立会话、每会话每方向一个 32 KiB 缓冲（总有效排队容量不超过 1 MiB，另有 Socket 和元数据开销）。部分写入时保留偏移，队列非空不再读源 Socket，收到 EOF 后先清空本方向缓存再半关闭对端发送方向。各流的错误独立收尾。没有新连接、没有封装头、没有多个业务流共享一条 TCP 线路。关闭仍由原 SessionFinalize 完成。
- `src/exp_engine.cpp`：在原 SOCKS5 CONNECT 成功并配置 Socket 后尝试交接；成功后原拨号 Worker 退出，调度器负责后续转发并最终回收原会话。满载、未启动、非阻塞设置失败（且恢复阻塞成功）在转发任何数据前回退原双 Pump；不会再发 CONNECT。若无法恢复阻塞模式，只结束该异常流。调度器系统级 poll 失败会结束当时实验流并关闭后续实验接纳，新流继续原 Pump；不是无损迁移。单流错误不会关闭引擎。正常模式仍使用原 Pump。每次 stats 输出 TCP dial/legacy/io/close 与 UDP init/flush/ready/failed；可选实验输出 active/accepted/bypass/errors/clean/cancelled。采样非跨协议原子快照。
- UDP：握手先写入局部 assoc，再由原工作线程在 q_mtx 下发布；端点匹配也用该锁，消除读写竞争。FLUSHING 下连续交接有界批次，并在同一锁下做空队列检查和 READY 状态切换，修复迟到包卡在 pending 的竞态。原 UDP 队列上限 8、重试 backoff、ASSOCIATE 协议、回注算法保留；极高持续 UDP 输入可能延长 flush 阶段，尚需设备压力验证。
- Stop：显式停止先关门并标记 draining，通过 WinDivertShutdown(RECV) 唤醒捕获，监听器非阻塞 select/accept，先 join 生产者再关闭监听器；已接受 Socket 恢复原阻塞模式。调度器停止并 join 后，再 shutdown 旧泵，TCP/DNS/UDP budget 全部归零后关闭 WinDivert handle、释放 DLL、清空 DNS pool。若超时则保留资源和旧代次，不允许新代开始；析构继续等安全排空，故异常驱动/长期未退出线程可能延长退出时间。WinDivertShutdown 失败时尝试 CancelIoEx，异常驱动唤醒路径未在 Windows 验证。
- Android `ProxyServer.kt`：全局与同一客户端 TCP 控制/UDP 关联名额接纳释放使用同一临界区，消除跨 Map check-and-increment 竞争；拒绝不再保留空客户端计数。停止关闭接纳，迟到已保留连接不会再登记。保持原双槽位 UDP 口径、动态配额、认证、线程池、握手、SOCKS5 处理。压力日志在锁外发送；统计名额一致，但实际 Socket 集合仍为采样值。手机转发仍用原 Socket 线程，不引入 NIO 生产改造。
- `CMakeLists.txt` 只新增 CI/手动测试目标 `tcp_io_lane_test`，不改变生产安装 allowlist；旧 Windows 自测调用增加空 lane 参数，默认策略测试补充 TcpIoMux=0 检查。

## 2. 本轮真实执行的测试

Linux 环境，未启动 Windows 虚拟机、未加载 WinDivert 驱动、未连接真实手机。C++ 的生产共用头文件与实际 Android ProxyServer/Socks5Parser 编译执行。测试流量限定本地回环；没有访问公网。

### C++ LinkCoord
命令：`g++ -std=c++17 -O2 -Wall -Wextra -Werror -pthread -fno-exceptions -fno-rtti -Isrc tests/coord_test.cpp -o coord_test`；运行退出码 0。
```
PASS health classification (10 checks)
PASS advisory matrix (2700 cases)
PASS verified IO window (5 checks)
PASS gate / caps / release / negative counter (13 checks)
PASS concurrent cap (12000 attempts, 400 slots)
PASS concurrent close/release (100 rounds, 800 workers)
PASS four fixed shadow groups (8 checks)
PASS TCP phase census
PASS UDP enqueue-during-flush / atomic READY handoff (100 rounds)
```

### C++ 真正 TCP I/O 多路复用
命令：`g++ -std=c++17 -O2 -Wall -Wextra -Werror -pthread -fno-exceptions -fno-rtti -Isrc tests/tcp_io_lane_test.cpp -o tcp_io_lane_test`；运行退出码 0。真实 IPv4 loopback TCP、16 个会话/32 个调度侧 Socket；每个会话两方向并发传输独立二进制数据（约 256 KiB/192 KiB），缩小发送缓存并设置慢读端。逐字节校验、EOF、半关闭、满载回退、失败后阻塞模式恢复、单流 RST 隔离、显式停止均通过。
```
PASS 16 real TCP pairs share one event loop; capacity bypass preserves socket
PASS 16/16 concurrent full-duplex streams, binary payloads, partial writes, EOF and half-close
PASS failed handoff restores old blocking path before stream bytes
PASS single-flow RST does not stop other multiplexed sessions
PASS explicit stop drains lane and rejects late handoff; no reconnect
```
另使用 `-fsanitize=address,undefined -fno-omit-frame-pointer` 编译相同 lane test 并运行，退出码 0，未出现 ASan/UBSan 报告。此测试不是 Windows WSAPoll 的实测，不等于 ThreadSanitizer。未做吞吐量 A/B，不能据此声称速度提高。

### Android JVM 回环
命令：`bash tests/host_jvm/run.sh`；使用生产 ProxyServer.kt、Socks5Parser.kt，仅 Log/SystemClock 为测试 shim。真实 Socket，含 TCP/UDP echo。编译退出码 0，三条既有 warning（两条 stage 赋值和一条 unnecessary safe call）。运行退出码 0。
```
PASS auth rejection releases slot
PASS four concurrent SOCKS5 TCP echo sessions
PASS two UDP associations and shared 8-slot accounting
PASS cap rejects new connection; existing TCP and UDP stay usable
PASS TCP and UDP drain to zero
PASS fresh SOCKS5 connection after drain
PASS local I/O multiplexing: one Selector, four independent SOCKS5 streams
PASS explicit host stop releases live slot
PASS 10 mixed TCP/UDP admission rounds (120 competing attempts, per-client cap 8; primary + secondary, all drain)
```
新增 10 轮真实主/辅监听口混合接纳测试，每轮 4 个已有 SOCKS5 控制连接竞争 UDP ASSOCIATE 与 8 个新 TCP CONNECT，共 120 次竞争尝试。全局 cap 32、每客户端 cap 8；采样始终核对 reservedSlots == control + UDP、cap 不超出，成功业务保持可用，结束后全部归零。

## 3. 如何打包和开启

沿用 v0.7.5 打包工具链。Windows 生产 CMake 目标与 install 布局不变，Android 仅版本号升级（及 Kotlin 代码修复）。不需要新增依赖。建议先用默认配置完成 WinDivert + SOCKS5 + TCP/UDP/DNS 验收，再开启真正复用。EXE 旁边 `exp_policy.ini`：

```ini
[LinkHelm-exp]
TcpIoMux=1
CoordShadow=0
```
已有节时只需修改两个键；不要添加重复节。默认 `TcpIoMux=0`。设置 1 后下一次手动 Connect 启用，不支持在线切换。示例启动日志：`[coord] TCP I/O multiplexing enabled: WSAPoll, 1 worker, up to 16 independent sessions, SOCKS5 unchanged`。stats 和 Stop final 包含 `TCP io active/accepted/bypass/errors/clean/cancelled`，具体数字以实测为准。若发现异常，手动断开，改回 0，再手动连接。配置关闭不改变数据协议，无需更换 Android 回退包。

建议实机测试：默认模式先复现 v0.7.5 的 196 秒日志场景；再开启复用，测试网页/视频、大文件双向传输、UDP/游戏、DNS、16+ TCP 连接时 legacy bypass；多次主动断开并观察 final active=0、ENGINE_STOP STOPPED；切断手机上游时只观察 health，不应触发自动 Stop/reconnect。比较线程数、CPU、吞吐、内存、异常关闭数，保留 A/B 日志。健康探测失败不影响既有连接控制路径；原用户手动 Connect 的初始尝试仍保留，原 DNS stale pool 的单次业务重拨及 UDP 关联自然重建仍是原数据面行为，不是 LinkCoord 自动重连。

## 4. 验证限制

本地没有可用 Windows SDK/MinGW 交叉编译器、Wine 或 Android SDK，故 Windows 全工程编译、`exp_selftest`/`relay_policy_test`、WSAPoll 具体提供者行为、WinDivertShutdown/CancelIoEx 实机语义及 APK 构建均未执行；手机 Wi-Fi Direct 联网需用户打包后验证。WinDivert DLL 已确认含 WinDivertShutdown 导出，使用的是原包附带 API；不是 Windows 编译或运行证明。无线上性能实测。实验接管后发生真实网络错误或系统级 poll 错误，不能承诺已消费字节的无损迁移或不断流；旧路径和整引擎不应因此被停止。C++ 的旧非 lane 线程创建失败处理、长期高负载 UDP 行为及异常驱动停止场景仍需要专项回归。本包是可打包测试的源码候选版，不是实机验证稳定版。

API 参考：Microsoft WSAPoll: https://learn.microsoft.com/en-us/windows/win32/api/winsock2/nf-winsock2-wsapoll ; WinDivert 2.2 documentation: https://reqrypt.org/windivert-doc.html 。

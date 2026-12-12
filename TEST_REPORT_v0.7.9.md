# LinkHelm-exp v0.7.9 — 本地回归与实机验收

基线：用户上传的 v0.7.8 完整源码。Windows v0.7.9，Android v0.7.9 / versionCode 114。本次为源码候选，不含新编译的 EXE/APK。现有 CMake、Gradle、签名、打包流程及第三方二进制保留。

## 实现及边界

- Windows `src/link_coord.h`：SessionCoordinator 串行化新会话接纳和关闭；三个协议各保留原配额。SessionLease 包含协议、代次、代次内唯一 ID 及执行者；禁止复制，支持移动，析构/显式 Release 幂等。关闭接纳后，旧代次所有租约归零才允许新代次打开。读计数接口只读。协调器必须比租约活得久，现有 Stop 排空约束继续适用。租约不是 Socket、网络协议、自动重连或计时过期机制。没有逐包/逐字节新增锁，也没有大型中心会话注册表。
- TCP：AcceptLoop 在发布会话前取得租约，TcpSession 持有租约；拨号成功后提交给 WSAPoll 或原 Pump。提交前标记执行者，接管成功沿用同一租约；回退时恢复 Pump 执行者。SessionFinalize 在 registry 移除、Socket 关闭、字节统计完成后归还；已接管会话真实失败不会自动重连或迁移。
- DNS：每个需要上游转发的 DNS worker 取得一个租约，已有本地回答/缓存命中不占 worker 名额。原 20 秒截止预算、3 秒复用连接响应窗口及原一次 stale-pool 补偿保留。
- UDP：每次 ASSOCIATE worker（包含初始化、排队 flush 和接收）持有一个移动租约，失败/取消走 RAII，关闭后归还。原有按数据触发的 UDP 关联恢复策略保留，不新增自动重连。现有 UDP worker 上限及独立协议配额不变。
- Android：控制连接与额外 UDP association 名额用幂等 SessionLease 保护；在原配额事务成功后建立对应 token，正常、错误、接纳失败及退出归还。ProxyServer 实例单次启动；HostService 本来即每代创建新实例，旧实例不得重新开接纳。目标 Socket 创建、参数设置、登记在 try/finally，登记与停止序列化，拨号后只有未停止才能发布 TcpSession。UDP bind/association 创建失败时关闭未移交的 Socket。租约是本地 token，无跨设备共享 ID，控制连接 ID 和 Windows ID 不能直接等同。
- Target Fail：非法端口 0 改为 REP=0x01 一般失败，不误计成目标拒绝；原真实超时/拒绝/无路由分类不隐藏。取消时不再发目标失败回复。手机日志含阶段、耗时、异常类、REP 及是否发送成功，控制连接的 peer TCP 源端口可与 Windows 对照。Windows 检查恢复阻塞模式返回值；失败返回真实错误，不将非阻塞 Socket 交给阻塞握手。
- Windows 独立 128 条有界拨号事件 ring，替代旧的 30 秒详细失败日志节流。周期统计和 Stop 输出，包含累计覆盖计数（本批丢失数），保留终态计数；事件详情最多 256 字节。TCP 64 条终止事件环保留。手机端日志仍通过既有 logger/Logcat。
- TCP I/O 保持 32 条独立 SOCKS5 CONNECT、单调度线程、双向各 32 KiB 用户态缓冲，不是传输级多流封装。保留满载和接管前可恢复设置错误的原 Socket Pump 回退。`TcpIoMux=0`、`StopOnLinkLoss=0` 默认不变。
- 不改 WinDivert 驱动、捕获/NAT/回包算法、路由策略、SOCKS5 认证/线协议、HTTP 独立代理协议；不引入 QUIC、自建 Mux、WFP、新第三方包。保留上一版用户手动连接时既有重试、手机启用分享时既有恢复策略；无新增运行期自动重连。

## 实际运行测试

`bash tests/run_local.sh`（g++ C++17、Kotlin/JVM，退出码 0）：

- 协调器 16 组 PASS：原 3240 种健康组合、原 12000 次并发接纳与 100 轮排空、额外 12000 次真实三协议租约申请（所有 ID 唯一、均归零）、100 轮租约关闭竞争（Close 后不能接纳）；移动、重复释放、scope exit、代次阻隔；既有 UDP 队列交接、结束归类；128 条拨号事件 ring 800 次并发写入及显式覆盖数。
- TCP Lane 7 组 PASS：32 路真实双向 TCP，32/32 载荷一致、背压、部分写入、半关闭、单会话 RST 隔离，满载 fallback 保留原 Socket，前置 handoff 失败恢复阻塞；32 条 lane callback 租约归还和额外 fallback 租约归还后全部归零，Stop 与重启统计验证。Linux poll 运行，不是 WSAPoll 实机。
- DNS 7 组 PASS：延迟 1300 ms、跨 1 秒分片、绝对截止、EOF、RST、3 秒复用池窗口、显式停止。
- Android/JVM 12 组 PASS（测试脚本的 PASS 行口径）：原 8 项真实 SOCKS5 回环/Selector；10 轮 120 次混合配额竞争；新增端口 0、注入目标超时/无路由、真实本地拒绝连接、每次失败后真实 TCP echo、停止中注入阻塞拨号被关闭且租约归零、停止后旧实例拒绝再启动；20 轮 SOCKS 主辅监听立即停止；活动 HTTP CONNECT 隧道回收和 20 轮 HTTP 立即停止。使用真实生产 ProxyServer、Socks5Parser、HttpProxyServer 及测试用 JVM shim，不是 APK。
- clang++ 三组可移植 C++ 测试使用 `-fsanitize=address,undefined -fno-omit-frame-pointer`，均通过，没有 sanitizer 报告。Windows 端 `exp_selftest.cpp` 三处直接调用生产 TcpWorker 的接口也已同步调整，未能在 Windows 编译运行。

原始输出见 `LOCAL_TEST_v0.7.9.txt`。构建环境没有 Windows SDK/MSVC/MinGW 或 Android SDK；未进行 Windows 全工程编译、WSAPoll/WinDivert 联合运行、APK 构建、Android 真机 P2P、手机上游网络、系统 ICS 或独立文件传输专项测试。C++ sanitizer 覆盖可移植模块而非整个 Windows 引擎。JVM 存在非致命编译 warning，详见输出。生产 C++ 无异常构建方式不变，线程/内存资源耗尽情况下的 std::thread 创建失败仍未单独改造；停止仍依赖原有 Windows 拨号/握手期限。

## 现场配置及验收

正常配置默认使用 Pump；先验证默认模式正常，再在 EXE 同目录创建 `exp_policy.ini`（不是 `.example`），或复制包内 `tests/exp_policy_mux_test.ini`。手动停止再连接，保证新配置加载。

```ini
[LinkHelm-exp]
TcpIoMux=1
PhoneLiveness=1
ProbeIntervalSec=10
ProbeStrikes=3
StopOnLinkLoss=0
FlowLog=1
StatsIntervalSec=10
FastHandshake=0
```

预期启动显示 `[coord] SessionLease enabled gen=... protocols=TCP/DNS/UDP`，以及 `requested=1 effective=WSAPoll`。周期统计必须看到 `accepted` 增加，超过 32 条活动会话的 `bypass_full` 正常增加而非失败。停止后检查 `SessionLease final ... live TCP/DNS/UDP=0/0/0 drained=1`。正常网络复测后关闭 FlowLog 以减少日志量。`StopOnLinkLoss=1` 仍为独立可选测试；停止可能释放捕获后使用其它 Windows 路由。

**Target Fail 验收**：保留 v0.7.8 诊断证据：上一轮 14 次 target_timeout，两个详细记录约 15 秒 Android CONNECT；并非未开启的 WSAPoll 导致。v0.7.9 修复的是非法目标分类、拨号资源/取消边界和诊断缺陷，没有证据证明会消除所有真实目标服务器超时。手机 15 秒目标拨号与电脑 18 秒 CONNECT 回复预算不变。采集同时间段 Windows `dial failed`（lease/gen、peer IP:port、dst、三阶段耗时）和 Android `ProxyServer` Logcat（peer、stage、elapsed、exception、REP、sent）；先确认手机自身上游网络/目标可达性再调整策略。不要用人为归零计数作为验收标准。

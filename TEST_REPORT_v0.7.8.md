# LinkHelm-exp v0.7.8 — 本地回归与实机验收说明

基线：用户提供的 v0.7.7 完整源码。Windows v0.7.8、Android v0.7.8 / versionCode 113。本包为源码候选，不含新编译的 EXE/APK。继续沿用原 CMake、Gradle、签名及发布流程；不增加生产依赖、协议、端口或虚拟网卡。

## 改动与边界

| 项目 | 实现 |
|---|---|
| LinkCoord | SessionCoordinator 统一管理本代次 TCP、DNS、UDP 接纳门和独立名额；实际 Socket 的关闭/名额释放仍由原执行模块负责。不是每条会话的全量中心注册表，不在逐包/逐字节路径加锁。 |
| EndpointLoss | 只累计拨号阶段网络不可达类错误，不将 TCP=0 作为断线条件；认证/上游/本地设置问题、近期验证业务 I/O、长采样间隔重置连续证据。配置默认探测间隔 10s，3 strikes，失败跨度至少 30s，近期 I/O 窗口 60s；实际确认时间还取决于探测耗时及最近成功时间。端点不可达不等于物理 Wi-Fi 已断开。 |
| Windows | 探测线程只发布状态及可选停止请求；管理线程处理停止。停止后不自动重连。X 真正退出，托盘 Hide 仍可显式选择；手动断开、退出及语言重启等待排空后再完成。原手动初次连接最多 10 次重试保留。 |
| TCP I/O | 单 worker / 32 个独立已完成 SOCKS5 CONNECT 会话 / 双向各 32 KiB，最多约 2 MiB 用户态缓冲（不含 OS 缓冲和元数据）。默认关；接管前失败或满载保留原 Socket 和原 Pump。接管后错误只结束异常会话，不保证无损迁移，不重放业务。 |
| Legacy | 移除 CoordShadow/ShadowGroups 及旧影子日志；Pump 为回退或默认模式，保留必要的旧 SOCKS5 转发。 |
| Android | HostService 异步 P2P 建组/代理发布回调检查代次和用户停止状态；停止使旧代次失效，先 detach/stop 所有者。SOCKS5 主辅监听口、辅助线程和现有 HTTP 隧道的 Socket/线程被追踪、关闭和排空；新绑定等待旧所有者排空（最多等待约 30s 后报告失败）。保留用户已启用分享时原系统服务恢复策略；明确停止后不应由旧回调恢复。 |
| 保留 | SOCKS5 协议、WinDivert、捕获过滤、NAT、DNS 池及此前 DNS 截止时间修复；不新增 QUIC、私有 Mux、WFP 或相关库。 |

## 实际执行测试

在 Linux / g++ / JVM 环境运行 `bash tests/run_local.sh`，退出码 0。脚本用当前源码及 test-only JVM shims 编译执行；不是 APK 构建。

- C++ LinkCoord 13 组：3240 种 advisory 组合，12000 次并发名额竞争，100 轮关闭，三协议接纳及重开，EndpointLoss 观察决策、UDP 队列交接、结束原因和有界事件日志。
- C++ TCP Lane 6 组：32 路双向真实本地 TCP（64 个转发侧 Socket）；载荷、部分写入/背压、EOF/半关闭；满载与接管前回退；单会话 RST 隔离；停止排空与重启计数。Linux 分支使用 poll，并未运行 Windows WSAPoll。
- DNS 7 组：1300ms 延迟、分片跨一秒、总截止时间、EOF、RST、3 秒池连接窗口及显式取消。
- Kotlin/JVM：原 8 项 SOCKS5/Selector 测试、10 轮 120 次混合配额竞争、20 轮 SOCKS 主辅监听立即停止及工作线程排空、活动 HTTP CONNECT 停止与 20 轮 HTTP 立即停止。使用生产 ProxyServer、Socks5Parser、HttpProxyServer 源码和测试环境 shim。
- 三组 C++ 同样执行 AddressSanitizer/UndefinedBehaviorSanitizer，退出码 0。
- 4 个被修改的 Kotlin 生产文件通过 Kotlin PSI 语法解析（仅语法，不代表 Android API/type checking 或 APK 编译）。

原始执行输出见 `LOCAL_TEST_v0.7.8.txt`，可在具备 g++/JDK/Kotlin 的 Linux 环境复跑 `tests/run_local.sh`。未新增运行时库。

## 配置与现场验收

真正生效的文件必须是 EXE 同目录 `exp_policy.ini`，不是 `.example`。先用默认 `TcpIoMux=0`、`StopOnLinkLoss=0` 完成正常联网；再分别打开复用与确认掉线后停止，避免混淆。改变配置后手动停止再连接。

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

`tests/exp_policy_mux_test.ini` 提供上述实验配置。启动应显示 `requested=1 effective=WSAPoll`；实际 `accepted` 增加才证明接管。`bypass` 包含正常容量回退，不是网络错误。测试超过 32 个活跃连接；观察失败原因、会话回收、CPU/线程和下载稳定性。结束诊断后可关闭 FlowLog。

确认 Windows 复用稳定后，可单独测试 `StopOnLinkLoss=1`：手机端正常空闲不应断开；仅外网失效不应误停；手机代理连续网络不可达达到判定条件时报告 link-lost 并提交停止请求。停止释放捕获后系统可能使用别的可用路由，不能将这个选项视作断网保护。手动恢复，不自动连接。不要期待固定 30s 断开，也不要把真实 reset/EOF/网络错误隐藏成成功。

重复测试 Windows X、托盘退出、手动 Disconnect、语言重启，确认 TCP/DNS/UDP 归零且关闭状态与实际一致。若仍有资源未退出应继续显示清理中，不强制终止。Android 反复开始/停止、停止期间异步建组回调、锁屏/后台恢复、手机离开/返回、SOCKS5 主辅端口及 HTTP 活动隧道；观察 Logcat 的代次、Group remove 请求结果与 drain。Group remove accepted 只是请求被接受，不是物理链路已拆除证明。测试明确停止不会被旧回调复活。

## 未验证范围与风险

Linux 无 Windows SDK/MSVC/MinGW、Android SDK/真实双端设备。未完成 Windows 整工程编译、Windows WSAPoll、WinDivert 捕获/驱动停止、完整 APK 构建、HostService 的 Android API 类型检查与真实 Wi-Fi Direct 生命周期；因此不能保证实机无故障或与上一版完全等效。Windows 捕获句柄关闭的驱动返回和辅助文件传输/系统 ICS 独立功能未专项验证。新停止逻辑为安全排空可能等待较久；实际手机休眠、驱动取消与系统回收仍需实测。JVM 编译四条非致命 warning（原有未使用变量/参数、冗余 safe call）保留。既有 TCP connect、DNS 补偿和 Android 用户启用分享时 watchdog 恢复策略没有移除。默认复用/自动停止保持关闭，32 容量和探测阈值是未实机调优的保守选择。未承诺降低真实 Socket 错误到零。此前 v0.7.7 日志用于问题定位，不作为本次 Windows 实机通过证据。

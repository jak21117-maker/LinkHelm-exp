# LinkHelm-exp v0.7.10 — 卡顿、阻塞与停止专项修复

## 基线与现场证据

以完整 v0.7.9 源码 ZIP 为基线。新上传日志共 85 行；8 次初始连接 WSA 10051（手机端点不可达），第 9 代启动成功。末次统计 up=290s、TCP CONNECT=201、target_fail=0、proxy_error=0、DNS ok/fail=99/1、TCP end socket=2（WSA 10054），23 个活动 TCP 名额，TcpIoMux=0。日志未覆盖堵塞现场或最终 Stop，不能据此证明唯一根因。此前卡死截图属于 v0.7.8，v0.7.9 仍有类似退出执行链。

## 本次生产源码变更

- 新增 `src/cancel_io.h`：标准库 + 原生 Socket，统一取消令牌、绝对截止时间和 100 ms 等待片。SOCKS5 拨号、认证、CONNECT/ASSOCIATE、健康探测、DNS 工作线程能够在停止时取消，不需要强行关闭其他线程正在使用的 Socket。保留原正常连接预算（手机 15 s、Windows CONNECT 18 s）。等待片不是业务超时；活动 TCP 不新增 idle timeout。
- `exp_engine.cpp`：正常 Pump 使用非阻塞收发、部分写入精确计数、半关闭及背压；Worker 自己执行一个方向，只新增一个 Pump 线程（每个回退会话 2 个而非 3 个）。32 路可选 WSAPoll I/O lane 及 Session Lease 仍在，所有权边界不变。接管前安全回退，不重放数据、不运行期重连。
- 生产 UDP ASSOCIATE 的 datagram Socket 改为非阻塞，避免 capture 线程等发送缓冲；保留 udp_drop 统计（过载时允许丢包，不宣称不丢包）。控制连接 select 真实错误不再误判为存活。DNS 读取和诊断支持快速取消。仍保留旧的一次 DNS 池补偿及初次手动连接重试，不新增重试。
- Stop 一次关闭接纳、发取消信号、唤醒 WinDivert receive、停止 lane、收拢生产者；后续检查只观察租约是否归零。未排空不强行清零、不卸载 DLL，停止等待日志不反复刷屏。确认捕获线程致命退出时由管理线程完成清理，而非自线程重连；清理之后 Windows 可能使用其他可用默认路由。普通端点掉线仍遵循 StopOnLinkLoss=0 默认诊断行为。
- `app_main.cpp`：X 隐藏至托盘（托盘不可用时正常退出以免窗口不可恢复），托盘 Quit 和 Disconnect 使用后台停止流程；恢复窗口使用 SW_RESTORE（如最小化）。UI 状态由 GUI 线程批量应用，日志磁盘队列上限 4096 条、UI 队列 512 条，批量写盘/刷新，超载明确记录 dropped。后台任务计数覆盖连接、断开、配对、文件收发、DNS 检测、ICS 辅助任务；退出先取消、等待任务和自有辅助进程、停止本程序开启的共享、最后刷新日志。不会为了退出杀死无关系统进程。
- 文件传输保持旧协议和端口；网络读写可取消，接收端独占 Socket 最终关闭。保留部分文件以供原断点续传。文件系统 I/O、哈希、共享脚本及驱动可能仍受操作系统阻塞影响。
- Android 网络实现及现有依赖未改；仅 versionName=v0.7.10/versionCode=115。保留 v0.7.9 的目标拨号诊断与配额租约。Windows 版本 v0.7.10。
- 保留 WinDivert 驱动/DLL、过滤规则和 NAT 算法、SOCKS5、Session Lease、打包依赖；不新增 QUIC、私有 Mux、WFP 或第三方包。未扩大 32 路容量，未增设新的拨号拒绝上限。新增 `cancel_io_test` 只作为 LH_BUILD_TESTS 可选测试程序。

## 实际执行结果

`bash tests/run_local.sh` 返回 0，共 48 行 PASS（原 C++ 30 项、6 项新增 C++、原 Android/JVM 12 项）。在 Linux 上再次使用 clang++ ASan/UBSan + leak detection 编译和运行 coord_test、tcp_io_lane_test、deadline_recv_test、cancel_io_test，36 行 PASS，均正常结束。完整原始输出见 `LOCAL_TEST_v0.7.10.txt`。

新增真实回环测试：22 条等待连接回复的 TCP Socket 使用原 18 秒预算，主动停止后本次 79 ms 全部归还 Session Lease（sanitizer 轮 77 ms）；接纳新代次正常。1300 ms 分片回复成功，250 ms 真实截止时间实际 249 ms；受背压的大发送在停止后 80 ms 返回（已发送 65482 字节，sanitizer 轮 83 ms）；半关闭后反向 payload 完整；两种取消标志和作用域测试；8000 次并发入队，有界队列确切记录覆盖数。均为生产共用头文件的回环测试，而非 Windows 全应用性能测试。

32 条实际双向 TCP 会话、原始二进制载荷、容量回退、故障隔离、DNS deadline、三协议资源租约、Android 8 项原始回环、120 次混合配额、20 轮 SOCKS5/HTTP 启动停止均继续通过。Android/JVM 原有两条非致命 Kotlin warning 保留。

## 实机验证顺序

1. 原打包方式构建 Windows 和 Android；EXE 同目录旧配置仍生效。先使用默认 TcpIoMux=0、StopOnLinkLoss=0、FlowLog=0 检查联网。建议记录进程线程数、CPU、内存以及网络/GUI 是否卡顿。
2. X 隐藏到托盘，网络继续传输；点击托盘恢复，不触发 Stop。Disconnect 应释放 TCP/DNS/UDP 资源并可重新手动连接。托盘 Quit 应停止自有辅助任务、关闭捕获和进程；留意 `[coord] SessionLease final ... live TCP/DNS/UDP=0/0/0 drained=1` 和 `[quit] owned tasks drained`。
3. 有大下载、多慢速目标拨号、UDP 高负载、手机走远、手机上游断网时分别测试；若出现堵塞，保留现场日志、任务管理器线程/CPU、手机 Logcat 和 Windows 崩溃转储（如有），不要强行卸载活动驱动。
4. 基础稳定后把 `TcpIoMux=1` 写入实际 exp_policy.ini（不是 .example），手动连接；确认 effective=WSAPoll 且 accepted 增长。可用 tests/exp_policy_mux_test.ini。对比两种模式；接管后真实错误如实记录。FlowLog 长期建议 0，诊断期间才 1。

## 验证边界与取舍

本机 Linux，无 Windows SDK/MinGW 交叉工具链或 Android SDK。未编译 Win32 全工程/EXE、APK，未实际运行 Windows WSAPoll、WinDivert、托盘窗口、ICS/PowerShell/子进程、Windows 文件传输、真实 Wi-Fi Direct，不能宣称 Windows 卡死已在实机消除。UI/Stop 集成仅源码检查；取消及日志队列使用生产共用便携模块实测。100 ms 是等待检查间隔，不是所有退出路径保证；操作系统驱动、磁盘或脚本卡住仍可能延迟后台退出。共享停止状态须经系统确认，未确认时日志提示；只管理本程序发起的任务，不保证外部程序或共享服务状态。新日志不包含卡顿现场，当前修复针对可定位的阻塞风险，不保证所有堵塞现象或真实网络 fail 消失。安全默认仍不开启 WSAPoll；因此实机 CPU/线程优化幅度需测量。未增加复杂协议或依赖。

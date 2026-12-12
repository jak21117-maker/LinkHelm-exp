# LinkHelm-exp v0.7.5 源码候选版 / 本地测试报告

基线：用户提供的 v0.7.4 双端源码；参考同次提供的 pocketmodem-desktop-main（只借鉴按流 ID 固定分组及链路/上游状态分别观测的设计思想，不复制传输实现）。Windows UI v0.7.5，Android versionName v0.7.5 / versionCode 110。未生成 EXE/APK，未改变签名与发布布局。

## 修改范围

- `src/link_coord.h`：健康分类、只读 Snapshot、显式 Start/Stop 生命周期接纳门、四组固定大小影子统计。没有 RequestStop 动作；无网络、无额外工作线程、无额外端口。认证拒绝不再误判 Healthy。
- `src/exp_engine.cpp`：TCP/DNS/UDP 使用同一接纳门；保留原 TCP=400、DNS=64、UDP 既有上限。UDP 成功取得预算才创建 INIT，重试也遵守此顺序；UDP 工作线程负责关联关闭，过期/停止只标记退出。TCP 显式停止用 shutdown 唤醒泵，最终关闭仍由会话所有者负责。接纳同步不进入 TCP 逐字节转发；UDP 就绪发送与关闭用已有会话锁串行化。探测保留原有调用和周期，仅诊断；正常启动顺序不变。
- `src/app_main.cpp`：删除探测自动断开、旧运行期自动重连消息和回调；原手动点击连接后的至多 10 次启动尝试保留。运行期重连设置保留为停用提示，避免旧消息误作用于新实例。代次编号用于区分日志。
- Android `ProxyServer.kt`：合并 TCP 控制连接和 UDP 关联已有的全局 CAS 名额获取逻辑；保留现有 per-client 配额、压力策略、线程数、缓冲区、端口、协议；既有低频日志补充共享名额、控制连接数、UDP 关联名额。一个 UDP 关联仍按既有设计占控制连接和关联两个槽位；PC/手机计数口径不同，不可直接等同。
- `exp_policy.ini.example`：可选 `CoordShadow=0`，默认关闭。复制配置到 exe 同目录的 `exp_policy.ini`，在 `[LinkHelm-exp]` 下设置 `CoordShadow=1` 后重新启动引擎，原 stats 行出现 `TCP shadow-only lanes=a/b/c/d total=n transport=SOCKS5`。这仅按现有流 ID 取模分组，不能用于判断带宽/延迟收益，不能让多个 SOCKS5 CONNECT 共用一个 TCP 字节流。统计采样非原子快照，TCP slots 和影子组总数不保证每次严格相等。
- 原始 100 个文件中 89 个字节完全一致、11 个变更；新增本报告和两份 JVM 测试文件。`CMakeLists.txt`、`src/capture_filter.h`、`src/exp_socks5.cpp/.h`、`src/net_control.cpp/.h`、WinDivert DLL/SYS、Android HostService、Socks5Parser、原有 AAR 和打包配置（除版本号）保持不变。未引入 QUIC、Mux、自建协议、Wintun、WFP 或新依赖；不改变现有捕获规则、进程匹配规则、NAT/回注算法和 SOCKS5 帧格式。无 PocketModem 代码或包被引入。

## 实际测试（Linux 容器）

- GCC 14.2.0 / C++17：`coord_test` 用 `-Wall -Wextra -Werror -O2 -pthread -fno-exceptions -fno-rtti` 编译运行，退出码 0。另以 ASan+UBSan 构建运行，退出码 0、无 sanitizer 报告；不等同 ThreadSanitizer 或 Windows 线程实测。
- Kotlin/JVM 1.9.0 / OpenJDK 21：实际编译 Android 生产 `ProxyServer.kt` + `Socks5Parser.kt`，仅用测试用 Log/SystemClock shim 代替 Android API，使用真实本机 TCP/UDP socket 和 echo 服务。未调用公网。一次测试初始断言误把 SOCKS5 `05 FF` 正常拒绝当作失败；修正测试断言后整套通过，未为此修改生产协议。编译有 3 条既有代码 warning（2 条 stage 赋值、1 条 unnecessary safe call），无编译错误。

C++ 输出：
```
PASS health classification (10 checks)
PASS advisory matrix (2700 cases)
PASS verified IO window (5 checks)
PASS gate / caps / release / negative counter (13 checks)
PASS concurrent cap (12000 attempts, 400 slots)
PASS concurrent close/release (100 rounds, 800 workers)
PASS four fixed shadow groups (8 checks)
```

JVM 输出：
```
PASS auth rejection releases slot
PASS four concurrent SOCKS5 TCP echo sessions
PASS two UDP associations and shared 8-slot accounting
PASS cap rejects new connection; existing TCP and UDP stay usable
PASS TCP and UDP drain to zero
PASS fresh SOCKS5 connection after drain
PASS local I/O multiplexing: one Selector, four independent SOCKS5 streams
PASS explicit host stop releases live slot
```

Selector 实验：一个测试线程的 Java NIO Selector 同时读取四条独立 SOCKS5 TCP 回环连接，核对各自载荷内容。它是真实的本地 I/O 多路复用验证，不是线上 TCP 协议复用，没有接管生产转发或新增生产连接。生产端仍是每个应用 TCP 流一条独立 CONNECT。

复跑：在源码根目录执行 `g++ -std=c++17 -O2 -Wall -Wextra -Werror -pthread -fno-exceptions -fno-rtti tests/coord_test.cpp -o /tmp/coord_test && /tmp/coord_test`；有 Kotlin/JDK 的机器可执行 `bash tests/host_jvm/run.sh`。JVM shim/测试类均在 tests 下，不会进入 Android app source set。

## 验证边界与待测项

本机 Linux 没有 MinGW Windows SDK/WinDivert 运行环境、没有 Android SDK/真实手机 Wi-Fi Direct，系统包源 DNS 也不可用；未完成 Windows 全工程交叉编译、WinDivert 实际抓包/回注、原 Windows 专用 exp_selftest/relay_policy_test、APK 构建签名或真实双端连通性测试。C++ 测试覆盖生产 LinkCoord 头文件，不覆盖整个 Windows Engine。此次交付是已通过上述本地测试的源码候选版，不是实机验证的稳定发布。原 TCP/UDP/DNS 数据转发路径仍需实机回归。现有 UDP FLUSHING 中排队边界、极端线程创建失败（Windows 禁用 C++ exceptions）、排空超时后进程最终退出等历史边缘情况没有进行重构；不宣称所有竞态已消除。新增 UDP 会话级锁、停止时最多等现有接收超时唤醒的效果也需真实环境验证。真实断线时协调器不会主动修复链路；日志呈现健康状态，必要时用户手动断开/连接。

## 建议打包后回归（不要求切换协议）

1. 使用原工具链/原签名分别编译 Windows 和 Android；先使用 v0.7.5 默认配置（CoordShadow=0）。可按原 CMake `LH_BUILD_TESTS=ON` 构建并运行 `exp_selftest`、`relay_policy_test`、`coord_test`。
2. 先核对 Wi-Fi Direct 连接、浏览器、TCP 下载、UDP 应用和 DNS；对照 v0.7.4 记录 CPU、延时、吞吐、TCP/DNS/UDP slots 和失败原因。不要把日志采样当性能结论。
3. 在稳定网络中打开 CoordShadow=1，核对现有 SOCKS5 路径和业务不变，观察虚拟组分布；关闭它不需要改回任何协议，仍使用相同的旧 SOCKS5。
4. 测试认证拒绝、临时上游断网、手机短暂失联：应只有 coord 健康日志变化，不主动停止捕获或触发重连。真实手机失联时不能保证继续上网。
5. TCP/UDP 正在收发时手动断开、重复连接与退出，检查 STOP 后所有预算是否归零；若 STOP INCOMPLETE，不允许新实例提前接管。若出现联网回归，停止使用候选版、恢复 v0.7.4 双端，保存原始日志后排查，不引入新的传输后端。

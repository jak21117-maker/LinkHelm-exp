# LinkHelm-exp

**v1.0.0 — 加固版本：数据面收敛为 dial + IO，修复 P0，消除重复**

自 v0.8.0 以来的变化。Windows：IO 预约票据带代际、Lane 停止跨平台守卫、每方向缓冲 16 KiB、DNS 专用有界执行器、DNS 缓存原地更新、文件日志事件唤醒 + 写时轮转、SOCKS5 UDP 线程本地复用缓冲、UDP 生命周期一份阶梯（目标 30s / PC 映射 300s / 关联 900s / TCP 3h）。Android：封禁 IP 的拒绝释放资源、改凭据即清表、档位不再覆盖 900s UDP 关联空闲、HTTP 请求体先校验后 8KiB 流式转发（32MiB 上限）。消除重复：串行 SOCKS5 握手是唯一握手实现；exp_engine.cpp 3150→1588 行。文件传输线上协议不变，新增真实回环测试（凭据、SHA-256、落盘）。Windows 全部套件通过；Android JVM 回归 19/19 组。versionCode 124。详见 TEST_RESULTS_v1.0.0.md。

**历史 v0.8.0 说明**

**v0.8.0 — 稳定性与生命周期收敛**

- 默认 StopOnLinkLoss=1，连续端点不可达且近期没有真实手机通信时，由管理线程确认停止，不自动重连。旧 INI 中显式 0 仍有效；停止释放捕获后系统可能通过其他路由联网。
- Windows 六组×50 的共享 TCP/UDP IO，取消无事件重复回调；Dial 共用有界执行器（初始4、最多32，等待队列128、排队期限5秒）。DNS 仍独立限制64，增加陈旧池连接预检与20秒单查询总期限。
- Android 普通10组×50、强力20组×50，UDP 仅唤醒所属 Selector；保留原有会话平滑缩容，Pump 不恢复。5秒原位状态更新。
- 选择 Wi-Fi 热点单选框或重新进入连接页，可异步只读获取 SSID/密码。热点只调用系统热点；Ethernet 只使用原 ICS helper。结果不确定时不重复修改，须检查 Windows 设置确认状态后重启本程序。
- Android versionCode 120。实际测试及限制见 TEST_REPORT_v0.8.0.md、LOCAL_TEST_v0.8.0.txt。保留 v0.7.14 打包产物用于回滚。

**历史 v0.7.14 说明**

**v0.7.14 — 双端 TCP/UDP 共享 IO、主动唤醒**

- Windows 6组×50，共300逻辑会话；Dial前预留；UDP控制与数据报Socket移交同一组WSAPoll。通过loopback通知Socket唤醒，减少新会话交接等待。
- Android 普通10组×50、强力20组×50。TCP与UDP共享Selector，UDP控制与关联只占一次逻辑名额。UDP目标独立上限32/关联、512/Host；域名解析交已有Dial执行器，模式缩容时保留既有会话直至排空。
- 状态区5秒原位更新，常规模式不追加周期统计。生产只使用标准SOCKS5握手，旧TcpIoMux/FastHandshake不再控制后端。无新增协议和第三方依赖。
- 双端v0.7.14，Android versionCode 119。实际本机测试和未验证项目见 TEST_REPORT_v0.7.14.md、LOCAL_TEST_v0.7.14.txt。保留v0.7.13产物作为外部回滚。

**历史版本说明（旧配置不作为当前版本使用说明）**

**v0.7.12 — 真实 I/O 复用稳定性、UI 与 WLAN 权限隔离**

> - 默认双组 64 路 WSAPoll；修复 ERR|HUP 且 SO_ERROR=0 的过早终止，保留实际读写判定及每 Socket 退避。
> - 页面绘制修复、取消启动时热点预查询；普通连接与分享隔离，只有明确拥有的热点/ICS 才尝试清理。
> - FlowLog=0 输出简洁周期摘要及分组异常；FlowLog=1 保留详细诊断。TcpIoMux=0 仍可回退。
> - Android 网络实现不变，versionCode 117。测试范围见 TEST_REPORT_v0.7.12.md。

**历史 v0.7.11 说明**

**v0.7.11 — 真实本地 I/O 复用优先**

> - 双组 WSAPoll 各 32 路，共 64 条独立 CONNECT 会话；按负载选择。原 Session Lease 随会话交接，最终清理完成才释放复用容量。
> - `TcpIoMux=1` 默认开启，已有显式 0 仍保留回退。满载或接管前安全拒绝使用原 Socket Pump，不重拨、不迁移已接管流量。
> - 保留 SOCKS5、WinDivert/NAT、DNS、UDP、托盘及取消机制。Android 网络实现不变，versionCode 116。测试与限制见 TEST_REPORT_v0.7.11.md。

**历史 v0.7.10 说明**

**v0.7.10 —— 卡顿、停止取消与托盘生命周期修复**

> - SOCKS5 拨号/握手与转发支持取消，保留原连接预算及 Session Lease；UDP 非阻塞发送，Pump 从三线程减为两线程。
> - 有托盘时 X 隐藏窗口；托盘 Quit 排空自有任务；日志有界批量输出。不新增协议或依赖。
> - Android 网络实现保持不变，版本升级至 v0.7.10、versionCode 115。TcpIoMux=0、StopOnLinkLoss=0 仍为默认值。实测范围及 Windows/真机限制见 `TEST_REPORT_v0.7.10.md`。

**历史 v0.7.9 说明**

**v0.7.9 —— 代次隔离会话资源租约与目标拨号诊断**

> - LinkCoord 为 TCP/DNS/UDP 分配唯一的代次内租约；TCP 原 Pump/IO 交接沿用同一租约，资源只释放一次。Android 控制连接与 UDP 关联持有幂等租约，服务实例只启动一次。逐包/逐字节转发无新增协调锁。
> - Android 目标 Socket 创建登记、发布与停止同步；端口 0 改为一般失败，不误计为目标拒绝；真实超时、拒绝、无路由、停止取消分别记录。保留 15 秒目标拨号、18 秒 CONNECT 回复预算，不盲目重试。
> - 128 条有界拨号事件队列，补充阶段耗时、源端口、目标、异常原因，支持对照 Logcat，不新增协议或握手字段。
> - `TcpIoMux=1` 才开启 32 路真实本地 I/O 复用，默认仍为 0，保留接管前原 Socket 回退；`StopOnLinkLoss=0` 不变。Android versionCode 114。
> - 详见 `TEST_REPORT_v0.7.9.md`、`LOCAL_TEST_v0.7.9.txt`；Linux/JVM 本地通过不代表 Windows/Android 真机验收。

**历史 v0.7.8 说明**

**v0.7.8 —— 统一会话接纳、掉线判断及停止排空**

> - LinkCoord 持有同一代次的 TCP/DNS/UDP 名额与接纳门，Stop 关闭接纳并等待原所有者释放，不改变 SOCKS5 数据面或新增协议。
> - `TcpIoMux=1` 启用真正的本地 I/O 复用，单 WSAPoll 线程最多 32 条独立已建立连接，每方向 32 KiB；接管前失败或满载沿用原 Socket 的 Pump。默认仍为 0。删除旧影子分组，`CoordShadow` 不再生效。
> - 连续端点拨号网络错误至少跨 30 秒，且近期无已确认的业务 I/O，才报告端点不可达；TCP=0、认证错误和上游降级不是停机依据。`StopOnLinkLoss=1` 可选提交管理线程停止请求，不重连；默认 0，只提示。停止释放捕获后 Windows 可能经其他路由联网。
> - Windows X 真正退出；托盘隐藏仍为独立操作。Android 代次隔离、监听及 SOCKS5/HTTP 停止回收改进，versionCode 113。
> - 详见 `TEST_REPORT_v0.7.8.md`、`LOCAL_TEST_v0.7.8.txt`。Linux/JVM 测试通过，不等同 Windows/Android 真机验收。

**历史 v0.7.7 说明**

> - 不新增协议、第三方包、监听端口或虚拟网卡；`TcpIoMux=0` 仍为默认。EXE 同目录的 `exp_policy.ini` 中设置 `TcpIoMux=1` 才启用真正的 WSAPoll I/O 复用（单线程最多 16 个独立 SOCKS5 会话）。
> - LinkCoord 区分正常关闭、停止取消、真实 I/O 错误和接管错误。64 条有界近期事件由已有统计线程/Stop 输出，避免共享调度线程直接写日志。满载和接管前可恢复错误使用原 Socket 的旧 Pump，不重连。
> - DNS 一秒等待片不再是提前失败；池复用响应窗口初设 3 秒（需实机调优），仍受原 20 秒读取截止时间约束，保留既有最多一次 stale-pool 业务补偿；停止时中止等待。分别记录查询终态与尝试失败。
> - UDP inactive 是存量状态，结束原因与握手失败分开。Android versionCode 112，保留原有配额和转发，仅增加名额平衡诊断。
> - 真实测试及未验证范围见 `TEST_REPORT_v0.7.7.md` 和 `LOCAL_TEST_v0.7.7.txt`。

**历史 v0.7.6 说明**

> - 保留原有 SOCKS5、捕获过滤、NAT、DNS 与 UDP 协议；LinkCoord 只协调与观测，不因探测结果断开或自动重连。
> - `TcpIoMux=0` 默认使用原双向 Pump；`TcpIoMux=1` 启用单个 WSAPoll 调度线程，最多处理 16 条已完成 CONNECT 的独立 TCP 会话，每方向 32 KiB 有界缓存。接管前失败或满载则走原路径，不重拨、不迁移活动流。
> - UDP 队列交接与 Stop 句柄生命周期修复；手机端 TCP 控制连接和 UDP 关联共用原子配额事务。Android versionCode 111。
> - 详细实际测试及未验证范围见 `TEST_REPORT_v0.7.6.md`。

**历史 v0.7.5 更新**

> - 探测只记录、不主动断开或重连，SOCKS5 仍为唯一传输路径。
> - TCP/DNS/UDP 统一接纳与显式停止互斥；UDP 先取得名额再初始化，由工作线程关闭自己的关联。
> - `CoordShadow=1` 可观测四个虚拟 TCP 分组，不是真实线路复用。手机端复用已有全局名额 CAS，增加名额统计。
> - 依赖、捕获过滤及打包流程不变。


> ### 自 v0.7.3 到 v0.7.4 的更新
> - **统一停止所有权 / 代次隔离 / 完整排空**：看门狗现在只提交带代次的停止「请求」，UI 工作线程是唯一执行者。提交前先关接纳门，再复核预算为 0，杜绝采样与提交之间混入新连接；代次计数防止旧代任务影响新连接。排空超时则保留注册表与 DLL、`IsDrained()` 保持 false——不 reset、不启动新代，直到残留任务真正退出。
> - **失联判定收紧**：TCP/DNS/UDP 三类槽位严格 `==0`（负数为异常 → 仅诊断）；LAN 失败必须是本代最新的；60 秒窗口内有已确认的手机业务成功（真实 CONNECT / 转发的 DNS / 就绪的 UDP 关联，不含缓存命中）即否决断开；明确的 SOCKS5 认证拒绝单独提示凭据、不计失联。
> - **uptime 初始化修正**：移到所有工作线程创建之前（v0.7.3 在 expire_thr 之后才写入）。
> - **WinDivert ABI 对齐**：函数指针改用随包头文件的 `decltype`（BOOL），解析失败按 fail-closed 丢弃。
> - **不引入 WFP、不拆后端**：数据面不变，SOCKS5 / NAT / DNS 池 / UDP 关联 / 18s CONNECT / TCP cap=400 全部保持；LinkCoord 仍是 header-only 纯函数、无副作用。

> ### 自 v0.7.2 到 v0.7.3 的更新
> - **确认手机失联自动断开**：v0.7.1/v0.7.2 只对失联做分类、不动作，手机关闭或走远后界面会一直显示「已连接」，而 TCP 槽位长期为 0、connected 计数不再增长。本版看门狗采用**双确认**才断开：连续 `probe_strikes` 次 LAN/认证失败（`CheckRequired`）**并且** `tcp_slots == 0`。单次探测失败、上游出口降级、或仍有活动 TCP 会话都不会误断；断开时置故障态并发出 `PHONE_LOST_AUTO_DISCONNECT`，UI 复位到「未连接」，**仅手动重连**。
> - **stats 运行时长**：汇总行新增 `up=<秒>`（单调 `steady_clock`），与原有时间戳及目标失败三分类并存。
> - **数据面冻结**：SOCKS5 / NAT / DNS 池 / UDP 关联 / 18s CONNECT 预算 / TCP cap=400 全部保持 v0.7.2；LinkCoord 仍是 header-only 纯函数、无副作用。

> ### 自 v0.7.1 到 v0.7.2 的更新
> - **硬错误收尾**：转发泵的发送/接收硬错误统一走新增的 `TcpSession::AbortIo()`（life_mtx 下的双端 `shutdown(SD_BOTH)`）——立即唤醒对向转发，不再并发 closesocket、也不再让对向阻塞在死腿上；两向 join 后由 SessionFinalize→CloseOnce 统一释放槽位。正常 FIN 半关闭语义保留。
> - **stats 行带时间戳 + 目标失败三分类**（timeout/refused/unreachable），无需临时开 FlowLog 即可定位失败归属。
> - **数据面冻结**：54→21-34 的启动槽位形态经审计属应用集中建连后的自然回落（非泄漏）；SOCKS5/NAT/DNS/UDP/上限/预算全部不变。

> ### 自 v0.7.0 到 v0.7.1 的更新
> - **P0 修复** —— v0.7.0 把 `WinDivert.dll`/`WinDivert64.sys` 放进了 `windivert/` 子目录，而 EXE 按"EXE 同级"路径加载，干净解压后 WinDivert 加载失败、走不到 SOCKS5 预检（即"没网"）。两个文件现已随包放在 `LinkHelmExp.exe` 同级，并由干净解压自检验证。`exp_socks5.cpp/.h` 与 v0.6.7 字节一致（SOCKS5 核心从未改动）。
> - **LinkCoord 变为 header-only 纯 `EvaluateProbe`** —— 删除无消费者的全局 Map/mutex/事件钩子账本；探测失败绝不停止引擎。
> - **source 恢复 tests/tools**（含新增 `coord_test` 7/7）；win64 包仍不含任何测试二进制。

> ### 自 v0.6.7 到 v0.7.0 的更新
> - **LH-Mux 双端全量移除** —— 删除 `lh_mux` 源码、loopback 桥接、1084 监听与握手等待；随之一并消失的还有"辅助握手失败阻断主启动"的 P0 缺陷。SOCKS5 按原 v0.6.7 启动顺序继续作为唯一业务通道。
> - **新增 LinkCoord（约百行）** —— 只做本地状态与失败决策：记录每应用的 TCP/UDP/DNS 通道归属与复用，并出现在周期统计行中。不建 Socket、不开线程、不监听端口、不进入逐包转发路径；协调失败绝不可能阻断 SOCKS5。
> - **失败不再导致断开** —— liveness 看门狗只做分类（Healthy / UpstreamDegraded / Suspect / CheckRequired）并在状态变化时打日志；原 SetFault → 自动断开链路已删除。单次探测失败绝不停止引擎，下一次探测会用全新连接重试。
> - **门禁** —— selftest 62/62、relay 15/15、LinkCoord 决策 4/4；Android versionCode 105 / v0.7.0，v1+v2+v3 签名。
>
> 详见 [RELEASE_NOTES.md](RELEASE_NOTES.md)。

**基线：v0.5.0 —— 实验分支：无虚拟网卡的透明代理（WinDivert + SOCKS5），基于 LinkHelm 1.1.3 基线重建**

本仓库是 LinkHelm 的独立实验分支。代码源自 LinkHelm 1.1.3 桌面端（界面打磨、重连治理、ICS 共享与文件传输保留）；已移除 Wintun+lwIP 与商店加速，数据面替换为 WinDivert+SOCKS5（relay 层对齐 ProxyBridge 架构）。

目标：**无 TUN/虚拟网卡、不改系统默认路由** —— 让 Windows 原生应用透明地经手机（Wi-Fi Direct 链路上的 SOCKS5 Host）访问互联网，同时**真实 Wi-Fi 网卡保持"已连接 Internet"显示**（NCSI 探测走同一条捕获路径；不劫持注册表）。

> English documentation: see [README.md](README.md). 本文件为中文版。

## 与主线（LinkHelm 1.1.3）的差异

| 项目 | 主线 LinkHelm 1.1.3 | LinkHelm-exp v0.6.7 |
|---|---|---|
| 数据面 | Wintun (TUN) → hev-socks5-tunnel (lwIP) → SOCKS5 | WinDivert 拦截 → 本地 TCP 反射桥 / SOCKS5 UDP ASSOCIATE → SOCKS5 |
| 虚拟网卡 | LinkHelm-IwIP（lwIP 网卡） | **无** |
| 默认路由 | 0.0.0.0/1 + 128.0.0.0/1 绑定 TUN | 不改路由，仅只读诊断（早期半路由实验已在 beta0.1.2 移除） |
| 商店加速 | 有（mihomo） | **移除** |
| 连接页 / 共享传输页 | 保留 | **原样保留**（ICS 共享、文件传输助手、UDP 检测） |
| 手机端 | SOCKS5 Host（RFC 1929 认证） | 100% 复用，零改动 |
| 管理员权限 | 正常使用不需要 | **必需**（加载 WinDivert64.sys 驱动） |
| 运行日志 | 双语界面文案 | 运行日志纯英文；界面文案保留双语 `TR()` |

## 数据路径

```
TCP:  应用 → Windows 原生协议栈 → WinDivert 捕获 SYN/流
      → 地址反射到本地监听器（中间内核连接：
        orig_ip:app_port ↔ app_ip:local_port）
      → 监听器 accept → RFC 1929 认证 → SOCKS5 CONNECT(原始目标)
      → 手机 → 互联网
UDP:  应用数据报 → WinDivert 捕获 → 按源端点建立会话
      → RFC 1929 + UDP ASSOCIATE
      → relay 封装（RSV/FRAG=0, ATYP=IPv4）→ 手机 relay
      → 回包端点校验 → 重建 IP/UDP 头
      → WinDivert inbound 回注
```

TCP 反射方案受 okatodev/wfp-divert（MIT）启发，并修复了架构研究时发现的 P0 问题：

1. SOCKS5 客户端实现 **0x02 用户名/密码认证**（wfp-divert 只有 0x00）；
2. UDP ASSOCIATE 握手**不持全局锁**（慢握手不阻塞其它 UDP 流）；
3. 每个 UDP 回包**校验 relay 端点**；FRAG≠0 直接丢弃（不出静默坏包）；
4. 代理失败一律 **fail-closed 丢弃**并计数/记日志 —— 绝不原样放行（早期 fail-open 行为正是出口 IP 跳动的根源）。

## 路由策略（不改路由表）

**引擎不碰系统路由表。** 早期迭代曾尝试 `0.0.0.0/1 + 128.0.0.0/1` 半路由；真机日志显示"半默认路由添加失败 err 0"而 WinDivert 仍捕获 30+ TCP —— 说明本来就有可用路由，半路由既多余、强杀后还会留下真实路由黑洞。

启动时引擎只做**只读诊断**：`GetBestRoute` 比较手机链路出口接口与 1.1.1.1，打印 `ENGINE_ROUTE_SNAPSHOT`（含是否检测到遗留 `LinkHelm-IwIP` / Wintun 虚拟网卡，附 `ENGINE_BASELINE_WARN`）。EXP **不**禁用、改名、重路由任何网卡。全部公网 TCP/UDP 由 WinDivert NETWORK 层接管；NCSI 探测共享同一捕获路径。

## 构建

```
cmake -S . -B build -G "MinGW Makefiles" ^
      -DCMAKE_CXX_COMPILER=../toolchain/mingw64/bin/g++.exe
cmake --build build --parallel
```

产物 `build/LinkHelmExp.exe`（静态链接 libgcc/libstdc++/winpthread，无运行时 DLL 依赖）。WinDivert 经 `LoadLibrary` 加载，无需导入库。测试与诊断默认不构建：`-DLH_BUILD_TESTS=ON` / `-DLH_BUILD_DIAGNOSTICS=ON`；发布 staging 使用明确白名单，绝不拷贝 `build/*.exe`。

## 部署（dist/）

```
LinkHelmExp.exe            主程序
WinDivert.dll              LGPL-2.1/GPL-2.0 双许可（reqrypt.org）
WinDivert64.sys            WinDivert 内核驱动（必须与 DLL 同目录）
engine/linkhelm_ics.exe    ICS 共享模块（与主线同源构建）
```

运行需要**管理员权限**（加载 WinDivert64.sys）。仅支持 Windows 10/11 x64。首次运行会安装 WinDivert 服务，程序退出时自动卸载。

## 实验边界（如实声明）

- **驱动层本机未实测**：开发机 `WinDivertOpen` 返回 `err=5`（无管理员）。以管理员运行 `LinkHelmProbe.exe driver` 判定真实出站包能否被捕获、注入的入站 UDP 能否被普通 socket 收到。未提权时打印 `SKIP / NOT PROVEN` —— 不算通过。
- `tests/exp_selftest.cpp`、`tests/mux_test.cpp` 仅供 CI；正式包不含任何测试 EXE。断言数量不代表能上网。
- IPv6 全局单播出口**明确拦截并计数**（手机 SOCKS5 无 IPv6 能力）；本地链路本地/多播放行。DNS 代理对 AAAA 返回 NOERROR 空应答。
- UDP:443 / IPv6 / AAAA 策略由可选的 `exp_policy.ini` 控制；**默认值为真机验证过的稳定值**；模板见 `exp_policy.ini.example`。一次只改一项，保留日志。
- NAT 键冲突（不同本机地址/目标端口复用同一 `{dst_ip, src_port}`）**拒绝复用并计数**；FIN/RST 立即注销映射（对齐 ProxyBridge conntrack），另有 30 秒静默兜底回收（出站 FIN 走 5 秒 retire）。
- IP 分片包（非首片）无法匹配 NAT 表，按策略丢弃（LAN MTU 1500 下罕见）。
- 每条 TCP 连接 2 个泵线程，由 TCP 会话预算约束；原先的 `ConnectConcurrency` 配置项从未参与限流，已移除。
- 多设备网关（FORWARD+NAT）按设计文档属独立课题，本仓库不承诺。

## 目录

```
src/          PC 端源码（app_main / exp_engine / exp_socks5 / net_control / file_transfer / tray）
tests/        仅 CI 自测（不进入 win64.zip）
tools/        LinkHelmProbe 统一诊断工具源码
android/      手机端 SOCKS5 Host（Kotlin）
windivert/    WinDivert 头文件与运行时文件
engine/       linkhelm_ics.exe（app_main 启动的 ICS 辅助程序）
ci/           本地签名用的 debug keystore
```

## 真机诊断：统一的 `LinkHelmProbe.exe`

自 v0.6.7 起，`LinkHelmProbe.exe` **随正式 win64 包一起交付**；CI 测试 EXE 仍然排除。

```
LinkHelmProbe.exe socks5   --phone 192.168.49.1 --auth-file creds.txt
LinkHelmProbe.exe fast-ab  --phone 192.168.49.1 --rounds 20 --auth-file creds.txt
LinkHelmProbe.exe health   --phone 192.168.49.1 --auth-file creds.txt
LinkHelmProbe.exe driver   --phone 192.168.49.1     （需管理员）
LinkHelmProbe.exe all      --phone 192.168.49.1 --include-driver
```

凭据文件第 1 行账号、第 2 行密码；也可用环境变量 `LH_PROBE_USER` /
`LH_PROBE_PASS`。凭据不经命令行、不打印、不落日志。每个子命令独立输出
`PASS / FAIL / SKIP / NOT_RUN`，SKIP 明确**不算通过**。退出码：
`0` 全部必测通过、`1` 失败、`2` 无权限/证据不足、`3` 参数错误。`driver`
必须显式开启且提权，使用随机端口 + nonce，并正确解析文档地址；过滤串
与产品共用同一构建函数，不再手抄。

## 已退役的 LH-Mux/1

自 v0.7.0 移除；TransportMode/MuxPort 不再支持。当前只使用 SOCKS5 与本地 I/O 复用。

## Changelog（变更日志）

### v0.6.7 — 自 v0.6.0 以来的变化

**LH-Mux/1 三路数据面（可选启用）**
- 单条已认证 PC→手机会话承载三类逻辑通道：TCP 流、DNS 短事务、UDP 上下文。
  Windows 侧经 `src/lh_mux_net.cpp` 接入，Android 侧由 `MuxHostServer.kt`
  提供服务；在 `exp_policy.ini` 中设置 `TransportMode=mux` +
  `MuxPort=1084` 启用。已验证的 SOCKS5 路径保持默认，不做静默降级。
- 线上格式由黄金向量锁定（127.0.0.1:80 / 8.8.8.8:53 / 1.2.3.4:443），在
  `mux_test.cpp` 与真实编译的 Kotlin 类（JVM）两侧断言。
- 会话生命周期加固：等待者到达即唤醒、认证失败不再死锁读线程、故障按
  顺序 shutdown/join/关闭、流释放发送取消 RST、本地超时取消远端拨号。
  半关闭语义正确、无 30 秒空闲断流、不再丢弃分块剩余字节；限额归入
  `admission` / `ack-timeout`，不计入 target_fail。

**Bug 修复（PC）**
- 串行与流水线 SOCKS5 拨号共用同一条 dial-and-auth 路径；预检 / 出口探测
  只拨一次，不再两次。
- 一次拨号 → 恰好一个终态（成功 / 失败 / 取消）；取消的拨号不再计入建连
  失败；应答分类显式化，删除重复与只写不读的统计字段。

**体验优化**
- `LinkHelmProbe.exe`（socks5 / fast-ab / health / driver）随正式 win64 包
  交付；零测试 EXE；发布 staging 使用明确白名单。
- APK 13.7 MiB → 约 1.5 MiB：R8 + 资源收缩、移除未用依赖、平台主题、
  256 px WebP 图标。
- 清除死代码；测试/诊断改为 CMake 可选目标。

**验证**
- PC：语法检查通过；自测 **62/62**；中继策略 **15/15**；mux **59/59**
  （含黄金向量）；mux e2e **16/16**（单会话 TCP + DNS + UDP 真实互通）。
- Kotlin 黄金向量：**9/9**（真实编译产物，JVM）。
- Android：`assembleRelease` 成功，APK v2+v3 签名，versionCode **98 /
  v0.6.7**，证书与此前版本一致。
- 驱动层与真机验收仍由使用者自行完成（`LinkHelmProbe.exe driver`、真机运行）。

### v0.6.0 — 自 v0.5.0 以来的变化

**DNS 统一调度（双端）**
- 两端各由一个共享入口完成 DNS 构包、应答匹配与探测；UI、看门狗与手机端服务
  直接调用，不再各自维护一套协议路径。
- 应答校验改用无符号事务 ID 与正确的 opcode 掩码；一次诊断复用单个 SOCKS5 UDP
  关联覆盖全部候选，并用代次标记阻止旧 worker 回注过期结果。

**运行效率**
- 共享子进程执行器（netsh / 服务 / 路由）统一有界排水、超时与退出码，替代多处
  重复的启动等待代码。
- 统计字段表驱动、UI 控件与字体缓存、手机端拒绝路径不再整表复制 metrics()；
  每个握手阶段由单一单调截止时间约束，警告按类别限频。

**统计与日志口径**
- 目标侧失败（上游超时 / 拒绝 / 不可达）与代理链路异常（手机不可达、认证、
  协议）分开计数。
- 取消的拨号 —— 包括拨号成功但被 Stop 抢先 —— 计为取消，不计入建连失败。
- 默认日志只输出周期汇总（`connected`、`upstream_fail`、`cancelled`、
  `proxy_error`、`admission_reject`），逐流原因保留在详细日志。

**Android**
- versionName **v0.6.0**，versionCode 91。手机端 SOCKS5 Host 数据面与签名身份
  与主线应用一致。

**验证**
- PC：语法检查通过；自测 **40/40**；中继策略测试 **15/15**；主程序链接成功。
- Android：`assembleRelease` 成功；APK 以 v2/v3 方案签名并验证通过。
- 驱动层与真机验收仍由使用者自行完成（`LinkHelmProbe.exe driver`、真机运行）。

### v0.5.0 — 基线版本

**DNS（PC，完全应用内；系统 DNS 不动）**
- WinDivert 拦截 UDP:53 并经 SOCKS5 TCP DNS 转发；不碰 netsh、不改网卡、无需
  还原（`SystemDnsProxy=1` 保留旧回环行为）。
- 应用内 DNS 应答缓存（TTL 限幅 30–300 秒、改写事务 ID、负面应答不缓存、重连
  清空）。
- DNS 连接池：最多 8 条健康 SOCKS5 长连接跨查询复用，含空闲重拨，替代每查询
  建连的方式。

**传输（PC）**
- 所有进程（含受保护进程）走完全相同的 relay：只有内核级捕获与本地反射，无 DLL
  注入、无系统代理、无虚拟网卡、无按流标记。`RelayMode` 提供可选按进程分流，
  `linkhelm_direct_exes.txt` 扩展进程名单。
- 手机存活看门狗：独立线程每 10 秒用真实 SOCKS5 CONNECT 探测手机，连续 3 次失败
  将 UI 复位为"未连接"且不自动重连；`PhoneLiveness=0` 可关闭。
- Steam++ / Watt Toolkit 共存；可选流水线握手（`FastHandshake=1`，默认关闭）；
  周期统计 60 秒。

**Android**
- versionName v0.5.0，versionCode 78，由 CI 用与主线相同的 keystore 签名。


---

## 支持我的研究

LinkHelm-exp 是 LinkHelm 的实验分支，开发与维护都来自作者的个人时间。如果它帮你省了心，欢迎完全自愿的打赏 —— **没有任何付费功能**，也没有任何内容被捐赠门槛挡住。

**支持我的研究，打赏完全自愿，没有付费功能。**

<!-- 赞赏二维码：sponsor_qr.png 与本 README 同目录分发 -->
<img src="sponsor_qr.png" alt="赞赏支持我的研究" width="240"/>

---

## 致谢

LinkHelm-exp 是 [LinkHelm](https://github.com/jak21117-maker/LinkHelm) 的实验分支。数据面基于以下开源项目研究、改造并落地：

- **WinDivert**（basil00，LGPL-2.1/GPL-2.0 双许可）—— 本分支赖以运行的内核级捕获/回注基础：https://reqrypt.org/windivert.html · https://github.com/basil00/WinDivert
- **okatodev/wfp-divert**（MIT）—— 本分支研究的 TCP 反射方案来源：https://github.com/okatodev/wfp-divert
- **InterceptSuite/ProxyBridge**（MIT）—— relay 架构参考：TCP NAT/conntrack 生命周期、按真实端点的 underlay 排除、自适应并发：https://github.com/InterceptSuite/ProxyBridge

手机端 SOCKS5 Host 是主线 LinkHelm 宿主应用 —— 100% 未改动。

第三方组件保留其各自许可证 —— 见 [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)。按"原样"提供，不附带任何担保。

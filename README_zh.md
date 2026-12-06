# LinkHelm-exp

**v0.6.7 —— 三路 Mux 数据面真正打通、APK 体积缩小 10 倍、源码更精简**

> ### 自 v0.6.0 到 v0.6.7 的更新
> - **LH-Mux/1 三路数据面** —— 单条已认证 PC→手机会话承载 TCP 流、DNS 短事务与 UDP 上下文；线上格式由双端黄金向量锁定（C++ 测试 + 真实编译的 Kotlin 类）。经 `TransportMode=mux` 显式启用；已验证的 SOCKS5 路径保持默认。
> - **可靠性修复** —— 会话生命周期加固（不再固定时长空等、读线程不再死锁、拨号不再泄漏）、端点编解码双端统一、DNS 查询修复并以显式错误回报而非挂死、TCP 半关闭语义保留。
> - **APK 体积缩小 10 倍** —— R8 + 资源收缩、移除未用依赖、资源优化：13.7 MiB → 约 1.5 MiB。
> - **更精简的包与源码** —— 统一的 `LinkHelmProbe.exe` 诊断工具随正式包交付、零测试 EXE、死代码清除、发布白名单明确。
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
| 默认路由 | 0.0.0.0/1 + 128.0.0.0/1 绑定 TUN | 不改路由；仅在没有可用出口路由时经手机加半路由，断开即删 |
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
- NAT 键冲突（不同本机地址/目标端口复用同一 `{dst_ip, src_port}`）**拒绝复用并计数**；FIN/RST 立即注销映射（对齐 ProxyBridge conntrack），另有 15 秒静默兜底回收。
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

## LH-Mux/1 三路数据面（v0.6.7）

单条已认证 PC→手机会话现在承载三类逻辑通道：TCP 流（`TCP_OPEN / TCP_DATA /
TCP_FIN / TCP_RST`）、DNS 短事务（`DNS_QUERY / DNS_REPLY`）和 UDP 上下文
（`UDP_OPEN / DATAGRAM / UDP_CLOSE`）。Windows 侧由 `src/lh_mux_net.cpp`
接入引擎；Android 侧由 `MuxHostServer.kt` 提供服务，与 SOCKS5 8080/8082、
HTTP 8081、VPN 客户端并存，不替换它们。

**传输边界**：v0.6.7 用一条已认证的 TCP 连接作为传输层接缝。QUIC/TLS 1.3
仍是推荐的长期方案，但本版本未捆绑 QUIC 库或 NDK；将来换成 QUIC 适配器
不需要改流注册表。单 TCP 传输存在队头阻塞，16 项端到端断言不代表吞吐结论。

在 `exp_policy.ini` 中设置 `TransportMode=mux`、`MuxPort=1084` 显式启用新后端；
默认 `legacy` 保持已验证的 SOCKS5 路径。`auto` 目前保持 legacy 并明确记日志，
不做静默降级。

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

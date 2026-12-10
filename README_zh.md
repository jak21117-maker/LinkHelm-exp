# LinkHelm-exp

**v0.8.0 —— 共享事件驱动 IO 与确认式失联处置**

> ### 自 v0.6.7 到 v0.8.0 的变化
> - **SOCKS5 成为唯一数据面。** 实验性的 LH-Mux/1 三通道传输（`TransportMode=mux`、`MuxPort`、`MuxHostServer.kt`）已从双端移除。没有新线协议、没有第三方依赖、没有自动重连。每条 TCP 流走一次 RFC 1929 认证的 SOCKS5 CONNECT；UDP 走 SOCKS5 UDP ASSOCIATE；DNS 仍在同一路径内完成。
> - **TCP/UDP 共享有界 IO。** Windows 六组×50 = 300 个共享逻辑会话（WSAPoll）；Android 普通 10×50、强力 20×50（NIO Selector）。拨号前预留、代次租约保证接纳/接管/排空一致；UDP 仅在首次登记、真实事件、显式唤醒或 1 秒维护期限运行 watch，不再每条 TCP 事件都全量扫描。
> - **共享拨号执行器。** CONNECT 与 ASSOCIATE 共用一个执行器（初始 4、最多 32、队列 128、排队期限 5 秒）。过期与 Stop 都会归还预留名额与租约；过载单独计数，不伪造成目标失败。DNS 保留独立 64 预算、10 秒闲置预检与 20 秒单查询绝对期限。
> - **确认式失联才停。** 默认 `StopOnLinkLoss=1`：连续真实端点拨号失败、跨度至少 30 秒、且最近 60 秒没有已验证的手机通信（已建 TCP 的接收、真实 UDP 回包或 DNS 成功），才提交一次由管理线程执行的停止。旧 INI 显式 `0` 保持仅观察。**不自动重连**；释放捕获后系统可能经其它路由联网。
> - **热点处理收紧。** Wi-Fi 分享只调用系统原生热点；只读 WinRT 查询可在不启动分享时读取 SSID/密码；Ethernet 仍走独立 ICS helper。结果未确认时禁止再次修改，须到 Windows 设置确认后重启本程序；绝不认领外部热点。
> - **可取消 I/O 与有序退出。** 100 毫秒等待片 + 绝对期限、有界 UI 日志队列、5 秒原位状态更新、单一停止所有权与单一 `SessionFinalize` 释放点。DNS/统计代码移入私有包含片段（`exp_dns.inc` / `exp_stats.inc`）；`exp_engine.cpp` 3717 → 3057 物理行，这是文件内重构，不是全工程净删除。
>
> 完整范围、测试与限制见 [RELEASE_NOTES.md](RELEASE_NOTES.md)、[TEST_REPORT_v0.8.0.md](TEST_REPORT_v0.8.0.md)。

**基线：** 从 LinkHelm 1.1.3 桌面端独立重建的实验分支。已移除 Wintun+lwIP 与商店加速，数据面改为 WinDivert + SOCKS5。

本仓库是 LinkHelm v1.1.x C++ 桌面客户端的独立实验分支（与主线稳定仓分离）。目标：**无 TUN/虚拟网卡、不改系统默认路由** —— 让 Windows 原生应用透明地经手机（Wi-Fi Direct 链路上的 SOCKS5 Host）访问互联网，同时**真实 Wi-Fi 网卡保持“已连接 Internet”显示**（NCSI 探测走同一条捕获路径；不劫持注册表）。

> English documentation: see [README.md](README.md). 本文件为中文版。

## 与主线（LinkHelm 1.1.3）的差异

| 项目 | 主线 LinkHelm 1.1.3 | LinkHelm-exp v0.8.0 |
|---|---|---|
| 数据面 | Wintun (TUN) → hev-socks5-tunnel (lwIP) → SOCKS5 | WinDivert 拦截 → 本地 TCP 反射 / SOCKS5 UDP ASSOCIATE → SOCKS5；共享有界 IO worker |
| 虚拟网卡 | LinkHelm-IwIP（lwIP 网卡） | **无** |
| 默认路由 | 0.0.0.0/1 + 128.0.0.0/1 绑定 TUN | 不改路由；仅在没有可用出口路由时经手机加半路由，断开即删 |
| 商店加速 | 有（mihomo） | **移除** |
| 连接页 / 共享传输页 | 保留 | **保留**（ICS 共享、文件传输助手、UDP 检测） |
| 手机端 | SOCKS5 Host（RFC 1929 认证） | 保持；Android relay 改用 NIO Selector 池 |
| 管理员权限 | 正常使用不需要 | **必需**（加载 WinDivert64.sys 驱动） |
| 运行日志 | 双语界面文案 | 运行日志纯英文；界面文案保留双语 `TR()` |

## 数据路径

```
TCP:  应用 → Windows 原生协议栈 → WinDivert 捕获 SYN/流
      → 地址反射到本地监听器（中间内核连接：
        orig_ip:app_port ↔ app_ip:local_port）
      → 监听器 accept → RFC 1929 认证 → SOCKS5 CONNECT(原始目标)
      → 共享 IO worker 双向转发 → 手机 → 互联网
UDP:  应用数据报 → WinDivert 捕获 → 按源端点建立会话
      → RFC 1929 + UDP ASSOCIATE → relay 封装（RSV/FRAG=0, ATYP=IPv4）
      → 同一 IO worker 同时监听控制与 relay socket
      → 回包端点校验 → 重建 IP/UDP 头 → WinDivert inbound 回注
DNS:  应用内拦截 UDP:53 → 带闲置预检的 SOCKS5 池连接
      → 20 秒绝对查询期限 → 应答缓存 → WinDivert 回注
```

TCP 反射方案受 okatodev/wfp-divert（MIT）启发，并修复了架构研究时发现的 P0 问题：

1. SOCKS5 客户端实现 **0x02 用户名/密码认证**（wfp-divert 只有 0x00）；
2. UDP ASSOCIATE 握手**不持全局锁**（慢握手不阻塞其它 UDP 流）；
3. 每个 UDP 回包**校验 relay 端点**；FRAG≠0 直接丢弃（不出静默坏包）；
4. 代理失败一律 **fail-closed 丢弃**并计数/记日志 —— 绝不原样放行（早期 fail-open 行为正是出口 IP 跳动的根源）。

## 路由策略（不改路由表）

**引擎不碰系统路由表。** 默认路由不替换；仅在没有可用出口路由时经手机加半路由，断开即删。WinDivert 捕获与路由表无关。

启动时引擎只做**只读诊断**：`GetBestRoute` 比较手机链路出口接口与 1.1.1.1，打印 `ENGINE_ROUTE_SNAPSHOT`（含是否检测到遗留 `LinkHelm-IwIP` / Wintun 虚拟网卡，附 `ENGINE_BASELINE_WARN`）。EXP **不**禁用、改名、重路由任何网卡。全部公网 TCP/UDP 由 WinDivert NETWORK 层接管；NCSI 探测共享同一捕获路径。

## 构建

```
cmake -S . -B build -G "MinGW Makefiles" ^
      -DCMAKE_CXX_COMPILER=../toolchain/mingw64/bin/g++.exe
cmake --build build --parallel
```

产物 `build/LinkHelmExp.exe`（静态链接 libgcc/libstdc++/winpthread，无运行时 DLL 依赖）。WinDivert 经 `LoadLibrary` 加载，无需导入库。测试与诊断默认不构建：`-DLH_BUILD_TESTS=ON` / `-DLH_BUILD_DIAGNOSTICS=ON`；发布 staging 使用明确白名单，绝不拷贝 `build/*.exe`。

## 部署（win64.zip）

```
LinkHelmExp.exe            主程序
WinDivert.dll              LGPL-2.1/GPL-2.0 双许可（reqrypt.org）
WinDivert64.sys            WinDivert 内核驱动（必须与 DLL 同目录）
engine/linkhelm_ics.exe    ICS 共享模块（与主线同源构建）
```

运行需要**管理员权限**（加载 WinDivert64.sys）。仅支持 Windows 10/11 x64。首次运行会安装 WinDivert 服务，程序退出时自动卸载。

## 实验边界（如实声明）

- **驱动层本机未实测**：开发机 `WinDivertOpen` 返回 `err=5`（无管理员）。本版未实测驱动捕获/回注与 WinRT 热点变更；未验证范围见 `TEST_REPORT_v0.8.0.md`。`SKIP / NOT PROVEN` 不算通过。
- 测试 EXE 不进入正式 win64 包。断言数量不代表能上网。
- IPv6 全局单播出口**明确拦截并计数**（手机 SOCKS5 无 IPv6 能力）；本地链路本地/多播放行。DNS 代理对 AAAA 返回 NOERROR 空应答。
- UDP:443 / IPv6 / AAAA / StopOnLinkLoss / FlowLog 由可选的 `exp_policy.ini` 控制；**默认值为当前推荐值**；模板见 `exp_policy.ini.example`。一次只改一项，保留日志。
- NAT 键冲突（不同本机地址/目标端口复用同一 `{dst_ip, src_port}`）**拒绝复用并计数**；FIN/RST 立即注销映射，另有 15 秒静默兜底回收。
- IP 分片包（非首片）无法匹配 NAT 表，按策略丢弃（LAN MTU 1500 下罕见）。
- 300 会话是硬逻辑上限（6×50）；超限拨号被拒绝并计数，绝不直连放行。六组 IO worker 若全部启动失败，引擎报错停止，**没有 Pump 回退**。
- 多设备网关（FORWARD+NAT）按设计文档属独立课题，本仓库不承诺。

## 目录

```
src/          PC 端源码（app_main / exp_engine / exp_socks5 / net_control / file_transfer / tray，以及私有 .inc 片段）
tests/        仅 CI 自测（不进入 win64.zip）
tools/        LinkHelmProbe 诊断工具源码（可选构建）
android/      手机端 SOCKS5 Host 与 NIO 中继池（Kotlin）
windivert/    WinDivert 头文件与运行时文件
engine/       linkhelm_ics.exe（app_main 启动的 ICS 辅助程序）
ci/           本地签名用的 debug keystore
```

## 诊断

`LinkHelmProbe.exe` 是由 `tools/` 构建的可选诊断工具，**不包含在 v0.8.0 正式运行包内**（运行包只放主程序、WinDivert 运行时、ICS helper、文档与示例）。需要时用 `-DLH_BUILD_DIAGNOSTICS=ON` 构建：

```
LinkHelmProbe.exe socks5   --phone 192.168.49.1 --auth-file creds.txt
LinkHelmProbe.exe fast-ab  --phone 192.168.49.1 --rounds 20 --auth-file creds.txt
LinkHelmProbe.exe health   --phone 192.168.49.1 --auth-file creds.txt
LinkHelmProbe.exe driver   --phone 192.168.49.1     （需管理员）
LinkHelmProbe.exe all      --phone 192.168.49.1 --include-driver
```

凭据文件第 1 行账号、第 2 行密码；也可用环境变量 `LH_PROBE_USER` / `LH_PROBE_PASS`。凭据不经命令行、不打印、不落日志。每个子命令独立输出 `PASS / FAIL / SKIP / NOT_RUN`，SKIP 明确**不算通过**。退出码：`0` 全部必测通过、`1` 失败、`2` 无权限/证据不足、`3` 参数错误。

## 验证摘要（v0.8.0）

- Windows：自测 62/62、中继策略 14/14、coord 16 组、lane 7 组、IO 池 17 组（300 接纳 / 第 301 拒绝 / 150 TCP+150 UDP 混合 / 事件驱动 watcher / DNS 池预检 / 拨号执行器）、cancel-IO 6 项、deadline 7 组、事件分组计数，全部在真实 Windows socket 上通过。
- Android：`assembleRelease` 成功，v2/v3 签名、证书与既往一致，versionCode 120。
- 候选源码在 Linux/JVM 上测试；Windows 编译、Windows socket 测试、APK 构建与签名为本版补齐。驱动 / WinRT / GDI / 真机行为仍需使用者自行验收。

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

第三方组件保留其各自许可证 —— 见 [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)。按“原样”提供，不附带任何担保。

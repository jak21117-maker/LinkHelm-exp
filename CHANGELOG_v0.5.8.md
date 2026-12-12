# LinkHelm-exp v0.5.8

基线：v0.5.7 源码包。双端版本 0.5.8（Android versionCode 86）。
依据：《LinkHelm_v0.5.7_PC_core_code_audit.docx》与《LinkHelm_v0.5.7_PC_Android_refinement_review.docx》。

## 前提：DNS 全走应用内和本地，不改系统 DNS

用户明确要求后，采用审计报告第 10 页「有条件退役旧 SystemDnsProxy」路线，
而不是压缩协议判断。DNS 只剩一条路径：WinDivert 拦截 UDP:53 → DnsWorker
经 SOCKS5 TCP DNS（RFC 7766）查询 → 合成看起来来自原服务器的 UDP 回包。

### 删除（PC）
- `ExpPolicy::system_dns_proxy` 配置项与 `exp_policy.ini` 的 `SystemDnsProxy` 开关
- 整个 `DnsProxy` 结构、`DnsQueryWorker`、`DnsProxyLoop`（127.0.0.1:53 监听器）
- `DnsBackup`、`BackupAdapterDns()`、Start 时的 netsh 改适配器 DNS 与 Stop 时的还原
- 统计字段 `dns_loop_reset` / `dns_loop_fatal`、日志中的 loopback/legacy 状态分支
- Impl 的 `dns_ready` / `dnsproxy` / `dnsproxy_thr` / `dns_backup` 字段
- 测试与示例配置中对应的 loopback DNS 用例与开关说明

### 保留（PC 与 Android）
- 应用内 DNS：缓存（resolver/QCLASS/EDNS 隔离、TTL、stale）、endpoint 键控连接池、
  `ExchangeDnsTcp`、AAAA 抑制、`InjectUdpReply`、原始源地址回注与原 REP 分类
- TCP/UDP 数据面、NAT、SOCKS5 协议、ICS、文件传输、配对、托盘、前台服务、VPN 机制
- 系统路由表不动；旧虚拟适配器仅只读报告

## 精简
- PC：`exp_engine.cpp` 从 3,450 → 3,043 行（DNS 退役 -393，加上注释压缩）；
  六个主程序 CPP 从 7,950 → 7,276 行
- Android：删除确认无引用的 `DebugUtils` 旧探针/dump、`Myvpnservicetun2socks.resetConnections`、
  `HostService` 四个旧包装函数与旧 DNS 池常量、`MainActivity.LinkHelmTheme` 包装、
  `ProxyServer.activeProfile`；合并 `tryClose(Socket/ServerSocket)` → `tryClose(Closeable?)`，
  合并 `UdpProbe` / `UpstreamNetworkManager` 的 `readFully`
- 双端注释：压缩带版本流水账标记的连续注释块（PC -256、Android -386），
  保留协议、锁、超时、所有权与「do NOT remove」类约束说明
- 线程数、超时（手机 15s / PC 18s）、队列、会话上限、转发字节路径均未改变

## 验证
- PC 六 CPP 全量编译通过（GCC 16.2.0）
- `exp_selftest` 17 passed / 0 failed；`relay_policy_test` 15 passed / 0 failed
- Android release APK：Gradle 构建 + apksigner v2/v3 签名验证，versionCode 86 / v0.5.8
- 静态审计结论未替代实机 A/B：DNS 应用内路径的高并发、UDP/Stop 生命周期与真机负载仍需实机回归

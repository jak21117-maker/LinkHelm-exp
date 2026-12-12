# v0.8.1 → v1.0.0

主题：按外部工程评审解决协议打架、源码杂糅与重复实现；数据面只保留 dial + IO。SOCKS5 与文件传输线上协议不变。

## 修改（摘要；逐文件行为见 TEST_RESULTS_v1.0.0.md）

Windows:
- src/tcp_io_pool.h — W01 代际票据
- src/tcp_io_lane.h — W02 跨平台自等待守卫；W03 缓冲 32→16 KiB
- src/exp_engine.cpp — W04 DNS 执行器；W05 缓存原地更新；A05 映射 300s；
  防火墙/netsh 移出；UTF 转换移出；3150 → 1588 行
- src/exp_sessions.inc（新增）— TCP/UDP 会话 worker（448 行，原样搬移）
- src/exp_loop.inc（新增）— Impl 循环方法（1047 行，原样搬移）
- src/net_control.cpp/.h — RunNetsh + EnsureFirewallInboundRule 归位
- src/textconv.cpp（新增）— ToUtf8/FromUtf8 唯一定义
- src/log_writer.cpp/.h（新增）— W06 条件变量唤醒 + 写时轮转
- src/exp_socks5.cpp/.h — W07 线程本地复用缓冲；删除 Fast 握手路径
- src/exp_dns.inc — W05 原地更新
- src/exp_stats.inc — 过时注释清理
- src/link_coord.h — 删除 TakePendingOrReady/AdmissionGate/Decide/Snapshot；
  TcpPhase::Multiplexed → Relaying
- src/app_main.cpp — 版本 v1.0.0；日志子系统改用 log_writer
- tools/probe_main.cpp、tools/probe_common.cpp — 删除 fast-ab 子命令
- tools/probe_fast_ab.cpp — 删除
- CMakeLists.txt — 新文件 + file_transfer_test 目标
- tests/exp_selftest.cpp — Fast 用例随路径删除
- tests/coord_test.cpp — 死代码测试组删除；Relaying 更名
- tests/tcp_io_pool_test.cpp — W01 代际票据契约测试
- tests/file_transfer_test.cpp（新增）— 传输回环真实测试
- tests/exp_policy_mux_test.ini — 删除（mux 时代残留）

Android:
- ProxyServer.kt — A04 封禁进清理域+改凭据清表；A05 档位不再覆盖 900s
- HttpProxyServer.kt — A03 body 先校验后流式转发（32 MiB 上限）
- HostService.kt — mux 时代注释改写为 v1.0.0 数据面描述
- app/build.gradle.kts — versionCode 124 / v1.0.0

## Added / Removed
- Added: TEST_RESULTS_v1.0.0.md, SOURCE_DIFF_v1.0.0.md（本文件）
- Removed: tools/probe_fast_ab.cpp, tests/exp_policy_mux_test.ini

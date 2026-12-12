# LinkHelm-exp v0.5.5 更新说明（基线：v0.5.0 温和精简）

本版本以 **v0.5.0 原始源码**为唯一基线（放弃 0.5.1–0.5.4 的改动链），按照
《LinkHelm_v0.5.0_温和精简与内部Relay统一调度建议》报告完成三批改动。
协议路径（TCP CONNECT / UDP ASSOCIATE / DNS 解析逻辑）本身未重写。

## 1. 结构收敛（报告阶段 B/C）

- 主程序收敛为 **6 个 CPP**：`ft_receiver.cpp` 的 ReceiverServer 实现整体迁入
  `file_transfer.cpp`（去重 Utf16/SendLine，RecvLine 上限统一为 8192），
  CMakeLists.txt 移除 `src/ft_receiver.cpp`。
- 未参与主目标编译的 `netops.cpp`、`supervisor.cpp`、`ics_control.cpp` 与已合并的
  `ft_receiver.cpp` 一并移入 `legacy/` 保留，不再散落在 src/。
- 删除 beta 版本流水账注释约 79 行（保留协议约束、所有权、竞态原因类注释）。

## 2. 内部 Relay 统一调度（报告阶段 D，P0 修复）

新增 `exp_engine.cpp` 内部小模块 `namespace relay`（不新建 relay_*.cpp）：

```cpp
relay::TryAcquireBudget(std::atomic<int>& budget, int limit)  // CAS 原子准入
constexpr int kTcpSessionCap = 400;  // 沿用 v0.5.0 上限，不调大
```

- **P0-1 TCP**：AcceptLoop 的"先 load 检查再 fetch_add"两步操作合并为一次
  CAS 原子准入，并发 accept 不可能突破 400 上限。
- **P0-2 DNS**：应用层 DnsWorker 与 loopback DnsQueryWorker 的预算槽位均在
  **线程创建之前**占用（原为 worker 函数内部才加计数），worker 退出时一次性归还；
  Stop 期间不再出现"线程已排队但计数为 0"的窗口。
- **P0-3 UDP**：UDP 会话预算从握手 ASSOCIATE 之前开始持有，握手失败由 worker
  归还，成功后移交接收线程持有到其退出——握手阶段不再是预算盲区。
- **P0-4 Stop**：三个 5 秒轮询等待改为逐项核验 TCP / DNS / UDP / DNS-loopback
  预算是否真的归零并打印残留计数；只要有一项未归零，**保留 WinDivert DLL 不卸载**，
  杜绝 detached worker 调用已释放 DLL。

## 3. APPclosed 报错移除（只报 TCP 和 DNS）

- 删除 `CloseReason`/`CloseReasonName` 关闭归因机制与 per-flow 的
  `APP->phone: recv EOF...`、`close: app closed first` 等报错行。
- 删除计数器 `tcp_eof_app`（app-closed）、`tcp_eof_remote`、`tcp_zero_close`、
  `tcp_silent_target`、`close_rst_app/remote`、`close_send_fail`，周期统计行不再
  输出 app-closed / phone-closed / zero-byte / silent-target / RST / write-fail。
- 统计行保留 **TCP**（active / ok / fail / CONNECT p50/p95）与 **DNS**（ok / fail /
  缓存命中）等关键指标；TCP close 日志只保留可度量事实（目标、耗时、字节数）。

## 4. 版本

- Windows 主程序与关于框：v0.5.5
- Android：versionCode 83 / versionName v0.5.5

## 5. 验证

- 6 CPP 全量编译通过（GCC 16.2.0，-fno-rtti -fno-exceptions -Os）
- `exp_selftest`：**17 passed / 0 failed**
- `socks5_probe` / `driver_probe` 构建通过
- APK `assembleRelease` BUILD SUCCESSFUL（v2/v3 签名验证）

## 6. 明确不做（与报告一致）

- 不新建 relay_engine/tcp_relay/udp_relay/dns_relay 等 CPP
- 不引入 IOCP / 全局线程池 / Work-Stealing
- 不合并语义不同的 TCP/UDP/DNS 协议分支
- 不以行数下降为 KPI；以重复机制减少、资源所有权清晰、回归通过为准

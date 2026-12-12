# LinkHelm-exp v0.5.6 更新说明（v0.5.5 源码审计落地）

按《LinkHelm_v0.5.5_源码审计与内部Relay低损耗精简建议》完成第一至九大点中的
可安全落地项：P0 资源生命周期修补、P1 重复机制收敛、死代码与过时注释清理。
六个编译单元不变，协议行为不变，`-Os` 构建配置不变。

## 01 资源生命周期（P0）

- **P0-01 NAT miss 预算泄漏**：AcceptLoop 先在锁内查 NAT 表并取出快照，
  确认映射存在后才 CAS 准入；拒绝路径（ forging/stale 流）不再占用任何槽位。
  NAT miss 日志移出锁。
- **P0-02 预算覆盖整个任务**：UDP 会话预算槽位保持"提交前占用、退出单次归还"；
  接收线程是唯一归还者，且现在在队列冲刷完成之后才启动（见 P0-04）。
- **P0-03 Stop 残留**：保留 0.5.5 的逐项核验 + 残留计数上报 + 未归零不卸载
  WinDivert DLL；完整的 Draining 状态机按报告建议留待实机回归后再做。

## 02 UDP

- **P0-04 顺序保证**：ASSOCIATE 成功后由同一 owner 先冲刷 pending 队列、
  再启动接收线程——队列包与 READY 后直达包不再竞争，接收线程也不可能
  在冲刷中途关闭 assoc。
- **P1-01**：四处重复的 pending 构造/容量判断收敛为 `TryQueueUdpLocked`，
  状态选择留在调用点；退避期间到达的包继续入队不静默丢弃。8 包上限不变。
- **P0-05 字节序**：备用端口字段改为 `last_dst_port_net`，全程保存网络序
  原值（`dport`），恢复时直接写入 UDP 头——手机回 0.0.0.0:0 时不再字节交换。

## 03 DNS

- **P1-02**：两套 DNS-over-TCP 核心合并为 `ExchangeDnsTcp(socket, query, reply, &stage)`
  （长度前缀 + 定长读 + 长度校验），loopback 与应用层入口各自保留 resolver
  选择与回包策略。
- **P0-06 身份**：两个连接池的条目都记录实际上游 endpoint，取用只允许
  同 endpoint 复用（跨 resolver 不再串池）；缓存键加入 QCLASS、ARCOUNT
  （EDNS 类别隔离）与 resolver 身份。
- **P1-03**：捕获线程以 `std::move(q)` 提交查询，消除整包复制。

## 04 回包与热路径

- **P1-04**：DNS 回包 / AAAA 抑制 / UDP 接收回包三处手工组包合并为
  `InjectUdpReply(...)`（含 IPv4/UDP 长度与空包校验），调用点只保留各自统计；
  AAAA 分支现在只在真实注入成功时才计 `dns_ok`。
- **P2-01/02**：`UdpRecvThread` 的 `SO_RCVTIMEO` 改为每会话设置一次
  （重建时随新 socket 重新设置）。大缓冲复用与 scatter/gather 留待实测后。

## 05 TCP

- **P0-07**：Pump 先区分 `n>0 / n==0 / SOCKET_ERROR`，仅在真实错误时读取
  `WSAGetLastError()`；EOF 半关闭语义保持。
- **P2-03**（TcpWorker 自跑一个方向泵）按报告建议留待所有权回归通过后。

## 07 清理

- 删除只赋值未读取的 `TcpSession::budget` 字段；删除无写入的
  `connect_retry` / `connect_retry_ok` 统计及输出行；删除 app_main 的
  `WideToUtf8` 未引用函数；file_transfer 的 `Sha256Hex` 转发壳内联为
  `FileTransfer::Sha256File` 直接调用；Stop 处 loopback 池清理适配新结构。
- 过时注释继续修剪；测试代码同步更新（预算与缓存接口）。

## 08 验证

- 6 CPP 全量编译通过（GCC 16.2.0，-fno-rtti -fno-exceptions -Os）
- `exp_selftest`：**17 passed / 0 failed**（含更新后的缓存/预算用例）
- APK `assembleRelease` + apksigner v2/v3 验证通过（versionCode 84 / v0.5.6）

## 版本

- Windows：v0.5.6（关于框/托盘，中英 changelog）
- Android：versionCode 84 / versionName v0.5.6

## 后置项（报告建议的实测门槛后）

- P0-03 完整 Draining 状态机；P2-03 TCP 单方向线程；大缓冲复用；
  日志批处理；connect_ms 环形窗口；-O2/LTO 对比。

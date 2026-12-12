# LinkHelm-exp v0.5.7 更新说明

基线：v0.5.6 源码包。按《LinkHelm_v0.5.6_CONNECT_audit_and_refinement.docx》
的建议实施「报错说真话 + 减法式精简」。**不重写网络引擎、不新增 Relay 转发层、
不拆 CPP**（主程序仍为六个编译单元）。报告第 07 节的两个竞态（UDP 队列/关闭、
TCP Stop 生命周期）按建议另开提交，本次不混入。

## 01 · CONNECT 报错分类（P0-A）

- `src/exp_socks5.cpp` 用统一的 `IoResult`（Ok / Eof / Timeout / Error）承载每
  次定长收发：EOF 不再读旧 WSA 值，真实错误在失败点立即保存 `WSAGetLastError()`，
  部分收发的字节数被保留。
- 新增 `ExpConnectFail` 分类：`Dial / Protocol / Rejected / ReplyTimeout /
  ReplyEof / Io`，作为 `ExpSocks5TcpConnect*` 的可选出参传给 engine。
- 共用 `ReadSocksReply()` 解析 VER / REP / RSV / ATYP 与 BND 地址：VER/RSV/ATYP
  错误为协议错误，REP 保留原始数值，尾部截断单独上报，不再混判为"手机线程池饱和"。
- **CONNECT 请求与整段回复共用 18,000ms 单调时钟截止**（手机侧 15,000ms 上游拨号
  保持不变，预留约 3s），分段回复不会各自重置等待预算；握手阶段与 UDP 原期限不变。
- 拨号失败分支合并为单一出口，correctness：`getsockname()` 移到拨号成功后；
  `SO_ERROR` 读取检查返回值；非阻塞设置/IP 转换失败也计入 TCP_CONNECT_FAILED。

## 02 · engine 结算与统计（P0-B）

- `TcpWorker` 的 `stop` 参数正名为 `running`；启动前/拨号期间停机计 `dial_cancel`
  并单独上报**取消**，不再伪装为超时或计入 `socks_fail`。
- 失败按 reason 计数：`fail_timeout / fail_eof / fail_rejected / fail_protocol /
  fail_io`；准入拒绝单列 `dial_reject`；每条流仍只结算一次。
- `dial p50/p95` 改为 512 样本**滚动窗口**（锁内复制、锁外排序），不再在前 512 条
  之后冻结；日志明确标注 `dial` 而非纯 CONNECT。
- `WarnLog` 改为按类别限频（connect / dns / udp / inject / policy / nat），首条
  警告不被启动窗口压制，TCP 高频不再压制 DNS/UDP 警告。
- 简洁/详细两套统计日志抽出公共前缀，仅追加字段，不删诊断数据。
- loopback DNS 缓存命中：`sendto` 成功才计 `dns_ok`，失败计 `dns_fail`。

## 03 · 复用与精简（P1）

- SOCKS5 `SendAll/RecvAll` 与 engine 的 `SendAllRaw/RecvAllRaw` 合并为同一对实现
  （`ExpSendAll/ExpRecvAll`）；reply 解析在串行、流水线、UDP ASSOCIATE 与 liveness
  四处共用。
- 两套 DNS 连接池节点统一为 `DnsPoolLink{ip,port}`，`take/return` 共用同一逻辑、
  锁外关闭溢出 socket；实例仍分开，不跨 resolver 混池。
- 删除确认无引用的 `SetStatus`、`MakeButton`、`HasPublicDns`，只写不读的
  `inject_attempt` / `syn_dup_drop`，以及 beta 版本流水账批注与关于框中的
  v0.5.0~v0.5.6 历史块（历史说明统一归档到 CHANGELOG）。

**净减 287 物理行**（六个主程序 CPP 8,233 → 7,946），未靠压缩协议必要判断换行数。

## 04 · Android

- `ProxyServer.kt` 在目标连接成功后记录实际耗时与异常类型（`javaClass.simpleName`），
  只补关联诊断证据，不改 15s upstream 连接超时、不动线程池。
- versionCode 85 / v0.5.7。

## 验证

- GCC 16.2.0：六个 CPP 全量编译通过；LinkHelmExp.exe / exp_selftest.exe /
  socks5_probe.exe / driver_probe.exe 链接成功。
- `exp_selftest` **17 passed / 0 failed**。
- APK v2/v3 签名验证通过；badging 应为 versionCode 85 / v0.5.7。

## 后置（报告明确要求另开提交 / 实测门槛）

- UDP READY/queue 与关闭竞态：状态判断+入队共锁、FLUSHING 后才发布 READY。
- TCP Stop：在途握手取消 + worker 全退出后才析构或重启，未完成时 UI 明确提示。
- 扩 mock 回归（零字节 EOF、部分回复后 EOF、RST、真超时、REP 拒绝、错误 VER/RSV/
  ATYP、尾部截断）与 14.9s/15.1s/17s/超过 18s 的边界 A/B 测试。
- p50/p95 滚动窗口与 18s 余量需实机观察在建连数、超时数后再决定是否保留。

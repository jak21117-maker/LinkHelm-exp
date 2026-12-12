# LinkHelm-exp v0.5.9

双端版本：PC v0.5.9 / Android versionCode 87（v0.5.9）。基线 v0.5.8（ZIP SHA-256 `731f33e3…3008485da`），行号均指该包。

本版按《LinkHelm_v0.5.8_bug_audit_and_refinement.docx》执行：**优先修复已证实的真 bug 与 DNS 缺陷**，其次做确认安全的减法。报告分级 T（离线运行原函数证实）全部修复；R（竞态）修复了可静态确定窗口，其余按报告要求留待实机验证；报告中的"精简 200–300 行"为预算而非硬指标——按报告要求"安全修复可增代码"，本版修复净增、精简净减相抵后与 v0.5.8 基本持平，未为凑数删除任何边界检查。

## DNS（P0，全部 T 级证实，已修复）

| 缺陷 | 修复 |
|---|---|
| 回包不校验：错误事务 ID / 1 字节帧均被接受（stage=0） | `ExchangeDnsTcp` 新增 `DnsValidateReply`：长度 ≥12、QR=1、事务 ID 匹配、问题节可解析且 QTYPE/QCLASS 与查询一致；无效帧关闭连接不回池（新增 `dns_up_proto_fail` 计数） |
| 缓存键 RD/CD、EDNS DO 不隔离（语义碰撞） | 缓存键改为"完整查询字节去 ID + resolver"；且仅缓存单问题 IN 无 EDNS 查询，其余直通 |
| TTL=1s 被抬高到 30s（超期缓存） | 删除 30s 下限，仅保留 300s 上限；TTL=0 不缓存 |
| 声明 2 答案仅 1 答案仍缓存 | `DnsReplyMinTtlMs` 必须完整消费 ANCOUNT 个 RR，逐段校验边界 |
| QR=0 且带答案被缓存 | 显式检查 QR=1、TC=1（截断）不缓存 |
| 1s TTL 老化 2s 后仍 hit 且 stale=0 | Lookup 改为 expire-on-read：过期即删除并 miss |
| stale fallback 未实现（dns_stale_served 恒 0） | 整条 stale 语义退役（报告要求不偷偷引入过期应答） |
| 超过 512 全清（突发 miss） | 改为有界淘汰：仅删除最旧一条 |
| 每个请求（含缓存命中）都启动 detached worker | 缓存命中快路：捕获线程直接合成回包（不等待、不占预算）；miss 才有限准入（`kDnsWorkerCap=64`），队满回 SERVFAIL（新增 `MakeDnsErrorResponse`，`dns_admit_reject` 计数） |

回归：`exp_selftest` 从 17 项扩到 **28 项**（新增 11 项负例：错 ID、QR=0、短帧、TC、ANCOUNT 不足、TTL=0、过期删除、RD 隔离等），**28/28 通过**；`relay_policy_test` **15/15**。

## PC 真实缺陷（S/R 级）

- **TcpWorker 双 Pump 窗口**：成功拨号后先复查 `running`，停机中的引擎不再发布 remote（否则 Stop 后仍启动一对 Pump）。
- **listener 双关闭**：AcceptLoop 退出路径不再 closesocket——`Stop()` 是唯一关闭者（double-close 的句柄值可能已被无关 socket 复用）。
- **AcceptLoop 空转**：select 超时（0）与错误（<0）分流；错误限频退避，listener 被 Stop 关闭后退出循环。
- **UDP 代际顺序**：重建路径在 q_mtx 内先关旧代再置 Failed，重建不会与旧代 close 竞争。
- **UDP 探针（UI 按钮）**：改为单在途任务（重复点击提示）；响应必须是有效 DNS 回包（事务 ID+QR）且读出来源地址；WSAStartup/socket/sendto 返回值全部检查，退出时 WSACleanup。
- **子进程执行**：`RunCommand` 改为 PeekNamedPipe 轮询 + 真实 15s 全程 deadline（原 ReadFile 阻塞读完才等待，超时管不住）+ 退出码判定；`RunPowerShell`/`RunIcsModule` 复用同一 `DrainChildPipe`，超时真正生效。

## Android 真实缺陷（S/T 级）

- **版本显示 "vv0.5.8"**：UI 直接显示 `BuildConfig.VERSION_NAME`（versionName 已含 v）。
- **RFC 1929 版本不校验**：`readUserPass` 检查版本=1，异常帧拒绝。
- **UDP 探针**：直连路径校验响应来源地址；中继路径复用 `Socks5Parser.parseUdpHeader` 按真实 headerLength 剥离（不再固定 10B），校验 FRAG=0、ATYP=IPv4、目标地址与请求一致。
- **建连错误分类**：ConnectException→REP=5、超时→REP=6、UnknownHost→REP=4、NoRoute→REP=3、其余→REP=1（原先全部 5）。
- **配额等待时钟**：`currentTimeMillis` → `elapsedRealtimeMs()`（单调）。
- **探针状态**：探测期间用户关闭自动检测，探测结果不再覆盖"已关闭"状态（epoch 机制复核）。

## 安全精简

- `SettingsProc` id==22/23 死分支删除（登录任务/autoconnect 旧实现，全仓核对无控件使用裸 ID；现行开关走 `Ctl::TglAutostart=30/TglAutoconnect=31`）。
- `case Ctl::IcsBtn` 死处理器删除（无窗口创建使用该 ID；真实 ICS 走 IcsStartBtn/IcsStopBtn；枚举值保留避免连锁改号）。
- `PaintCards` 未使用的 PAINTSTRUCT/RECT 局部变量删除。
- DNS stale 路径整体移除（随修复）。

## 行数

- PC 六 CPP：7,276 → 7,375（修复净增 +99；精简 -72 后的净值——按报告"安全修复可增代码"口径）
- exp_engine.cpp：2,919 → 3,003
- Android Kotlin：7,074 → 约 7,080（负例校验新增 vs 注释清理相抵）

## 保留不动（按报告约束）

系统 DNS 不改、无新 Relay 文件、无新中转跳数、手机线程数/会话配额/15s/18s 超时不变；NAT 回收时序与 orphan 根因按报告要求需实机验证后才动（保留 fail-closed 丢弃）；UDP 队列/Stop 生命周期竞态中的深水区（报告 B 阶段）需管理员+真机回归，本版未混入。

## 验证

- PC：6 CPP 全量编译（GCC 16.2.0），主程序链接成功
- `exp_selftest` **28/28**、`relay_policy_test` **15/15**
- Android：`assembleRelease` 构建成功，versionCode **87** / v0.5.9

# LinkHelm-exp v0.5.10

双端版本：PC v0.5.10 / Android versionCode 88（v0.5.10）。基线 v0.5.9（source ZIP SHA-256 `f97661d8…9facd64a`）。

本版按《LinkHelm_v0.5.9_DNS_and_refactoring_review.docx》执行：**修复报告第 03 页三个离线复现的 DNS 缺陷与第 02 页的 DNS 定义/诊断统一**，并完成 A1 级确认死代码清理。报告 A2（控件/进程/UI 大合并）与 C（Stop 深水竞态）按报告要求"单独评审、独立提交"，本版不动 WinDivert、NAT、TCP/UDP 注入与线程机制。

## DNS 正确性（第 03 页三个已复现缺陷，全部修复）

| 报告复现结果 | 修复 |
|---|---|
| `wrong QNAME accepted=1`：回包与查询同 ID/type/class 但域名不同仍被接受 | `DnsValidateReply` 深度校验：opcode 回显、问题数一致、**逐问题比对域名（RFC 1035 大小写语义）+ QTYPE + QCLASS**；任一不符整帧拒收、关连接不回池 |
| `out-of-range pointer accepted=1`：压缩指针指向帧外仍接受 | `DnsSkipName` 有界化：指针目标必须严格指向帧内更早位置，拒绝越界/前向/环；新增保留标签类型（0x40/0x80）检查；新增 `DnsReadName` 规范化名字读取器（跟随指针、限跳转与 255B 名长） |
| `answer TTL=120`：缓存条目老化 2s 后仍按原 TTL 120s 回应 | 新增 `DnsAgeReply`：命中后按缓存年龄递减 AN+NS 段全部 RR TTL（120s 存 2s 后按 118s 回）；ADDITIONAL 段不动（OPT 伪记录的 TTL 字段是控制标志，不当 TTL 递减）；锁内只复制条目，锁外改副本 |

补充：缓存准入保持"仅普通 IN 无 EDNS、完整响应、TTL 不提升"，共用安全 RR 遍历；`DnsWorker` 收敛重拨——**一次未命中最多一次全新拨号**，仅当池复用链路失败才允许重拨（原先池空时可能连续两次全新拨号）。

## DNS 定义与诊断统一（第 02 页）

- **DefaultResolver 单一定义**：PC 端 `kDefaultResolver`（=223.5.5.5）同时供应用内回退（`PickDnsUpstream`）、G0 建连检查与看门狗 CONNECT 目标读取；Android 端 `UdpProbe.DEFAULT_DNS_HOST` 供探针默认值、诊断候选池与 VPN DNS 常量（`VPN_DNS_SERVERS`）引用。不改公共目标语义、不改 VPN DNS 运行顺序。
- **ProbeCandidates 统一顺序**：`[223.5.5.5, 119.29.29.29, 114.114.114.114]`（默认解析器优先），仅对诊断生效：PC 检测按钮候选顺序与 Android `UDP_SELF_TEST_DNS_POOL` 一致；MainActivity 说明文案改为从共享列表生成（不再手抄候选池）。
- **"DNS 转发检测"改名**：PC 检测按钮不再自称 UDP 探测——连接建立后 UDP:53 查询被引擎 DNS 分支消费、经 SOCKS5 TCP（RFC 7766）回包，日志明确"验证的是 DNS 转发路径，不是裸 UDP"。
- **响应校验收紧**：PC 检测用每次运行随机事务 ID（原固定 0x1234），校验来源 IP+端口、ID、QR、QDCOUNT≥1；Android 直连路径补来源端口校验，中继路径补目标端口与外层中继地址（IP+端口）校验，`isDnsResponse` 增加问题节域名回显比对（同样大小写不敏感），auth 回复补 VER=0x01 校验。
- **看门狗**：错误文本记录真实端口（不再硬编码 "TCP:8080"）与失败阶段（dial/auth/CONNECT/reply），目标 223.5.5.5:53 写入日志；3 次阈值策略不变。

## 确认死代码清理（A1）

- PC `last_fatal`/`fatal_mtx`：只写不读的死状态删除（`SetFault` 日志与状态机不变）。
- Android 5 处 API<23 分支删除（minSdk=24）：MainActivity 电池优化忽略检查、HostService×2 与 VPN 服务×2 的 AlarmManager 兼容分支（`>=M` 恒真）；API 26/29/31/33/34 分支全部保留。

## 行数

- PC 六 CPP：7,383 → 7,507（DNS 深度校验净增 +124：`DnsReadName`/`DnsAgeReply`/逐问题校验；报告允许"DNS 修复净增，目标下调"；精简项 -60 已抵扣）
- Android 12 KT：7,111 → 7,112（死分支 -31 与校验/常量 +32 相抵）

## 回归

- `exp_selftest` 从 28 项扩到 **32 项**（新增报告三个复现负例：异域名同 ID 拒收、大小写差异接受、越界指针拒收 + TTL 老化 118s 用例），**32/32 通过**；`relay_policy_test` **15/15**。
- 六 CPP 编译通过；APK v2+v3 签名验证通过，versionCode 88 / v0.5.10。
- 未做（按报告要求留待实机）：管理员 driver_probe、UDP/Stop 深水竞态、30 分钟温升对照。

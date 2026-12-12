# LinkHelm-exp v0.7.12 — 测试与发布限制

## 实际执行

- `tests/run_local.sh`：退出码 0，61 项 PASS（49 项 C++、12 项 Android/JVM）。
- TCP 单组 32 路与双组 64 路真实 TCP 回环；65th 会话安全回退；半关闭、背压、部分写入、RST 隔离、租约排空及同一对象重启。
- `poll_event_test.cpp`：真实 TCP 回环注入等价 ERR|HUP 事件，SO_ERROR=0；20/20 双向数据和 FIN 保留；持续无进展事件每 Socket 退避，220 ms 测试内 20 次注入，其他流继续转发。
- `event_groups_test.cpp`：分组计数、首末代表、覆盖计数、空队列。
- 单组、双组、组合事件、分组事件四组 ASan/UBSan 测试通过。见 LOCAL_TEST_v0.7.12.txt 原始输出。
- Android/JVM 12 项原有测试通过，Android 网络 Kotlin 源码保持原样，只修改版本号（117）。两条既有 Kotlin warning 保留。

## 本次实施

- 默认双组 64 路（2 x 32）原生 Socket I/O 复用；原 SOCKS5 CONNECT 逐连接独立；非单 TCP 连接封装多个业务流。接管前保留 Pump 安全回退；不重拨、不迁移已接管流、不自动重连。对非零 SO_ERROR、POLLNVAL、真实 I/O 失败仍正常记录。
- 修复 WM_PAINT/BeginPaint 绘图、子控件裁剪、GDI 区域生命周期；组合框按实际长度取文本；文件传输本地地址检测移至后台。
- 普通 Connect/Disconnect 不应调用热点启停；移除启动阶段的自动热点预查询。显式 Wi-Fi 分享才可启动热点；已有/切换中的热点不认作本程序拥有；Ethernet-only 停止不调用 WinRT StopTetheringAsync。保留 helper 回滚 JSON、按结果确认清理；未知/超时情况提示检查系统设置，不强行改变其他 profile。外部系统行为仍可能改变网络状态；不可保证所有竞态下拥有权可靠。
- 默认 FlowLog=0 使用紧凑 [stat] 及分组异常，FlowLog=1 详细诊断。移除已确认的未使用字段与无效 UI 开关，不删除功能仍在使用的 ICS/文件传输/回退 Pump。历史配置文档的独立误导性启用段已移除，历史变更记录保留。

## 尚未验证（重要）

Linux 环境没有可用 Windows SDK/MinGW 或 Android SDK；未编译完整 Windows EXE、原生 WSAPoll、WinDivert、GDI、WinRT/PowerShell、ICS helper 实际执行、APK 和 Wi-Fi Direct 双端实机。组合事件是 Linux 注入实验，不是现场 Windows revents=3 原生复现。UI/WLAN 改动和 Windows-only 最后小幅输入校验属于源码检查，未执行。ICS helper 是原工程附带二进制，无法验证其内部调用；其返回字段经字符串静态核对，非运行时证明。若热点启动/关闭状态未知或 helper 超时，应人工检查 Windows 分享设置。不能据此保证此前所有界面卡顿或现场14次异常全部消除。

## 打包后验收

1. 使用新的 exp_policy.ini.example；旧文件显式 TcpIoMux=0 仍覆盖默认值。先确认 requested=1 effective=WSAPoll workers=2 cap=64、摘要 acc 增长。
2. 双向下载/上传、多连接及 UDP/DNS 正常；64路满载时检查 bypass，不强制迁移。出现异常用 TcpIoMux=0 手动断开/重新连接作对照。
3. Connect/Disconnect 反复操作、切换页面、改变窗口前后台；检查按钮绘制、GDI 资源增长、UI 响应；X 隐藏，托盘 Quit 真正退出并排空租约。
4. 记录初始 WLAN/热点状态；单独 Connect/Disconnect 不应改变热点；Ethernet 分享启动/停止不应关闭外部 Wi-Fi 热点；主动 Wi-Fi 分享停止应仅清理本次拥有的资源。对未确认状态人工检查，不强制重试。确认 helper/系统 NAT 与原分享行为一致。
5. FlowLog=0 验证摘要和错误分组；如出现问题临时设 FlowLog=1 记录真实错误、阶段与系统码。检查停止后租约归零。

历史版本的 TEST_REPORT、LOCAL_TEST、SHA256SUMS 仅作历史资料；当前包只使用 v0.7.12 清单进行校验。

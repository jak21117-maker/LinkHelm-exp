# LinkHelm-exp v0.7.14 本地测试及交付说明

## 实施
- 基线：用户上传的 v0.7.13。双端版本 v0.7.14，Android versionCode 119。无第三方包、无自建传输协议、无 Pump。保留 SOCKS5 与 WinDivert、原 NAT/回注规则。
- Windows：6×50，共300个 TCP+UDP 共享逻辑名额。先申请租约及 lane reservation 再拨号；UDP 关联交给同一 I/O lane（控制TCP+UDP描述符），有界待发队列8个包/128KiB，异常/停止后释放。通知Socket仅loopback，非阻塞。保留每个Socket的异常退避。DNS独立限额。
- Android：普通10×50、强力20×50，实际 lane reservation 包含拨号中和活动/清理会话，缩容不迁移。UDP DatagramChannel 与TCP共享Selector；控制连接逻辑租约只计一次，UDP子计数单独维护；目标上限32/关联、512/Host；域名解析通过原Dial执行器，不阻塞Selector。HTTP CONNECT也先预留容量。普通模式低功耗策略保持，前台服务与WakeLock保留。
- Windows 状态区每5秒原位更新，合并IO/Dial/Slots。默认不追加统计。生产FastHandshake开关、无来源旧失败分类、Android旧阻塞收发超时及每UDP关联/目标线程已删除；保留仍被文件传输调用的read_some、独立诊断工具和历史测试/兼容功能。不是全工程所有历史代码删除。

## 实际测试
在 Linux / 桌面 JVM 完成 51 项 C++ PASS 和 19 项 JVM PASS，共70项不同回归检查。组合命令在最后 JVM 阶段触及工具执行时限；C++全部已输出PASS，最终复核后重跑lane/cancel；JVM独立重跑退出码0。原始记录见 LOCAL_TEST_v0.7.14.txt。C++真实Socket测试包括 300 TCP、150 TCP+150 UDP（同一池，每组50）、第301条拒绝、UDP控制EOF、排空；混合测试使用回环回显回调，不包含生产 WinDivert 注入。JVM真实生产 ProxyServer 包括UDP源端口分流、闲置释放、一次计数、混合配额竞争、10/20组、500/1000预留边界（并非500/1000条真实联网流）、TCP背压/半关闭、HTTP CONNECT停止。仍有一条编译warning。此次没有运行ASan/UBSan，未重新测量首包延迟分布。

## 限制及验收
- 无 Windows SDK/MinGW 交叉编译器及 Android SDK，未编译整个Windows程序/Windows自测工程、未运行原生WSAPoll+WinDivert、未构建APK。桌面JVM使用测试Android API shim，HostService系统行为未实机验证。
- 尚未在真实手机测量首包、耗电、温度或后台存活率。通知机制旨在降低调度等待，不保证50ms端到端响应。UDP目标/队列上限为初始保守值，真实高负载可能丢包或拒绝；不会改走直连。Windows UDP回注仍使用原同步WinDivertSend调用，需要实机压力验证；Android域名异步解析和极限UDP子目标FD场景仍需专项测试。DNS池具体陈旧连接检测未在本版重写，维持v0.7.13路径。未限制所有系统层FD数量，仅逻辑名额与UDP目标资源分开限制。
- 建议保留v0.7.13打包产物，先测试普通TCP、UDP、DNS，再验证多源多目标UDP、冷/热延迟、熄屏、强力模式切换、300会话边界、停止及托盘退出。任何实机问题可回滚完整旧版，不恢复Pump。旧FastHandshake/TcpIoMux设置忽略；FlowLog=1可输出详细诊断。

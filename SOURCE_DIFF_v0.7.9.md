# v0.7.8 → v0.7.9 源码差分

基线压缩包 SHA-256: `1f6c3468a3324d2d56046413a816f742c0b95c8c742ad6000e5ecff45bfb3ba6`

原有文件：118；修改 15；字节级保留 103；删除 0。新增四个版本相关文档（测试报告、原始输出、差分记录、校验清单）。

## 修改的原文件

| 路径 | 变更范围 |
|---|---|
| `README.md` | 版本及更新说明 |
| `README_zh.md` | 版本及更新说明 |
| `RELEASE_NOTES.md` | 版本及更新说明 |
| `android/app/build.gradle.kts` | Android 版本/版本号 |
| `android/app/src/main/java/com/linkhelm/exp/ProxyServer.kt` | 双类配额租约、目标 Socket 所有权、错误诊断、单次启动 |
| `exp_policy.ini.example` | 配置说明，默认值不变 |
| `src/app_main.cpp` | Windows 版本 |
| `src/exp_engine.cpp` | TCP/DNS/UDP 租约接入、日志及排空 |
| `src/exp_socks5.cpp` | 阻塞模式恢复检查、拨号源端口 |
| `src/exp_socks5.h` | 拨号计时结构/接口 |
| `src/link_coord.h` | move-only SessionLease、代次与统一配额、通用有界事件环 |
| `tests/coord_test.cpp` | 租约及拨号事件并发测试 |
| `tests/exp_selftest.cpp` | Windows 自测接口同步（未编译运行） |
| `tests/host_jvm/HostLoopbackTest.kt` | 真实拒绝、注入异常、停止取消及恢复测试 |
| `tests/tcp_io_lane_test.cpp` | 真实 TCP 复用中的租约交接测试 |

## 原样保留的关键路径

`CMakeLists.txt`、`src/capture_filter.h`、`src/tcp_io_lane.h`、`src/deadline_recv.h`、`src/net_control.cpp`、Android `HostService.kt` / `Socks5Parser.kt` / `HttpProxyServer.kt`、`windivert/` 与 `engine/` 二进制以及 Gradle 工具链均未改动。NAT/回注算法及原协议不变。未扩大 I/O 容量或修改超时、重试策略。

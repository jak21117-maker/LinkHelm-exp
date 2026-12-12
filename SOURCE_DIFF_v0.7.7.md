# v0.7.6 → v0.7.7 source diff

Base files: 107; byte-identical: 91; modified: 16; deleted: 0. New files include the new source/test and test documents. The generated diff and checksum manifest themselves are excluded from the table below.

| Status | Path | SHA-256 v0.7.7 |
|---|---|---|
| Modified | `CMakeLists.txt` | `0e3a917c750c21459513951bd7675c101c37e98624c39d54644eb4a634b16023` |
| Modified | `README.md` | `fd3dfb1215240b424ba5b4e8d8086a0a4aff63a6611e63ec72589d521eeec24a` |
| Modified | `README_zh.md` | `6a149b3b94b17ebc523e8f1e35a50f96afa01e723a26d25f594559d919dd7ae5` |
| Modified | `RELEASE_NOTES.md` | `898bbcbe4bebf108e3b5e204522ae57eab7a4e50f48b0d4a3a90151753ae370c` |
| Modified | `android/app/build.gradle.kts` | `2c229628ca5686a59ba94198507c92c5752bc2a1e508abdf86a04d8bd0486e48` |
| Modified | `android/app/src/main/java/com/linkhelm/exp/ProxyServer.kt` | `e92cf6544944cee00f214d92cdb759e75115756a51b9bc6719304b5a7f87288e` |
| Modified | `exp_policy.ini.example` | `7f757e2879218a14956d4aaff666fab865c3ad281094e367ece431f7faa6234d` |
| Modified | `src/app_main.cpp` | `8595a2abd030dd33f30193ea09e74ff84e458e4929efbebb41a3739ed1ab6e8b` |
| Modified | `src/exp_engine.cpp` | `8ebc62c2c6922e911520935bb38812350a96b87469565b8e6f460f86e3489ffc` |
| Modified | `src/exp_socks5.cpp` | `f6a52d99f516b15addbe9819c398f77d378f914a690997f58773f79eec4edfba` |
| Modified | `src/exp_socks5.h` | `caddb6775d232df9e1887f015979dd1ecaa8ab57b73e67ace080d552327a8ad9` |
| Modified | `src/link_coord.h` | `7ef4259dd25e07caec110d3455e3584bff144f653022b9965e347d5ddb3005d5` |
| Modified | `src/tcp_io_lane.h` | `2d576f3ba358a6e1cde35b2af3cac189af9310ec7e28ddf0791c016c2f508811` |
| Modified | `tests/coord_test.cpp` | `82e4a26970f2db3429efd501f5e18a88d819f6574d466ccfa23d167fe3540747` |
| Modified | `tests/run_local.sh` | `fa977af093e551a0f981acafe0c741f5d757c614882d9ae497b712b6ea0ddc5a` |
| Modified | `tests/tcp_io_lane_test.cpp` | `bda686b59e4b60fa3f5cf96a5c5f3eb07e92dc7cb3c4cd57997679144f8ea6b6` |
| New | `LOCAL_TEST_v0.7.7.txt` | `db43695a05992254671fa937336fa06939d1eb929843df83e984cfb54ed48e21` |
| New | `TEST_REPORT_v0.7.7.md` | `643aedce7699f39d7a4ed5edadaff73f4b8d18deda06f88bfef7ddbab48f5a42` |
| New | `src/deadline_recv.h` | `ac5bf078ef5d7b9699d884594e69333d54da9b2c6a0d73b4b07e3c42ed568fde` |
| New | `tests/deadline_recv_test.cpp` | `cce848ac1cf74c542734be30a499053fe7698efe8b3a194f7026c0cfbd982364` |

## Byte-identical files

- `CHANGELOG_v0.5.10.md`
- `CHANGELOG_v0.5.5.md`
- `CHANGELOG_v0.5.6.md`
- `CHANGELOG_v0.5.7.md`
- `CHANGELOG_v0.5.8.md`
- `CHANGELOG_v0.5.9.md`
- `LICENSE`
- `SECURITY.md`
- `SOURCE_DIFF_v0.7.6.md`
- `TEST_REPORT_v0.7.5.md`
- `TEST_REPORT_v0.7.6.md`
- `THIRD_PARTY_NOTICES.md`
- `android/.gitignore`
- `android/app/libs/hev-socks5-tunnel.aar`
- `android/app/proguard-rules.pro`
- `android/app/src/main/AndroidManifest.xml`
- `android/app/src/main/java/com/linkhelm/exp/DebugUtils.kt`
- `android/app/src/main/java/com/linkhelm/exp/FileTransfer.kt`
- `android/app/src/main/java/com/linkhelm/exp/HostService.kt`
- `android/app/src/main/java/com/linkhelm/exp/HostWatchdogReceiver.kt`
- `android/app/src/main/java/com/linkhelm/exp/HttpProxyServer.kt`
- `android/app/src/main/java/com/linkhelm/exp/MainActivity.kt`
- `android/app/src/main/java/com/linkhelm/exp/Myvpnservicetun2socks.kt`
- `android/app/src/main/java/com/linkhelm/exp/Socks5Parser.kt`
- `android/app/src/main/java/com/linkhelm/exp/UdpProbe.kt`
- `android/app/src/main/java/com/linkhelm/exp/UpstreamNetworkManager.kt`
- `android/app/src/main/java/com/linkhelm/exp/WiFiDirectBroadcastReceiver.kt`
- `android/app/src/main/res/drawable/app_logo.webp`
- `android/app/src/main/res/drawable/ic_launcher_background.xml`
- `android/app/src/main/res/drawable/ic_launcher_foreground.xml`
- `android/app/src/main/res/mipmap-anydpi-v26/ic_launcher.xml`
- `android/app/src/main/res/mipmap-anydpi-v26/ic_launcher_round.xml`
- `android/app/src/main/res/mipmap-hdpi/ic_launcher.webp`
- `android/app/src/main/res/mipmap-hdpi/ic_launcher_foreground.webp`
- `android/app/src/main/res/mipmap-hdpi/ic_launcher_round.webp`
- `android/app/src/main/res/mipmap-mdpi/ic_launcher.webp`
- `android/app/src/main/res/mipmap-mdpi/ic_launcher_foreground.webp`
- `android/app/src/main/res/mipmap-mdpi/ic_launcher_round.webp`
- `android/app/src/main/res/mipmap-xhdpi/ic_launcher.webp`
- `android/app/src/main/res/mipmap-xhdpi/ic_launcher_foreground.webp`
- `android/app/src/main/res/mipmap-xhdpi/ic_launcher_round.webp`
- `android/app/src/main/res/mipmap-xxhdpi/ic_launcher.webp`
- `android/app/src/main/res/mipmap-xxhdpi/ic_launcher_foreground.webp`
- `android/app/src/main/res/mipmap-xxhdpi/ic_launcher_round.webp`
- `android/app/src/main/res/mipmap-xxxhdpi/ic_launcher.webp`
- `android/app/src/main/res/mipmap-xxxhdpi/ic_launcher_foreground.webp`
- `android/app/src/main/res/mipmap-xxxhdpi/ic_launcher_round.webp`
- `android/app/src/main/res/values-night/themes.xml`
- `android/app/src/main/res/values/colors.xml`
- `android/app/src/main/res/values/strings.xml`
- `android/app/src/main/res/values/themes.xml`
- `android/app/src/main/res/xml/backup_rules.xml`
- `android/app/src/main/res/xml/data_extraction_rules.xml`
- `android/build.gradle.kts`
- `android/gradle.properties`
- `android/gradle/libs.versions.toml`
- `android/gradle/wrapper/gradle-wrapper.jar`
- `android/gradle/wrapper/gradle-wrapper.properties`
- `android/gradlew`
- `android/gradlew.bat`
- `android/settings.gradle.kts`
- `engine/linkhelm_ics.exe`
- `linkhelm_direct_exes.txt.example`
- `sponsor_qr.png`
- `src/capture_filter.h`
- `src/dns_shared.h`
- `src/exp_engine.h`
- `src/file_transfer.cpp`
- `src/file_transfer.h`
- `src/ft_receiver.h`
- `src/net_control.cpp`
- `src/net_control.h`
- `src/textconv.h`
- `src/tray.cpp`
- `src/tray.h`
- `tests/egress_compare.ps1`
- `tests/exp_selftest.cpp`
- `tests/host_jvm/HostLoopbackTest.kt`
- `tests/host_jvm/run.sh`
- `tests/relay_policy_test.cpp`
- `tests/verify_baseline.ps1`
- `tools/probe_common.cpp`
- `tools/probe_common.h`
- `tools/probe_driver.cpp`
- `tools/probe_fast_ab.cpp`
- `tools/probe_health.cpp`
- `tools/probe_main.cpp`
- `tools/probe_socks5.cpp`
- `windivert/WinDivert.dll`
- `windivert/WinDivert64.sys`
- `windivert/windivert.h`

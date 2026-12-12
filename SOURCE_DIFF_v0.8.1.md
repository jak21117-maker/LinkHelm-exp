# v0.8.0 → v0.8.1

Baseline files: 160. Unchanged byte-for-byte: 137. Modified: 22. Added: 4. Removed: 1.

Field-log driven fixes on both ends; no protocol, group-size or dependency changes.

## Modified
- README.md
- README_zh.md
- RELEASE_NOTES.md
- android/app/build.gradle.kts
- android/app/src/main/java/com/linkhelm/exp/FileTransfer.kt
- android/app/src/main/java/com/linkhelm/exp/HostService.kt
- android/app/src/main/java/com/linkhelm/exp/HttpProxyServer.kt
- android/app/src/main/java/com/linkhelm/exp/MainActivity.kt
- android/app/src/main/java/com/linkhelm/exp/Myvpnservicetun2socks.kt
- android/app/src/main/java/com/linkhelm/exp/ProxyServer.kt
- android/app/src/main/java/com/linkhelm/exp/UdpProbe.kt
- android/app/src/main/res/xml/backup_rules.xml
- android/app/src/main/res/xml/data_extraction_rules.xml
- src/app_main.cpp
- src/exp_engine.cpp
- src/exp_socks5.cpp
- src/file_transfer.cpp
- src/tcp_io_lane.h
- src/tcp_io_pool.h
- src/tray.cpp
- src/tray.h
- tests/tcp_io_pool_test.cpp

## Added
- LOCAL_TEST_v0.8.1.txt
- SHA256SUMS_v0.8.1.txt
- SOURCE_DIFF_v0.8.1.md
- TEST_REPORT_v0.8.1.md

## Removed
- SHA256SUMS_v0.8.0.txt (replaced by the v0.8.1 manifest)

## Change summary
- Windows tray: NOTIFYICON_VERSION_4 event handling, taskbar-restart re-add,
  single-instance TOPMOST activation, brand icon DestroyIcon.
- Windows engine/log: Start() failure paths converge to Stop() (incl. the
  post-WinDivertOpen cancel black hole), no zero-stats dump on failed
  preflight, linkhelm.log appends (8 MiB rotation), DNS link-side re-dial,
  SERVFAIL for oversized queries, leak/blocked counter split, adapter-list
  retry, PID-cache bound.
- SOCKS5/UDP: relay source-port + RSV validation, drop-don't-truncate,
  control-link TCP keepalive, SIO_UDP_CONNRESET wired.
- File transfer: receiver credential verification (AUTH/PAIR), 64-bit resume
  seek, validated/removed host route, CREATE_NEW temp script, quoted Run key.
- IO pool: Stop clears reserved tickets (+ guarded stale Release),
  SubmitWatchReserved healthy-lane fallback, Lane::Stop self-join guard.
- Android: WIFI_MODE_FULL lock in normal mode, UDP idle 300 s → 900 s,
  watchdog 3 min → 2 min, passphrase reuse fix below API 28, RFC1929
  brute-force guard, lwip.yml backup exclusion + delete-on-stop, HTTP proxy
  header bounds and proxy-credential stripping, UdpProbe domain BND.ADDR,
  @Volatile run flags, daemon engine thread, turbo copy 10/20.
- Tests: tcp_io_pool_test encodes the new restart contract.

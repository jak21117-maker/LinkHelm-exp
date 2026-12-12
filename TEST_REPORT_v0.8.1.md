# TEST_REPORT_v0.8.1

Build/test gate executed on 2026-12-11 (MinGW-w64 g++ 16.2.0 ucrt, JDK 17.0.20, Gradle 8.13, AGP/SDK android-35, build-tools 35.0.0).

## Windows gate (build081_pc.py)

- Syntax check: 6/6 production units (app_main, exp_engine, exp_socks5, file_transfer, net_control, tray).
- Linked: 8 test binaries + LinkHelmProbe + LinkHelmExp (static, gc-sections).

| Suite | Result |
|---|---|
| exp_selftest | 62 passed, 0 failed |
| relay_policy_test | 14 passed, 0 failed |
| coord_test | 15 groups, all PASS |
| tcp_io_lane_test | 7 groups, all PASS |
| tcp_io_pool_test | 20 groups, all PASS |
| event_groups_test | 1 group PASS |
| deadline_recv_test | 7 groups, all PASS |
| cancel_io_test | 6 groups, all PASS |

Notes:
- exp_selftest must run from the project root (it loads `windivert/WinDivert.dll` for the checksum-helper cases); run from elsewhere the DLL-dependent cases fail for environmental reasons, which is how the v0.8.0 gate was executed too.
- tcp_io_pool_test group "stop clears stale reservations" was updated with the code: Stop() now clears reserved tickets (v0.8.0 wedged restart when a ticket holder was destroyed during shutdown); the stale-Release no-op is asserted.

## Android gate

- `gradlew assembleRelease --no-daemon`: BUILD SUCCESSFUL in 2m 16s, 50/50 tasks (R8 + resource shrink; only pre-existing deprecation warnings).
- APK signed with the same certificate as every release since v0.5.0: SHA-256 9e48ba9f51dc12ea5983ee7d7152bd7897255ee4b4dfae2a868674eebde5c4b1 (installs over v0.8.0 without uninstall).
- versionCode 121 / versionName v0.8.1.

## Not verified here (same class as v0.8.0)

- No on-device run: the Wi-Fi lock behavior, watchdog interval, UDP idle window and tray interactions need real hardware.
- No WinDivert driver-path test on this machine (no admin).
- The selftest's "WinDivert.dll helper API" case covers only the no-driver helper subset.
- 0-length UDP/fragment packets now count in `blocked` (not `leak`): expect the stats line semantics to change accordingly.

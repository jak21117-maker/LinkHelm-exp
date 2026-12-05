# LinkHelm-exp v0.6.0

Release notes covering the changes from **v0.5.0** to **v0.6.0** on both the Windows and Android sides. The WinDivert + SOCKS5 data plane, the capture filter and the no-virtual-adapter / no-system-DNS / no-route-table guarantees are unchanged.

### v0.6.0 — changes since v0.5.0

**Unified DNS scheduling (both sides)**
- Each side now has one DNS control entry point for query building, reply
  matching and probing; the UI, the watchdog and the host service call it
  directly instead of maintaining separate protocol paths.
- Reply validation uses unsigned transaction IDs and the correct opcode mask.
  One diagnostic pass reuses a single SOCKS5 UDP association across candidates;
  a generation guard prevents stale workers from injecting old results.

**Runtime efficiency**
- A shared child-process runner (netsh / service / route) with bounded output
  draining, a timeout and an exit code replaces duplicated launch-and-wait code.
- Table-driven stats fields, cached UI controls and fonts, and no whole-map
  metrics copy on the phone reject path. Each handshake stage is bounded by one
  monotonic deadline; warnings are throttled per category.

**Clearer statistics and logs**
- Target-side failures (upstream timeout / refused / unreachable) are counted
  separately from proxy-link errors (phone unreachable, authentication,
  protocol).
- A cancelled dial — including a successful dial overtaken by Stop — is
  recorded as cancelled, never as a failed connection.
- Default logs show a periodic summary (`connected`, `upstream_fail`,
  `cancelled`, `proxy_error`, `admission_reject`); per-flow reasons stay in the
  detailed log.

**Android**
- versionName **v0.6.0**, versionCode 91. The phone-side SOCKS5 Host data plane
  and signing identity are unchanged from the mainline app.

**Verification**
- PC: clean syntax check; self-test **40/40**; relay policy tests **15/15**;
  main executable linked.
- Android: `assembleRelease` succeeded; APK signed and verified with v2/v3.
- Driver-level and live-device checks remain the user's own acceptance step
  (`driver_probe.exe`, real-phone run).


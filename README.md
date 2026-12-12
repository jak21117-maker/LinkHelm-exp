# LinkHelm-exp

**v1.0.0 — hardening release: one data plane (dial + IO), P0 fixes, deduplication**

Changes since v0.8.0. Windows: generation-tagged IO reservation tickets, a portable lane stop guard, 16 KiB per-direction buffers, a bounded DNS executor, in-place DNS cache refresh, an event-driven file log with write-time rotation, thread-local SOCKS5 UDP buffers, and one documented UDP lifetime ladder (target 30 s / PC mapping 300 s / association 900 s / TCP 3 h). Android: banned-IP rejects now release their resources and clear on a credential change, session profiles no longer override the 900 s UDP association idle, and HTTP request bodies are validated up front then streamed in 8 KiB chunks with a 32 MiB cap. Duplicated logic removed: the serial SOCKS5 handshake is the only handshake implementation; exp_engine.cpp shrank from 3150 to 1588 lines. The file-transfer wire protocol is unchanged and is now covered by a real loopback test (credentials, SHA-256, placement). Windows suites all green; Android JVM regression 19/19 groups. Android versionCode 124. See TEST_RESULTS_v1.0.0.md.

**Historical v0.8.0 notes**

**v0.8.0 — stability and lifecycle consolidation**

- Default StopOnLinkLoss=1: sustained endpoint dial failures, no recent verified received peer I/O, manager-owned stop; no automatic reconnect. Existing explicit 0 is honored. Capture release may expose other system routes.
- Windows 6×50 shared TCP/UDP event-driven I/O; bounded shared dial executor (4 initial, up to 32, queue 128, 5s queue lifetime). DNS remains independently bounded at 64, checks stale pooled links, and uses a 20s absolute per-query budget.
- Android normal 10×50, strong 20×50; targeted UDP Selector wakeups, no Pump. Windows status still updates in-place every 5s.
- Select the Wi-Fi sharing radio or revisit the Connect tab to query hotspot credentials asynchronously. Hotspot start uses only system tethering; Ethernet uses its own helper. Unconfirmed mutation blocks repeats until the user checks Windows Settings and restarts LinkHelm. Never claim external hotspot ownership.
- VersionCode 120; see TEST_REPORT_v0.8.0.md and LOCAL_TEST_v0.8.0.txt. Native Windows driver/WinRT and Android APK/device tests are outstanding. Keep v0.7.14 as external rollback.

**Historical v0.7.14 notes**

**v0.7.14 — Shared TCP/UDP I/O, fast handoff**

- Windows: 6 WSAPoll lanes, 50 logical TCP/UDP sessions per lane, 300 total; a loopback wakeup socket removes the normal poll-timeout admission wait. Reserve before dial. UDP ASSOCIATE control and relay descriptors share the same lanes as TCP.
- Android: normal 10×50, strong 20×50. TCP and UDP share Selector workers; UDP target channels are separately bounded at 32/association and 512/host. Domain resolution uses the bounded Dial executor. A UDP association counts once. Shrink drains existing sessions without migration.
- Status replaces itself every 5 seconds, not an appended log line. Standard SOCKS5 handshake only; TcpIoMux and FastHandshake old settings no longer select a production backend. No new protocol or third-party dependency.
- VersionCode 119. See TEST_REPORT_v0.7.14.md and LOCAL_TEST_v0.7.14.txt for actual Linux/JVM tests and native-device limitations. Keep v0.7.13 for external rollback.

**Historical notes (old defaults and configuration keys below are not current instructions)**

**v0.7.12 — local I/O multiplexing stability, UI and WLAN ownership**

> - Two 32-session WSAPoll workers remain the default. ERR|HUP with zero SO_ERROR uses real nonblocking I/O and per-socket backoff instead of immediate termination.
> - Child-clipped painting, no startup hotspot query, separate Connect and sharing controls, cleanup limited to confirmed owned sharing resources.
> - FlowLog=0: compact periodic stats and grouped errors; FlowLog=1: detailed diagnostics. TcpIoMux=0 remains available.
> - Android networking unchanged, versionCode 117. See TEST_REPORT_v0.7.12.md for scope and limitations.

**Historical v0.7.11 notes**

**v0.7.11 — real local I/O multiplexing preferred**

> - Two independent WSAPoll workers, 32 connected TCP pairs each; least-active selection. The same Session Lease crosses handoff, and capacity is released only after finalization.
> - `TcpIoMux=1` is now the default. Existing explicit `TcpIoMux=0` remains an emergency rollback; full/unavailable/setup-bypass handoffs use the same sockets before consuming bytes. No active replay or runtime reconnect.
> - SOCKS5, WinDivert/NAT, DNS, UDP, tray and cancellation behavior unchanged. Android network implementation unchanged, versionCode 116. See TEST_REPORT_v0.7.11.md for actual tests and native-device limits.

**Historical v0.7.10 notes**

**v0.7.10 — cancellation, responsive UI and orderly shutdown**

> - Cancellable SOCKS5 and relay I/O; existing CONNECT budgets and Session Lease unchanged. Nonblocking UDP avoids capture-side send waits; Pump uses two threads instead of three.
> - Window X hides to an available tray; tray Quit drains owned tasks; logs are bounded and batched. No new protocol or dependency.
> - Android v0.7.10/versionCode 115, unchanged network implementation. TcpIoMux=0 and StopOnLinkLoss=0 remain safe defaults. See `TEST_REPORT_v0.7.10.md` and `LOCAL_TEST_v0.7.10.txt` for local test results and Windows/device validation limits.

**Historical v0.7.9 notes**

**v0.7.9 — generation-scoped Session Lease and target dial diagnostics**

> - LinkCoord now issues move-only, generation-stamped leases to TCP, DNS and UDP workers; no direct counter decrement outside the lease. A TCP handoff retains the same lease; no data-plane lock or protocol change. Android control and UDP quota releases are guarded by idempotent lease tokens, with per-instance lifecycle isolation.
> - Target socket registration and publication are serialized with stop; port zero returns general failure rather than refused. Per-target timeout and refusal remain real errors. No added retry or timeout inflation; Android target budget remains 15s, Windows CONNECT reply budget 18s.
> - Bounded 128-entry dial-event ring retains per-stage timing and local TCP source port for cross-end correlation. No new handshake, dependency, capture/NAT change or reconnect policy.
> - Actual 32-session local WSAPoll I/O lane remains opt-in (`TcpIoMux=1` in **exp_policy.ini** next to the EXE); same-socket pre-handoff Pump fallback preserved. `StopOnLinkLoss=0` remains default. Android versionCode 114.
> - See `TEST_REPORT_v0.7.9.md` and `LOCAL_TEST_v0.7.9.txt`. Linux/JVM tests are not Windows/Android device validation.

**Historical v0.7.8 notes**

**v0.7.8 — shared session admission, endpoint loss and shutdown drain**

> - LinkCoord owns one generation's TCP/DNS/UDP admission and counters. Existing socket owners release slots; Stop closes admission and waits for drain. SOCKS5 wire protocol is unchanged.
> - `TcpIoMux=1`: actual local WSAPoll I/O multiplexing, up to 32 independent already-connected socket pairs, 32 KiB per direction. Pre-handoff setup failure or capacity bypass uses the original pumps without replay. Default remains 0; the retired `CoordShadow` setting is ignored.
> - Consecutive endpoint dial network failures spanning at least 30 seconds, without recent verified I/O, report endpoint loss. Idle TCP=0, upstream failure and auth rejection do not trigger Stop. Optional `StopOnLinkLoss=1` requests a manager-owned Stop, never reconnect; default 0 reports only. Capture release can expose another Windows route.
> - Windows X exits after drain; explicit tray hide remains. Android generation guards and listener/SOCKS5/HTTP shutdown ownership improved; versionCode 113.
> - See `TEST_REPORT_v0.7.8.md` and `LOCAL_TEST_v0.7.8.txt`; Linux/JVM tests are not Windows/Android device validation.

**Historical v0.7.7 notes**

> - No new wire protocol or dependency. `TcpIoMux=0` remains the safe default; set `TcpIoMux=1` in `exp_policy.ini` for actual WSAPoll multiplexing of up to 16 already-connected SOCKS5 socket pairs.
> - TCP lane start/reset and pre-handoff bypass are separated from accepted-flow errors; legacy Pump preserves the first I/O fault. Recent TCP terminal events use a bounded 64-entry ring, drained outside the lane by the existing stats/Stop owner.
> - DNS exact reads continue after a one-second wait slice; explicit Stop cancels pending receive waits. A reused DNS connection gets at most 3 seconds of the existing 20-second deadline, preserving the original single stale-pool compensation; fresh reads use the remaining deadline. DNS result and attempt counters are separate.
> - UDP inactive state is not a handshake failure count. End reasons are separate. Android versionCode 112, with existing quotas and forwarding preserved and an additional quota-balance diagnostic.
> - See `TEST_REPORT_v0.7.7.md` and `LOCAL_TEST_v0.7.7.txt` for actual portable tests and device limitations.

**Historical v0.7.6 notes**

> - SOCKS5 wire protocol, capture filter, NAT and DNS path unchanged. LinkCoord classifies and observes; no health-triggered stop or reconnect.
> - `TcpIoMux=0` (default): original blocking pumps. `TcpIoMux=1`: one WSAPoll worker services up to 16 independent, already-connected TCP pairs; bounded 32 KiB per direction. New flows fall back to legacy before handoff if the lane is unavailable. No live replay/migration.
> - UDP queue/state handoff and handle lifetime fixes; Android shared per-client reservation is serialized across TCP controls and UDP associations. Android versionCode 111.
> - See `TEST_REPORT_v0.7.6.md` for Linux/JVM evidence and Windows/Android device limits.

**Historical v0.7.5 notes**

> - No probe-triggered stop/reconnect; existing SOCKS5 transport remains the only data path.
> - TCP/DNS/UDP reservation is serialized against explicit stop; UDP reserves before publishing INIT and the worker owns its association close.
> - Optional `CoordShadow=1` counts existing TCP flows in four virtual groups; it is not wire multiplexing. Android shares its existing global slot CAS and reports slot usage.
> - Existing dependencies, capture filter and packaging remain unchanged.


> ### What's new from v0.7.3 to v0.7.4
> - **Single stop owner / generation isolation / complete drain** — the liveness watchdog now only submits a stop REQUEST (generation-stamped); the UI worker is the sole executor. New flows are refused via an admission gate before the zero-budget re-check, so nothing slips in between sample and commit. A generation counter prevents late old-generation events from stopping a new session. On a drain timeout the registry/DLL stay alive and `IsDrained()` stays false — no reset, no new Start until the detached tasks actually exit.
> - **Loss decision hardened** — strict `==0` across TCP+DNS+UDP (negative counters are anomalies → Check only); the LAN failure must be fresh; no confirmed phone IO (real CONNECT / relayed DNS / ready UDP association, cache hits excluded) in the 60s window vetoes a stop; explicit SOCKS5 auth rejection prompts a credential check and never counts as phone loss.
> - **uptime init fix** — reset before any worker thread is created (v0.7.3 set it after `expire_thr`).
> - **WinDivert ABI alignment** — helper typedefs use `decltype` from the shipped header (BOOL), and a failed parse is dropped fail-closed.
> - **No WFP, no backend split** — data plane unchanged: SOCKS5 / NAT / DNS pool / UDP associate / 18s CONNECT / TCP cap=400. LinkCoord remains header-only and side-effect-free.

> ### What's new from v0.7.2 to v0.7.3
> - **Confirmed phone-loss disconnect**: v0.7.1/0.7.2 only *classified* a dead phone, leaving the UI stuck at "connected" while TCP slots sat at 0 and the connected counter froze. The watchdog now tears down on a **two-factor confirmation**: `probe_strikes` consecutive LAN/AUTH failures (`CheckRequired`) **AND** `tcp_slots == 0`. A single failed probe, an upstream/egress degradation, or any live TCP session cannot disconnect. Teardown faults the state and emits `PHONE_LOST_AUTO_DISCONNECT`; the UI resets to "not connected" with **manual reconnect only**.
> - **Stats uptime**: aggregate row now carries `up=<seconds>` (monotonic `steady_clock`) alongside the existing timestamp and target-failure buckets.
> - **Data plane frozen**: SOCKS5 / NAT / DNS pool / UDP associate / 18s CONNECT budget / TCP cap=400 unchanged from v0.7.2. LinkCoord stays header-only and side-effect-free.

> ### What's new from v0.7.1 to v0.7.2
> - **Hard-error unwind**: pump hard errors now call `TcpSession::AbortIo()` — a mutex-guarded `shutdown(SD_BOTH)` on both legs wakes the sibling pump immediately instead of closing sockets out from under it (send path) or leaving it blocked on a dead leg (recv path). Slot release happens in SessionFinalize after both pumps join; clean-EOF half-close is preserved.
> - **Timestamped stats row** with target-failure sub-buckets (timeout/refused/unreachable) in the normal log — no FlowLog needed for triage.
> - **Data plane frozen**: the 54→21-34 startup slot shape is app-driven connect bunching decaying naturally (per the v0.7.1 audit), not a leak; SOCKS5/NAT/DNS/UDP/cap/budgets unchanged.

> ### What's new from v0.7.0 to v0.7.1
> - **P0 fix** — v0.7.0 nested `WinDivert.dll`/`WinDivert64.sys` under `windivert/` while the EXE loads them from its own directory, so a clean extract failed to load WinDivert and never reached the SOCKS5 preflight ("no network"). Both files now ship next to `LinkHelmExp.exe`; verified by a clean-extract self test. `exp_socks5.cpp/.h` remain byte-identical to v0.6.7.
> - **LinkCoord is now a header-only pure `EvaluateProbe`** — the per-app map/mutex/hook bookkeeping (no consumer, critical-path lock, shared-IP mis-accounting) is gone. Probe failures never stop the engine.
> - **tests/tools restored** in the source tree (incl. new `coord_test` 7/7); the win64 package still ships no test binaries.

> ### What's new from v0.6.7 to v0.7.0
> - **LH-Mux fully removed on both ends** — no `lh_mux` sources, no loopback bridge, no 1084 listener, no handshake waits; the mux-start startup gate (a v0.6.7 P0: an auxiliary failure could abort startup) is gone with it. SOCKS5 remains the only business channel in the original v0.6.7 order.
> - **New LinkCoord (~100 lines)** — a local state + fail-decision module: per-app TCP/UDP/DNS channel ownership and reuse records, surfaced in the stats line. No socket, no thread, no port, never in the per-packet forwarding path; a coordination failure can never block SOCKS5.
> - **No more fail-driven disconnects** — the liveness watchdog only classifies (Healthy / UpstreamDegraded / Suspect / CheckRequired) and logs on state change; the old SetFault → auto-disconnect teardown is removed. One failed probe never stops the engine; the next probe retries on a brand-new connection.
> - **Gates** — selftest 62/62, relay 15/15, LinkCoord decision 4/4; Android versionCode 105 / v0.7.0, v1+v2+v3 signed.
>
> Full details in [RELEASE_NOTES.md](RELEASE_NOTES.md).

**Baseline: v0.5.0 — experimental branch: transparent proxying without a virtual adapter (WinDivert + SOCKS5), rebuilt from the LinkHelm 1.1.3 baseline**

This repository is an independent experimental branch of LinkHelm. The code descends from the LinkHelm 1.1.3 desktop app (UI polish, reconnect governance, ICS and file transfer are retained); Wintun+lwIP and the store booster were removed, and the data plane was replaced with WinDivert+SOCKS5 aligned with the ProxyBridge architecture.

This is an independent experimental branch of the LinkHelm v1.1.x C++ desktop client (separate from the mainline stable repo). Goal: **no TUN/virtual adapter, no modification of the system default route** — let Windows native apps transparently reach the internet through the phone (SOCKS5 Host on the Wi-Fi Direct link), and keep the **real Wi-Fi adapter showing "Internet connected"** (NCSI probing travels the same capture path; no registry hijacking).

## Differences from the mainline (LinkHelm 1.1.3)

| Item | Mainline LinkHelm 1.1.3 | LinkHelm-exp v0.6.7 |
|---|---|---|
| Data plane | Wintun (TUN) → hev-socks5-tunnel (lwIP) → SOCKS5 | WinDivert intercept → local TCP reflection bridge / SOCKS5 UDP ASSOCIATE → SOCKS5 |
| Virtual adapter | LinkHelm-IwIP (lwIP adapter) | **None** |
| Default route | 0.0.0.0/1 + 128.0.0.0/1 bound to TUN | No route change — read-only diagnostics only (the early half-route experiment was removed in beta0.1.2) |
| Store booster | Present (mihomo) | **Removed** |
| Connection page / sharing-transfer page | Kept | **Kept as-is** (ICS sharing, file-transfer helper, UDP detection) |
| Phone side | SOCKS5 Host (RFC 1929 auth) | 100% reused, zero changes |
| Admin rights | Not required for normal use | **Required** (loads the WinDivert64.sys driver) |
| Runtime logs | Bilingual UI labels | Runtime logs are English-only; UI labels keep bilingual `TR()` |

## Data path

```
TCP:  App → Windows native stack → WinDivert captures SYN/flow
      → address reflected to a local listener (middle kernel connection:
        orig_ip:app_port ↔ app_ip:local_port)
      → listener accept → RFC 1929 auth → SOCKS5 CONNECT(original target)
      → phone → internet
UDP:  App datagram → WinDivert capture → session by source endpoint
      → RFC 1929 + UDP ASSOCIATE
      → relay encapsulation (RSV/FRAG=0, ATYP=IPv4) → phone relay
      → return packet endpoint-validated → rebuild IP/UDP header
      → WinDivert inbound reinject
```

The TCP reflection scheme is inspired by okatodev/wfp-divert (MIT), with the P0 issues from the architecture study fixed:

1. The SOCKS5 client implements **method 0x02 username/password auth** (wfp-divert only had 0x00);
2. The UDP ASSOCIATE handshake **does not hold a global lock** (a slow handshake does not block other UDP flows);
3. Every UDP return packet **validates the relay endpoint**; FRAG≠0 is dropped outright (no silent corruption);
4. Proxy failure is **fail-closed dropped** with counter/log — never passed through as-is (the early fail-open behaviour was the source of the egress-IP hop).

## Routing strategy (does not modify the route table)

**The engine never touches the system route table.** The default route is not replaced and no half-routes are added (the early half-route experiment was removed long ago; the transfer host route is scoped, verified and removed per transfer). WinDivert capture is independent of the route table.

On Start the engine only does **read-only diagnostics**: `GetBestRoute` compares the phone link's egress interface with 1.1.1.1, prints `ENGINE_ROUTE_SNAPSHOT` (including whether a legacy `LinkHelm-IwIP` / Wintun virtual adapter is detected, with `ENGINE_BASELINE_WARN`). EXP **does not** disable, rename, or re-route any adapter. All public TCP/UDP is taken over by the WinDivert NETWORK layer; NCSI probing shares the same capture path.

## Build

```
cmake -S . -B build -G "MinGW Makefiles" ^
      -DCMAKE_CXX_COMPILER=../toolchain/mingw64/bin/g++.exe
cmake --build build --parallel
```

Output `build/LinkHelmExp.exe` (statically linked libgcc/libstdc++/winpthread, no runtime DLL dependency). WinDivert is loaded via `LoadLibrary`, no import library needed. Tests and diagnostics are opt-in: `-DLH_BUILD_TESTS=ON` / `-DLH_BUILD_DIAGNOSTICS=ON`; the release staging uses an explicit allowlist and never copies `build/*.exe`.

## Deployment (dist/)

```
LinkHelmExp.exe            main program
WinDivert.dll              LGPL-2.1/GPL-2.0 dual license (reqrypt.org)
WinDivert64.sys            WinDivert kernel driver (must sit beside the DLL)
engine/linkhelm_ics.exe    ICS sharing module (same build as the mainline)
```

Running requires **Administrator rights** (to load WinDivert64.sys). Windows 10/11 x64 only. On first run the WinDivert service is installed; uninstall happens automatically when the program exits.

## Experimental boundaries (honest disclosure)

- **The driver layer is not tested on this dev box**: `WinDivertOpen` returns `err=5` (no admin). Run `LinkHelmProbe.exe driver` as Administrator to decide whether real outbound packets can be captured and injected inbound UDP can be received. Without elevation it prints `SKIP / NOT PROVEN` — not a pass.
- `tests/exp_selftest.cpp` and `tests/mux_test.cpp` are CI-only; no test binary is shipped in `win64.zip`. Assertion count is not proof of internet access.
- IPv6 global unicast egress is **explicitly blocked and counted** (the phone SOCKS5 has no IPv6 capability); local link-local / multicast are passed. The DNS proxy returns NOERROR empty answer for AAAA.
- UDP:443 / IPv6 / AAAA policies are controlled by the optional `exp_policy.ini`; **defaults are the field-proven stable values**; template in `exp_policy.ini.example`. Change one item at a time, keep logs.
- NAT key collision (different local address/dest port reusing the same `{dst_ip, src_port}`) is **rejected for reuse and counted**; FIN/RST retires the mapping immediately (aligned with ProxyBridge conntrack), with a 30 s silent fallback reclamation (outbound FIN uses a 5 s retire).
- IP fragmented packets (non-first fragment) cannot match the NAT table and are dropped per policy (rare under LAN MTU 1500).
- Each TCP connection uses 2 pump threads, bounded by the TCP session budget; the former `ConnectConcurrency` setting was documentation-only and has been removed.
- Multi-device gateway (FORWARD+NAT) is a separate topic per the design doc and is not promised in this repo.

## Directory

```
src/          PC sources (app_main / exp_engine / exp_socks5 / net_control / file_transfer / tray)
tests/        CI self-tests only (never in win64.zip)
tools/        LinkHelmProbe unified diagnostics source
android/      phone-side SOCKS5 host (Kotlin)
windivert/    WinDivert headers and runtime files
engine/       linkhelm_ics.exe (ICS helper launched by app_main)
ci/           debug keystore used for local signed builds
```

## Field diagnosis: one `LinkHelmProbe.exe`

`LinkHelmProbe.exe` ships **inside the runtime win64 package** from v0.6.7.
All CI test EXEs remain excluded from the runtime bundle.

```
LinkHelmProbe.exe socks5   --phone 192.168.49.1 --auth-file creds.txt
LinkHelmProbe.exe fast-ab  --phone 192.168.49.1 --rounds 20 --auth-file creds.txt
LinkHelmProbe.exe health   --phone 192.168.49.1 --auth-file creds.txt
LinkHelmProbe.exe driver   --phone 192.168.49.1     (Administrator only)
LinkHelmProbe.exe all      --phone 192.168.49.1 --include-driver
```

The auth file has the account on line 1 and password on line 2; environment
variables `LH_PROBE_USER` / `LH_PROBE_PASS` are also accepted. Credentials are
never accepted on the command line, printed or logged. Each subcommand emits
its own `PASS / FAIL / SKIP / NOT_RUN`; SKIP is explicitly **not** a pass.
Exit codes: `0` all required PASS, `1` failure, `2` no permission/insufficient
evidence, `3` bad arguments. `driver` requires explicit opt-in and elevation,
uses a random port + nonce and parses the documentation address correctly;
it shares the product's capture-filter builder instead of a hand-copied string.

## Retired LH-Mux/1

Removed in v0.7.0; TransportMode/MuxPort are unsupported. Current versions use SOCKS5 with local socket I/O multiplexing.

## Changelog

### v0.6.7 — changes since v0.6.0

**LH-Mux/1 three-channel data plane (opt-in)**
- One authenticated PC→phone session carries three logical channels: TCP
  streams, DNS short transactions and UDP contexts. Windows via
  `src/lh_mux_net.cpp`, Android via `MuxHostServer.kt`; select with
  `TransportMode=mux` + `MuxPort=1084` in `exp_policy.ini`. The proven
  SOCKS5 path stays the default; no silent fallback.
- Wire format locked by golden vectors (127.0.0.1:80 / 8.8.8.8:53 /
  1.2.3.4:443) asserted in `mux_test.cpp` AND against the real compiled
  Kotlin classes on the JVM.
- Session lifecycle hardened: waiters notified on arrival, auth failures
  cannot deadlock the reader, faults shut down/join/close in order, flow
  release sends a cancel RST, locally timed-out opens cancel the remote
  dial. Half-close correct, no 30 s idle kill, no dropped chunk
  remainders; limits map to `admission` / `ack-timeout`, never target_fail.

**Bug fixes (PC)**
- Serial and pipelined SOCKS5 dials share one dial-and-auth path; the
  precheck / egress probe dials once instead of twice.
- One dial → exactly one terminal verdict (ok / fail / cancel); cancelled
  dials never count as failed connections; reply classification is
  explicit and duplicate / write-only stats fields were removed.

**Experience optimizations**
- `LinkHelmProbe.exe` (socks5 / fast-ab / health / driver) ships in the
  runtime win64 package; zero test EXEs; explicit release allowlist.
- APK 13.7 MiB → ~1.5 MiB: R8 + resource shrinking, unused dependencies
  removed, platform theme, 256 px WebP logo.
- Dead code removed; tests/diagnostics are opt-in CMake targets.

**Verification**
- PC: syntax clean; self-test **62/62**; relay policy **15/15**; mux **59/59**
  (incl. golden vectors); mux e2e **16/16** (TCP + DNS + UDP on one session).
- Kotlin golden vectors: **9/9** against real compiled classes (JVM).
- Android: `assembleRelease` OK, APK v2+v3 signed, versionCode **98 /
  v0.6.7**, same certificate as previous releases.
- Driver-level and live-device checks remain the user's own acceptance step
  (`LinkHelmProbe.exe driver`, real-phone run).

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
  (`LinkHelmProbe.exe driver`, real-phone run).

### v0.5.0 — baseline release

**DNS (PC, entirely in-app; system DNS untouched)**
- UDP:53 intercepted by WinDivert and relayed over SOCKS5 TCP DNS; no netsh,
  no adapter changes, nothing to restore (`SystemDnsProxy=1` keeps the legacy
  loopback behaviour).
- In-app DNS response cache (TTL-clamped 30–300 s, patched transaction ID,
  negative replies never cached, cleared on reconnect).
- DNS connection pool: up to 8 healthy SOCKS5 links reused across queries with
  idle redial, replacing per-query connection churn.

**Transport (PC)**
- All processes, including protected ones, are relayed identically: kernel-level
  capture and local reflection only — no DLL injection, no system proxy, no
  virtual adapter and no per-flow traffic markers. `RelayMode` offers optional
  per-process split routing; `linkhelm_direct_exes.txt` extends the process list.
- Phone-liveness watchdog: a dedicated monitor probes the phone every 10 s with
  a real SOCKS5 CONNECT; three consecutive misses reset the UI to "not
  connected" without auto-reconnect. `PhoneLiveness=0` disables it.
- Steam++ / Watt Toolkit coexistence; optional pipelined handshake
  (`FastHandshake=1`, default off); periodic stats cadence 60 s.

**Android**
- versionName v0.5.0, versionCode 78, signed by CI with the same keystore as
  the mainline app.


---

## Support my research

LinkHelm-exp is an experimental branch of LinkHelm. Development and maintenance are done in the author's own time. If it saved you a headache, a completely voluntary tip is welcome — there are **no premium features** and nothing is gated behind a donation.

**Support my research, donations are voluntary. No premium features.**

<!-- Donation QR code: sponsor_qr.png ships next to this README -->
<img src="sponsor_qr.png" alt="Donate to support my research" width="240"/>

---

## Acknowledgements and credits

LinkHelm-exp is an experimental branch of [LinkHelm](https://github.com/jak21117-maker/LinkHelm). The data plane is rebuilt on top of these open-source projects — studied, adapted, and shipped:

- **WinDivert** by basil00 (LGPL-2.1/GPL-2.0 dual license) — the kernel-level capture/reinject foundation this branch runs on: <https://reqrypt.org/windivert.html> · <https://github.com/basil00/WinDivert>
- **okatodev/wfp-divert** (MIT) — the TCP reflection scheme studied for this branch: <https://github.com/okatodev/wfp-divert>
- **InterceptSuite/ProxyBridge** (MIT) — relay architecture reference: TCP NAT/conntrack lifecycle, per-endpoint underlay exclusion, adaptive concurrency: <https://github.com/InterceptSuite/ProxyBridge>

The phone-side SOCKS5 Host is 100% the mainline LinkHelm host app — unchanged.

Third-party components keep their own licenses — see [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md). Provided "as is", without warranty.

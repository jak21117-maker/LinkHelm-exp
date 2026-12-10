# LinkHelm-exp

**v0.8.0 — shared, event-driven I/O and confirmed endpoint-loss handling**

> ### What changed from v0.6.7 to v0.8.0
> - **SOCKS5 is now the only data plane.** The experimental LH-Mux/1 three-channel transport (`TransportMode=mux`, `MuxPort`, `MuxHostServer.kt`) has been removed from both ends. No new wire protocol, no third-party dependency, no automatic reconnect.
> - **One shared I/O backend for TCP and UDP.** Windows uses six WSAPoll workers × 50 logical sessions (300 total); Android uses 10×50 normal / 20×50 strong NIO Selector workers. A pre-dial reservation and a generation-local lease keep admission, handoff and drain consistent; UDP watches run only on initial registration, real events, explicit wakeups or the 1 s maintenance deadline.
> - **Bounded dial executor.** CONNECT and ASSOCIATE share one executor (4 initial workers, up to 32, 128 queued jobs, 5 s queue lifetime). Expiry and Stop return the reserved slot and lease; overload is reported separately and never faked as a target failure. DNS keeps its own 64 budget, a 10 s idle pre-check and a 20 s absolute per-query budget.
> - **Confirmed endpoint loss requests one stop.** By default (`StopOnLinkLoss=1`), repeated real endpoint dial failures over at least 30 s, with no verified phone I/O in the last 60 s, submit a single manager-owned stop. Recent established TCP receive, UDP replies or DNS success veto it. An explicit `StopOnLinkLoss=0` keeps the old observe-only behaviour.
> - **Hotspot handling tightened.** Wi-Fi sharing uses the native system hotspot only; a read-only WinRT query can show the SSID/password without starting sharing; Ethernet keeps its own ICS helper. Unconfirmed mutation blocks further changes until the user checks Windows Settings and restarts the app. External hotspots are never claimed.
> - **Cancellable I/O and orderly exit.** 100 ms wait slices with absolute deadlines, bounded UI log queues, in-place status updates every 5 s, a single stop owner and a single-owner `SessionFinalize` release point. The engine's DNS/statistics code was moved into private include fragments (`exp_dns.inc` / `exp_stats.inc`); `exp_engine.cpp` is 3717 → 3057 physical lines. This is file-local restructuring, not a net project deletion.
>
> Full scope, test results and limitations: [RELEASE_NOTES.md](RELEASE_NOTES.md) and [TEST_REPORT_v0.8.0.md](TEST_REPORT_v0.8.0.md).

**Baseline:** experimental branch of LinkHelm, independently rebuilt from the LinkHelm 1.1.3 desktop client. Wintun+lwIP and the store booster are gone; the data plane is WinDivert + SOCKS5.

This is an independent experimental branch of the LinkHelm v1.1.x C++ desktop client (separate from the mainline stable repo). Goal: **no TUN/virtual adapter, no modification of the system default route** — Windows native apps transparently reach the internet through the phone (SOCKS5 Host on the Wi-Fi Direct link), while the **real Wi-Fi adapter keeps showing "Internet connected"** (NCSI probing uses the same capture path; no registry hijacking).

## Differences from the mainline (LinkHelm 1.1.3)

| Item | Mainline LinkHelm 1.1.3 | LinkHelm-exp v0.8.0 |
|---|---|---|
| Data plane | Wintun (TUN) → hev-socks5-tunnel (lwIP) → SOCKS5 | WinDivert capture → local TCP reflection / SOCKS5 UDP ASSOCIATE → SOCKS5; shared bounded I/O workers |
| Virtual adapter | LinkHelm-IwIP (lwIP adapter) | **None** |
| Default route | 0.0.0.0/1 + 128.0.0.0/1 bound to TUN | Not replaced; only adds a half-route via the phone when no usable egress route exists, removes it on disconnect |
| Store booster | Present (mihomo) | **Removed** |
| Connection / sharing-transfer page | Kept | **Kept** (ICS sharing, file-transfer helper, UDP detection) |
| Phone side | SOCKS5 Host (RFC 1929 auth) | Kept; Android relay uses NIO Selector pools |
| Admin rights | Not required for normal use | **Required** (loads the WinDivert64.sys driver) |
| Runtime logs | Bilingual UI labels | Runtime logs are English-only; UI labels keep bilingual `TR()` |

## Data path

```
TCP:  App → Windows native stack → WinDivert captures SYN/flow
      → address reflected to a local listener (middle kernel connection:
        orig_ip:app_port ↔ app_ip:local_port)
      → listener accept → RFC 1929 auth → SOCKS5 CONNECT(original target)
      → shared I/O worker forwards both directions → phone → internet
UDP:  App datagram → WinDivert capture → session by source endpoint
      → RFC 1929 + UDP ASSOCIATE → relay encapsulation (RSV/FRAG=0, ATYP=IPv4)
      → same I/O worker watches control + relay sockets
      → return packet endpoint-validated → rebuild IP/UDP header
      → WinDivert inbound reinject
DNS:  in-app UDP:53 interception → pooled SOCKS5 link with idle pre-check
      → 20 s absolute query deadline → response cache → WinDivert reinject
```

The TCP reflection scheme is inspired by okatodev/wfp-divert (MIT), with the P0 issues from the architecture study fixed:

1. The SOCKS5 client implements **method 0x02 username/password auth** (wfp-divert only had 0x00);
2. UDP ASSOCIATE handshakes never hold a global lock (a slow handshake does not block other UDP flows);
3. Every UDP return packet **validates the relay endpoint**; FRAG≠0 is dropped outright (no silent corruption);
4. Proxy failure is **fail-closed dropped** with counter/log — never passed through as-is (the early fail-open behaviour was the source of the egress-IP hop).

## Routing strategy (does not modify the route table)

**The engine never touches the system route table.** The default route is not replaced; a half-route via the phone is added only when no usable egress route exists and is removed on disconnect. WinDivert capture is independent of the route table.

On Start the engine only does **read-only diagnostics**: `GetBestRoute` compares the phone link's egress interface with 1.1.1.1 and prints `ENGINE_ROUTE_SNAPSHOT`, including whether a legacy `LinkHelm-IwIP` / Wintun virtual adapter is detected (`ENGINE_BASELINE_WARN`). EXP **does not** disable, rename, or re-route any adapter. All public TCP/UDP is taken over by the WinDivert NETWORK layer; NCSI probing shares the same capture path.

## Build

```
cmake -S . -B build -G "MinGW Makefiles" ^
      -DCMAKE_CXX_COMPILER=../toolchain/mingw64/bin/g++.exe
cmake --build build --parallel
```

Output `build/LinkHelmExp.exe` (statically linked libgcc/libstdc++/winpthread, no runtime DLL dependency). WinDivert is loaded via `LoadLibrary`, no import library needed. Tests and diagnostics are opt-in: `-DLH_BUILD_TESTS=ON` / `-DLH_BUILD_DIAGNOSTICS=ON`; the release staging uses an explicit allowlist and never copies `build/*.exe`.

## Deployment (win64.zip)

```
LinkHelmExp.exe            main program
WinDivert.dll              LGPL-2.1/GPL-2.0 dual license (reqrypt.org)
WinDivert64.sys            WinDivert kernel driver (must sit beside the DLL)
engine/linkhelm_ics.exe    ICS sharing module (same build as the mainline)
```

Running requires **Administrator rights** (to load WinDivert64.sys). Windows 10/11 x64 only. On first run the WinDivert service is installed; uninstall happens automatically when the program exits.

## Experimental boundaries (honest disclosure)

- **The driver layer is not tested on this dev box**: `WinDivertOpen` returns `err=5` (no admin). Driver-level capture/reinject and WinRT hotspot mutation were not exercised for this release; see `TEST_REPORT_v0.8.0.md` for the exact unverified surface. `SKIP / NOT PROVEN` is never a pass.
- CI test binaries are never shipped in `win64.zip`. Assertion counts are not proof of internet access.
- IPv6 global unicast egress is **explicitly blocked and counted** (the phone SOCKS5 has no IPv6 capability); local link-local / multicast are passed. The DNS proxy returns NOERROR empty answer for AAAA.
- UDP:443 / IPv6 / AAAA / StopOnLinkLoss / FlowLog are controlled by the optional `exp_policy.ini`; **defaults are the current recommended values**; template in `exp_policy.ini.example`. Change one item at a time, keep logs.
- NAT key collision (different local address/dest port reusing the same `{dst_ip, src_port}`) is **rejected for reuse and counted**; FIN/RST retires the mapping immediately, with a 15 s silent fallback reclamation.
- IP fragmented packets (non-first fragment) cannot match the NAT table and are dropped per policy (rare under LAN MTU 1500).
- 300 sessions is a hard logical cap (6 × 50); over-cap dials are rejected with a counted reason, never forwarded directly. If all six I/O workers fail to start, the engine stops with an error — there is no Pump fallback.
- Multi-device gateway (FORWARD+NAT) is a separate topic per the design doc and is not promised in this repo.

## Directory

```
src/          PC sources (app_main / exp_engine / exp_socks5 / net_control / file_transfer / tray, plus private .inc fragments)
tests/        CI self-tests only (never in win64.zip)
tools/        LinkHelmProbe diagnostics source (build opt-in)
android/      phone-side SOCKS5 host + NIO relay pool (Kotlin)
windivert/    WinDivert headers and runtime files
engine/       linkhelm_ics.exe (ICS helper launched by app_main)
ci/           debug keystore used for local signed builds
```

## Diagnostics

`LinkHelmProbe.exe` is an opt-in diagnostic tool built from `tools/`; it is **not included in the v0.8.0 runtime package** (the package deliberately carries only the main EXE, WinDivert runtime, ICS helper, docs and examples). Build it with `-DLH_BUILD_DIAGNOSTICS=ON` when needed:

```
LinkHelmProbe.exe socks5   --phone 192.168.49.1 --auth-file creds.txt
LinkHelmProbe.exe fast-ab  --phone 192.168.49.1 --rounds 20 --auth-file creds.txt
LinkHelmProbe.exe health   --phone 192.168.49.1 --auth-file creds.txt
LinkHelmProbe.exe driver   --phone 192.168.49.1     (Administrator only)
LinkHelmProbe.exe all      --phone 192.168.49.1 --include-driver
```

The auth file has the account on line 1 and password on line 2; environment variables `LH_PROBE_USER` / `LH_PROBE_PASS` are also accepted. Credentials are never accepted on the command line, printed or logged. Each subcommand emits its own `PASS / FAIL / SKIP / NOT_RUN`; SKIP is explicitly **not** a pass. Exit codes: `0` all required PASS, `1` failure, `2` no permission/insufficient evidence, `3` bad arguments.

## Verification summary (v0.8.0)

- Windows: selftest 62/62, relay policy 14/14, coord 16 groups, lane 7 groups, I/O pool 17 groups (300 admissions / 301st rejection / mixed 150 TCP + 150 UDP / event-driven watchers / DNS pool preflight / dial executor), cancel-IO 6 checks, deadline 7 groups, event-groups counters — all pass on real Windows sockets.
- Android: `assembleRelease` succeeded, v2/v3 signed with the same certificate, versionCode 120.
- The source candidate was tested on Linux/JVM; Windows compilation, Windows socket tests and APK build/signing were completed for this release. Driver/WinRT/GDI/on-device behaviour remains the user's own acceptance step.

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

Third-party components keep their own licenses — see [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md). Provided "as is", without warranty.

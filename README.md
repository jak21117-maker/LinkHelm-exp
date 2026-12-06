# LinkHelm-exp

**v0.6.7 — working three-channel Mux data plane, 10× smaller APK, leaner source**

> ### What's new from v0.6.0 to v0.6.7
> - **LH-Mux/1 three-channel data plane** — one authenticated PC→phone session carries TCP streams, DNS transactions and UDP contexts; the wire format is locked by golden vectors asserted on both platforms (C++ tests and real compiled Kotlin classes). Opt-in via `TransportMode=mux`; the proven SOCKS5 path stays the default.
> - **Reliability fixes** — session lifecycle hardened (no more fixed-timeout sleeps, reader deadlocks or leaked dials), endpoint codec made canonical on both platforms, DNS queries fixed and error-reported instead of hanging, TCP half-close preserved.
> - **10× smaller APK** — R8 + resource shrinking, removed unused dependencies, optimized assets: 13.7 MiB → ~1.5 MiB.
> - **Leaner package and source** — one unified `LinkHelmProbe.exe` diagnostics tool inside the runtime package, zero test EXEs, dead code removed, explicit release allowlist.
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
| Default route | 0.0.0.0/1 + 128.0.0.0/1 bound to TUN | Not replaced; only adds a half-route via the phone when no usable egress route exists, removes it on disconnect |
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

**The engine never touches the system route table.** The default route is not replaced; a half-route via the phone is added only when no usable egress route exists and is removed on disconnect. WinDivert capture is independent of the route table.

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
- NAT key collision (different local address/dest port reusing the same `{dst_ip, src_port}`) is **rejected for reuse and counted**; FIN/RST retires the mapping immediately (aligned with ProxyBridge conntrack), with a 15 s silent fallback reclamation.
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

## LH-Mux/1 three-channel data plane (v0.6.7)

A single authenticated PC→phone session now carries three logical channels:
TCP streams (`TCP_OPEN / TCP_DATA / TCP_FIN / TCP_RST`), DNS short
transactions (`DNS_QUERY / DNS_REPLY`) and UDP contexts (`UDP_OPEN /
DATAGRAM / UDP_CLOSE`). Windows uses `src/lh_mux_net.cpp` behind the engine;
Android uses `MuxHostServer.kt` beside (not replacing) SOCKS5 8080/8082,
HTTP 8081 and the VPN client.

**Transport boundary:** v0.6.7 uses one authenticated TCP connection as the
transport seam. QUIC/TLS 1.3 remains the recommended long-term transport but
no QUIC library or NDK is bundled here; swapping in a QUIC adapter does not
change the flow registry. A single TCP transport has head-of-line blocking —
do not interpret the 16 end-to-end assertions as a throughput claim.

Set `TransportMode=mux` and `MuxPort=1084` in `exp_policy.ini` to select the
new backend explicitly; `legacy` (default) keeps the proven SOCKS5 path.
`auto` currently stays legacy with an explicit log line — no silent fallback.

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

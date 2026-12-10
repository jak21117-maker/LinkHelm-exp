# LinkHelm-exp v0.8.0 Release Notes

Changes from **v0.6.7 to v0.8.0** on both the Windows and Android sides, stated as the net result. Intermediate versions are not listed here; see the repository history if you need the step-by-step record. The no-virtual-adapter / no-system-DNS / no-route-table guarantees remain.

## SOCKS5 is now the only data plane

- The optional **LH-Mux/1 three-channel transport** introduced in v0.6.7 has been **removed**. `TransportMode` / `MuxPort` are ignored; there is no mux protocol, no second wire format and no mux fallback. Every TCP flow is one RFC 1929 authenticated SOCKS5 CONNECT; UDP uses SOCKS5 UDP ASSOCIATE. DNS stays in-app over the same SOCKS5 path.
- No QUIC, WFP, virtual adapter, third-party networking package or new protocol was added. The phone-side SOCKS5 host semantics remain the same.
- `FastHandshake` and `TcpIoMux` legacy keys are ignored. Setting them does not select a different production backend.

## Shared, bounded I/O on both ends

- **Windows**: six WSAPoll workers × 50 logical sessions = 300 shared TCP/UDP slots. A SOCKS5 TCP flow and a UDP ASSOCIATE control/relay pair take their slot before the dial, then hand off to the same event loop; admission over cap is rejected with a counted reason, never silently forwarded. UDP watchers run only on initial registration, real events, explicit wakeups or the 1-second maintenance tick — not on every TCP event.
- **Android**: normal mode 10 × 50, strong mode 20 × 50 NIO Selector workers. UDP uses a targeted wakeup of its owning group; global wakeups remain only for stop/kick. UDP targets stay separately bounded per association and per host.
- Endpoint-loss detection uses a confirmed, manager-owned stop: repeated real endpoint dial failures across at least a 30-second span, with no verified peer receive (established TCP receive, real UDP datagrams or successful DNS replies) in the last 60 seconds. `StopOnLinkLoss=1` is the default; explicitly configured `0` keeps the old observe-only behaviour. **No automatic reconnect** — releasing the capture may expose other system routes.

## Reliability and lifecycle

- A single shared, bounded dial executor handles TCP CONNECT and UDP ASSOCIATE (4 initial workers, up to 32, 128 queued jobs, 5-second queue lifetime). Queue expiry and Stop still return the reserved I/O slot and session lease; overload is counted separately from target failure.
- Cancellable socket I/O with 100 ms wait slices and absolute deadlines; nonblocking fallback where a handoff cannot be completed; bounded UI log queue; one owner for Stop/exit.
- DNS pooled links are checked outside the pool lock for idle age, FIN/errors and stray bytes before reuse; a single query is bounded by a 20-second absolute deadline.
- `exp_engine.cpp` was reduced from 3717 to 3057 physical lines by moving private DNS/statistics code into include fragments. This is file-local restructuring, not a project-wide deletion.

## Hotspot and UI

- Hotspot SSID/password are queried **read-only** from the WinRT tethering manager (UTF-8 hex round-trip, never written to logs); the query also works while tethering is off. Wi-Fi sharing uses the system hotspot only; Ethernet ICS keeps its separate helper. An unconfirmed sharing state blocks further mutation until the user checks Windows Settings and restarts the app. External hotspots are never claimed as owned.
- Status text updates in place every 5 seconds; `FlowLog=1` still enables detailed diagnostics.

## Verification

- Windows: MinGW build of all production units and eight test binaries; selftest **62/62**, relay policy **14/14**, coord **16** groups, lane **7** groups, IO pool **17** groups (300 admissions, 301st rejected, mixed 150 TCP + 150 UDP, event-driven watchers, DNS pool preflight, dial executor, hotspot reply parsing), cancel-IO **6** checks, deadline **7** groups, event-groups counters — all pass on real Windows sockets.
- Android: `assembleRelease` succeeded; APK signed v2/v3 with the same certificate as previous releases; `versionCode 120`.
- The source candidate was validated on Linux/JVM; Windows compilation, Windows socket tests and APK build/signing were completed for this release. **Driver-level capture, WinRT mutation, GDI and on-device Android behaviour were not exercised here** — see `TEST_REPORT_v0.8.0.md` for the exact unverified surface and the recommended acceptance steps.

## Compatibility and rollback

- Signed with the same Android certificate as earlier releases, so an upgrade install keeps app data. Prior packages remain available for a full-version rollback; config keys from earlier versions that are now ignored do not need to be removed.
- Start with the default configuration, verify ordinary TCP/DNS/UDP, then check link-loss behaviour with a phone that actually leaves the link. Keep detailed logs when reporting a problem.

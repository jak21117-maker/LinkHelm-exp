# LinkHelm-exp v0.7.11 — local validation / 本地验证

## Changes and intended behavior
- Windows defaults to the production `tcpio::Pool` after the unchanged SOCKS5 CONNECT and auth. Two fixed shards each handle up to 32 independent connected socket pairs. The pool chooses the least-active accepting shard, serializes admission only (no lock on the byte-transfer path), and reports actual accepting worker count, capacity, loads and cumulative acceptance. One failed worker does not stop the other. No new wire protocol, listening port, library or runtime reconnect.
- Exactly one Session Lease and finalizer per flow. Scheduling capacity includes finalization and the buffer lifetime. Stop closes admission and signals both shards before joining either; a pre-existing recorded socket fault is retained. A declined submission may use the same socket pair and cancellable Pump before any bytes are consumed. An accepted flow is not replayed or migrated. An irrecoverable mode-restore failure is a real handoff error, not a fallback.
- Retire the Legacy phase/classifier naming and default Pump path; keep one existing cancellable Pump implementation for pre-handoff fallback and explicit rollback. Unrelated opt-in routing modes, tray behavior, UDP/DNS, NAT, capture, existing credentials and dial budgets are unchanged. Historical LH-Mux/1 documentation is marked retired; its obsolete config keys are ignored.
- Windows v0.7.11, Android v0.7.11/versionCode 116. Android network code and dependency versions are byte-identical to the uploaded v0.7.10 source. Android continues independent SOCKS5 streams.

## Executed tests
Linux, GCC 14.2.0, Clang 17.0.0, Kotlin/JVM with OpenJDK 21. `bash tests/run_local.sh` completed with exit 0: **58 PASS lines** (46 C++ and 12 JVM). The initial run hit the tool timeout and a duplicate pool test invocation was removed before the final complete run. Only the final log is counted.

| Suite | PASS lines | Actual scope |
|---|---:|---|
| coord_test | 16 | Existing decisions, cross-protocol leases, concurrent admission/close, phase census, bounded event rings |
| tcp_io_lane_test | 7 | Existing single-shard real loopback TCP, lease/fallback, binary transfer, half-close, RST and restart |
| tcp_io_pool_test | 10 | Production pool header; 64 pairs on 2 event loops, 32/32 balance; 65th bypass; payload equality; failed conversion restore; single-flow RST; stop/restart; delayed-finalizer capacity; both shards signal before join; 64 idle pairs drain |
| deadline_recv_test | 7 | Actual delayed/fragmented reply, deadline, EOF/RST, pooled timeout and stop |
| cancel_io_test | 6 | 22 blocked handshake cancellation, fragmented reads, blocked send, half-close, token scopes and bounded queue |
| Android/JVM host | 12 | Real local SOCKS5 TCP/UDP, mixed admission 120 attempts, failure/stop/HTTP lifecycle |

Five C++ suites were independently built and run with AddressSanitizer and UndefinedBehaviorSanitizer, leak detection enabled, halt on error. All 46 C++ PASS lines completed; raw output ends in `PASS_SANITIZERS`. See LOCAL_TEST_v0.7.11.txt. No external hosts used in loopback tests. The final regular pool test cancelled 64 idle pairs in 19 ms in this environment; it is not a Windows quit guarantee. Two existing Kotlin warnings remain.

## Deployment and rollback
`TcpIoMux=1` is now the default in LoadPolicy and the example. A preexisting explicit `TcpIoMux=0` continues to select Pump; edit the **actual exp_policy.ini next to the executable**, not merely the example. No automatic migration overwrites local config. Do not enable the removed TransportMode/MuxPort keys.

    [LinkHelm-exp]
    TcpIoMux=1
    FlowLog=0
    StatsIntervalSec=10
    FastHandshake=0
    StopOnLinkLoss=0

Restart a manually established generation. Verify `requested=1 effective=WSAPoll workers=2 cap=64`, `accepted` actually grows, and periodic `loads` / phase io are nonzero during active transfer. `bypass_full` is a normal capacity fallback; `errors`/`unusable` are genuine errors. With one working shard, cap=32; with no accepting shard the original Pump is used for new flows. A live flow cannot safely switch owners after partial writes; no transparent replay promise. Explicit rollback: set TcpIoMux=0 and manually disconnect/connect after drain. Keep v0.7.10 package available.

Recommended device verification: sustained browsing/download/upload and many TCP streams; UDP/DNS concurrently; >64 active established streams; single RST; disconnect during pending handshake and data transfer; repeat start/stop, tray hide/restore/Quit; final lease counts zero. Confirm no growing `errors` or stuck active counts. Capture the full log from start through final Stop, plus phone Logcat if upstream fails.

## Limitations and provenance
- Original input is the uploaded LinkHelm-exp-v0.7.10-source.zip, not the older staging copy. The baseline manifest differs for tests/cancel_io_test.cpp (127/128 verified); the actual uploaded test was retained and rerun. Historical manifests/logs are historical only; SHA256SUMS_v0.7.11.txt is the current integrity list. See SOURCE_DIFF_v0.7.11.md.
- No native Windows compiler/SDK, Windows WinDivert, real WSAPoll, actual tray/ICS, Android SDK/APK or physical Wi-Fi Direct device environment. Windows engine integration and CI self-test signature changes are reviewed statically, not compiled here. C++ tests execute Linux poll branch; Java/Kotlin host tests use the existing test-only Android shims. Sanitizers are not thread sanitizer or exhaustive concurrency proof.
- Actual throughput, CPU savings, device compatibility, full-engine quit time and the absence of all target failures or resets cannot be guaranteed. The previous现场 log used Pump (TcpIoMux=0), so it did not validate WSAPoll. This is a source release candidate for user packaging and device verification; no binaries built. I/O multiplexing means multiple independent SOCKS5 socket pairs sharing local workers, not multiple logical streams over a single PC-to-phone TCP connection.

# LinkHelm-exp v1.0.0 — TEST RESULTS (2026-12-12)

Baseline: v0.8.1 source, upgraded to v1.0.0 per the external engineering
review (work docx). Theme: resolve the protocol conflicts, source
entanglement and duplication; P0 fixes from the review. No wire-protocol
change to SOCKS5 / file transfer.

## Windows gate (build100_pc.py; MinGW g++ 16.2.0)

- 9 test binaries + LinkHelmProbe + LinkHelmExp, all linked.
- Suite results (CWD = source root, WinDivert.dll reachable):

| Suite | Result |
|---|---|
| exp_selftest | 60 passed, 0 failed (2 Fast-handshake cases removed with the path) |
| relay_policy_test | 14 passed, 0 failed |
| coord_test | all groups PASS (dead Decide/Gate/Handoff groups removed with the code) |
| tcp_io_lane_test | all PASS (16 KiB buffers) |
| tcp_io_pool_test | all PASS (generation tickets; stale-release contract test updated) |
| event_groups_test | PASS |
| deadline_recv_test | all PASS |
| cancel_io_test | all PASS |
| **file_transfer_test (NEW)** | 5/5 — real TCP transfer + SHA-256 match + wrong-credential rejection |

## Android gate

- JVM regression (kotlin-compiler-embeddable 2.0.21, gradle cache):
  **19/19 groups PASS, exit 0** — includes the A04/A05/A03-modified
  ProxyServer/HttpProxyServer: auth rejection releases slot, drain/recovery,
  20→10 resize, HTTP CONNECT stop, mixed admission.
- assembleRelease: BUILD SUCCESSFUL, arm64-v8a, versionCode 124 / v1.0.0,
  same lineage certificate (9e48ba9f…c4b1).

## Fix manifest (v0.8.1 → v1.0.0)

Windows (review IDs):
- W01 P0: tcp_io_pool tickets now carry a generation; Stop invalidates the
  old generation — a stale Release can never debit the new one (test updated).
- W02 P0: Lane::Stop self-join guard is now portable (thread_local worker
  identity), replacing the Windows-only thread-id read.
- W03: per-direction TCP buffers 32 → 16 KiB (~9.4 MiB resident saving at
  300 TCP sessions).
- W04 P1: DNS cache misses now run on a bounded executor (4→8 workers,
  64 queue, 8 s expiry) instead of a detached thread per query.
- W05: DNS cache updates an existing key in place — refreshes no longer
  trigger the eviction scan and can never evict a different entry.
- W06: file log writer extracted (log_writer.cpp) with condition-variable
  wake and write-time 8 MiB rotation.
- W07: SOCKS5 UDP send/recv reuse thread-local buffers (no per-datagram
  heap allocation).
- A05 (PC side): UDP mapping idle 120 s → 300 s; one documented ladder
  (target 30 s < PC mapping 300 s < association 900 s < TCP 3 h).
- De-entanglement: exp_engine.cpp 3150 → 1588 lines (session workers →
  exp_sessions.inc, loop methods → exp_loop.inc, netsh/firewall →
  net_control.cpp, UTF converters → textconv.cpp). One data plane: dial + IO.
- Duplication removal: the pipelined Fast handshake (ExpSocks5TcpConnectFast
  + helpers) deleted — zero production callers; probe fast-ab subcommand
  removed; link_coord dead types (TakePendingOrReady/AdmissionGate/
  Decide/Snapshot) deleted with their test groups; TcpPhase::Multiplexed
  renamed Relaying; stale LH-Mux/Pump-era comments rewritten.
- Source-tree cleanup: mux-era exp_policy_mux_test.ini removed.

Android:
- A04 P0: banned-IP early reject moved inside the try/finally domain —
  ticket + lease are released on every path; a credential change now clears
  the failure table.
- A05 P0: SessionProfile STANDARD/TURBO no longer override the 900 s UDP
  association idle (they vary capacity only).
- A03 P0: HTTP request bodies are validated first (Transfer-Encoding,
  single sane Content-Length, 32 MiB cap) and then streamed to the origin
  in 8 KiB chunks — no client-declared allocation, no truncation.
- File transfer: NOT restructured (per user instruction); verified by the
  new Windows loopback test (credentials + SHA-256 + resume-safe placement).

## Not verified here

- On-device Wi-Fi Direct session, battery behavior and the VPN mode.
- Throughput/memory A/B numbers from the review are targets, not claims.

# LinkHelm-exp v1.0.0 Release Notes

Hardening release on top of v0.8.0. One data plane (dial + IO), source
de-entanglement, duplicated logic removed, and all priority-zero findings
fixed. No wire-protocol change to SOCKS5 or file transfer.

## Windows

- IO reservation tickets carry a generation: a stale release can never
  debit the next generation's capacity (regression test added).
- The lane stop path is guarded against joining its own worker thread.
- TCP buffers are 16 KiB per direction (~9.4 MiB less resident payload at
  300 sessions); backpressure and half-close semantics unchanged.
- DNS cache misses run on a bounded executor instead of a thread per query.
- A repeated DNS key updates its cache entry in place.
- The file log writer wakes on events and rotates by write time (8 MiB).
- SOCKS5 UDP I/O reuses thread-local buffers (no per-datagram allocation).
- The UDP NAT mapping idle budget is 300 s; the whole chain now follows one
  documented ladder (target 30 s / PC mapping 300 s / association 900 s /
  TCP control 3 h).
- exp_engine.cpp 3150 -> 1588 lines: session workers, engine loops, the
  netsh/firewall helpers and the UTF converters each live in their own
  module now.

## Removed duplication

- The serial SOCKS5 handshake is the only handshake implementation; the
  pipelined variant and its diagnostics subcommand are gone.
- Dead coordinator types and their self-referential tests are removed.
- Stale mux-era naming, comments and policy files are cleaned up.

## Android

- Banned-IP connection rejects release the reserved ticket and session
  lease on every path; changing the credentials clears the failure table.
- Session profiles vary capacity only and no longer override the 900 s UDP
  association idle budget.
- HTTP request bodies are validated before any buffering (Transfer-Encoding
  refused, single sane Content-Length, 32 MiB cap) and then streamed to the
  origin in 8 KiB chunks; a truncated body fails explicitly on both sides.

## Verification

- Windows: 9 suites green — selftest 60/60, relay 14/14, coordinator/lane/
  pool/events/deadline/cancel all PASS, plus a new file-transfer loopback
  test (real TCP transfer, SHA-256 match, wrong-credential rejection).
- Android: JVM regression 19/19 groups PASS (exit 0) compiled from the
  patched sources; assembleRelease OK, arm64-v8a, versionCode 124.

## Notes

- The file-transfer wire protocol is unchanged (verified, not redesigned).
- On-device Wi-Fi Direct behavior and VPN mode remain device-verified items.
- versionCode 124 installs over earlier releases; keep your previous
  package for rollback.

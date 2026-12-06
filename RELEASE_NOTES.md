# LinkHelm-exp v0.6.7 Release Notes

Release notes covering the changes from **v0.6.0** to **v0.6.7** on both the
Windows and Android sides. The WinDivert + SOCKS5 capture path, the
no-virtual-adapter / no-system-DNS / no-route-table guarantees and the
phone-side SOCKS5 Host are unchanged.

## New: LH-Mux/1 three-channel data plane

- One authenticated PC→phone session now carries three logical channels:
  TCP streams (`TCP_OPEN / TCP_DATA / TCP_FIN / TCP_RST`), DNS short
  transactions (`DNS_QUERY / DNS_REPLY`) and UDP contexts (`UDP_OPEN /
  DATAGRAM / UDP_CLOSE`). Windows uses `src/lh_mux_net.cpp` behind the
  engine; Android serves it via `MuxHostServer.kt` beside (not replacing)
  the SOCKS5, HTTP and VPN services. Select it with `TransportMode=mux` in
  `exp_policy.ini`; the proven SOCKS5 path stays the default.
- The wire format is locked by golden vectors (127.0.0.1:80 / 8.8.8.8:53 /
  1.2.3.4:443) asserted in the C++ tests AND against the real compiled
  Kotlin classes on the JVM, so both platforms cannot drift apart.
- Session lifecycle hardened: HELLO / AUTH / ACK waiters are notified on
  arrival instead of sleeping out a fixed timeout; an authentication
  failure no longer deadlocks the reader thread; reader faults shut down,
  join and close in a defined order; releasing a flow sends a cancel RST
  so the phone never leaks the dial; a locally timed-out open cancels the
  remote dial.
- Correctness fixes the first mux integration needed: the endpoint codec
  has one canonical big-endian convention on both platforms (loopback no
  longer decodes as 1.0.0.127 on the phone); the DNS query header length
  is fixed (every legal query was being rejected); malformed or oversized
  DNS queries now get an explicit DNS error instead of hanging the PC for
  15 s; TCP half-close is preserved (no 30 s idle kill); the unread
  remainder of a partial chunk is no longer dropped; quota/limit verdicts
  map to `admission` / `ack-timeout` and never inflate target_fail.

## Bug fixes (PC)

- Handshake unification: serial and pipelined SOCKS5 dials share one
  dial-and-auth implementation, and the precheck / egress probe no longer
  dials the phone twice.
- One dial produces exactly one terminal verdict (ok / fail / cancel); a
  cancelled dial — including a successful dial overtaken by Stop — is
  never counted as a failed connection.
- Reply classification is explicit: unknown, protocol and invalid reply
  frames are counted separately from target-side timeout / refused /
  unreachable; duplicate and write-only statistics fields were removed so
  the default log line matches what is actually counted.

## Experience optimizations

- **One diagnostics tool**: the previously separate probes are merged into
  a single `LinkHelmProbe.exe` (socks5 / fast-ab / health / driver
  subcommands; credentials only via a two-line auth file or environment
  variables, never on the command line) that now ships **inside the
  runtime win64 package**. The five test/diagnostic EXEs are gone from it,
  and the release staging uses an explicit allowlist so no test EXE can
  leak into a package.
- **APK 13.7 MiB → ~1.5 MiB**: R8 + resource shrinking enabled, unused
  dependencies removed (appcompat, material, constraintlayout,
  viewmodel-compose, tooling-preview), the theme uses the platform
  NoActionBar parent, and the 768×768 PNG logo is now a 256 px WebP.
- **Leaner source tree**: dead code removed (a client-side mux state
  machine with no production callers, byte-swap helpers, an unused
  concurrency configuration key with its documentation-only claims,
  duplicate save/reject paths and imports); tests and diagnostics are
  opt-in CMake targets (`-DLH_BUILD_TESTS=ON` / `-DLH_BUILD_DIAGNOSTICS=ON`).

## Verification

- PC: clean syntax check; `exp_selftest 62/62`, `relay_policy_test 15/15`,
  `mux_test 59/59` (incl. endpoint golden vectors), `mux_e2e_test 16/16`
  (one mux session, TCP + DNS + UDP really interoperate).
- Kotlin golden vectors: 9/9 against the real compiled classes (JVM).
- Android: `assembleRelease` OK, APK v2+v3 signed, versionCode 98 /
  v0.6.7, same signing certificate as previous releases (upgrade install
  keeps data).
- Runtime win64 package: `LinkHelmProbe.exe` included, zero test EXEs.

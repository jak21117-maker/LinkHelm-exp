package com.linkhelm.exp

import android.util.Log
import java.io.InputStream
import java.net.InetSocketAddress
import java.net.Socket

/**
 * beta1.0.4 — unified upstream liveness manager.
 *
 * Before 1.0.4 the client opened THREE independent probes that each spun up
 * their own connection and fought for the same Wi-Fi Direct radio:
 *   1. a one-off TCP pre-check (DebugUtils.testProxyConnection),
 *   2. a per-tick SOCKS5 TCP greeting keepalive,
 *   3. a host-side UDP+DNS relay self-test (UdpProbe.socks5UdpDnsProbe).
 * Under concurrency these "three handshakes" collided (accept-queue and radio
 * wake-up storms) and inflated the active-connection / session count — a couple
 * of busy devices could exhaust the phone's limit.
 *
 * This manager collapses them into ONE negotiated handshake per tick and makes
 * the deep probe short-circuit on the FIRST success (per the 1.0.4 spec: one
 * good probe is enough — we no longer demand that all three chains pass). All
 * TCP/IP work stays native to the engine; this object only orchestrates.
 */
internal fun readFully(inp: InputStream, buf: ByteArray): Boolean {
    var r = 0
    while (r < buf.size) {
        val n = inp.read(buf, r, buf.size - r)
        if (n < 0) return false
        r += n
    }
    return true
}

internal object UpstreamNetworkManager {

    /** The unified diagnostic candidate order (default resolver first), shared
     *  with the PC diagnostic button so both ends probe in the same order.
     *  Diagnostics only — never written into forwarding or system DNS config. */
    internal val UDP_SELF_TEST_DNS_POOL =
        listOf(UdpProbe.DEFAULT_DNS_HOST, "119.29.29.29", "114.114.114.114")

    /** VPN (tun2socks) DNS servers — a different role from the probe pool; the
     *  running order is preserved, only the definition is unified. */
    internal val VPN_DNS_SERVERS =
        listOf("119.29.29.29", UdpProbe.DEFAULT_DNS_HOST)

    /**
     * Single handshake. Opens ONE TCP connection, performs the SOCKS5 greeting
     * (offering no-auth + RFC1929 user/pass, matching the host's requirement),
     * and treats a successful method-selection reply as "link alive".
     *
     * Wrong credentials must NOT be mistaken for a healthy link — if the server
     * demands auth and ours fails we return false, exactly like the host's own
     * keepalive gate.
     */
    fun singleHandshake(
        proxyIp: String,
        proxyPort: Int,
        user: String,
        pass: String,
        timeoutMs: Int = 3000
    ): Boolean {
        return runCatching {
            Socket().use { s ->
                s.connect(InetSocketAddress(proxyIp, proxyPort), timeoutMs)
                s.soTimeout = timeoutMs
                // Shared greeting; a legacy host that accepts no-auth is fine here.
                Socks5Parser.clientGreeting(
                    s.getInputStream(), s.getOutputStream(), user, pass,
                    Socks5Parser.AuthPolicy.LEGACY_OK
                ) == null
            }
        }.getOrDefault(false)
    }

    /**
     * Deep probe through the SOCKS5 UDP relay. Tries the candidate DNS pool and
     * returns the FIRST DNS that replies (one good probe is sufficient), or null
     * if the whole pool fails. Reuses UdpProbe's proven relay path; only the
     * "all-must-pass" requirement of older releases is relaxed here.
     */
    fun deepProbe(
        socksHost: String,
        socksPort: Int,
        user: String?,
        pass: String?,
        pool: List<String> = UDP_SELF_TEST_DNS_POOL,
        timeoutMs: Int = 5000,
        cancelled: (() -> Boolean)? = null
    ): String? {
        // ONE handshake + UDP ASSOCIATE for the whole pool: the diagnostics
        // must not compete with the real session's SOCKS5 authentication.
        val r = UdpProbe.relayProbe(
            socksHost, socksPort, pool,
            timeoutMs = timeoutMs, socksUser = user, socksPass = pass,
            cancelled = cancelled
        )
        if (!r.ok && r.reason != "cancelled")
            Log.i("UpstreamNet", "deep probe failed: ${r.reason}; candidates=${pool.joinToString()}")
        return r.host
    }

}

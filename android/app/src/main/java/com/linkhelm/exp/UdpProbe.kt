package com.linkhelm.exp

import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.util.Random
import kotlin.math.min

/**
 * Single DNS control point for both Android probe paths.
 *
 *  - [probeDirect]  : local UDP socket (client side of the tunnel).
 *  - [relayProbe]   : one SOCKS5 UDP ASSOCIATE reused for every candidate.
 *
 * Both paths share [buildDnsQuery] and [matchDnsReply], so transaction IDs,
 * opcode, QTYPE/QCLASS, question name and RCODE are checked identically.
 * They return [DnsReply] instead of a bare boolean: Timeout / Unmatched /
 * Refused / Invalid are distinct on purpose.
 */
object UdpProbe {

    const val DEFAULT_DNS_HOST = "223.5.5.5"
    const val DEFAULT_DNS_PORT = 53
    private const val PROBE_NAME = "example.com"

    /** Structured DNS probe result; [reason] is an ASCII token for logging. */
    data class DnsReply(
        val ok: Boolean,
        val rcode: Int = -1,
        val reason: String = "invalid"
    )

    data class RelayResult(
        val ok: Boolean,
        val host: String? = null,
        val reason: String = "invalid"
    )

    private fun u16(b: ByteArray, i: Int): Int =
        ((b[i].toInt() and 0xFF) shl 8) or (b[i + 1].toInt() and 0xFF)

    /** RD=1, one A/IN question. Fixed ByteArray instead of a boxed list. */
    fun buildDnsQuery(id: Int, name: String = PROBE_NAME): ByteArray {
        val labels = name.split(".")
        if (labels.isEmpty() || labels.any { it.isEmpty() || it.length > 63 }) return ByteArray(0)
        val out = ByteArray(12 + name.length + 6)
        out[0] = (id shr 8).toByte(); out[1] = (id and 0xFF).toByte()
        out[2] = 0x01; out[3] = 0x00               // RD=1, opcode=QUERY
        out[4] = 0x00; out[5] = 0x01               // QDCOUNT=1
        var p = 12
        for (label in labels) {
            out[p++] = label.length.toByte()
            for (ch in label) out[p++] = ch.code.toByte()
        }
        out[p++] = 0
        out[p++] = 0; out[p++] = 1                // QTYPE=A
        out[p++] = 0; out[p++] = 1                // QCLASS=IN
        return out.copyOf(p)
    }

    /**
     * Full transaction match: unsigned ID, QR=1, opcode echo (QUERY), exactly
     * one question, case-insensitive name, QTYPE=A, QCLASS=IN, then RCODE.
     * A SERVFAIL/NXDOMAIN is reported as Refused instead of success.
     */
    fun matchDnsReply(buf: ByteArray, len: Int, id: Int,
                      expectedName: String = PROBE_NAME): DnsReply {
        if (len < 12) return DnsReply(false, -1, "short")
        if (u16(buf, 0) != (id and 0xFFFF)) return DnsReply(false, -1, "unmatched")
        val flags = u16(buf, 2)
        if (flags and 0x8000 == 0) return DnsReply(false, -1, "invalid_qr")
        if (flags and 0x7800 != 0) return DnsReply(false, -1, "invalid_opcode")
        if (u16(buf, 4) != 1) return DnsReply(false, -1, "invalid_qdcount")
        var p = 12
        for (label in expectedName.split(".")) {
            if (p + 1 + label.length > len ||
                (buf[p].toInt() and 0xFF) != label.length) {
                return DnsReply(false, -1, "unmatched_name")
            }
            for (i in label.indices) {
                if (Character.toLowerCase(buf[p + 1 + i].toInt()) !=
                    Character.toLowerCase(label[i].code)) {
                    return DnsReply(false, -1, "unmatched_name")
                }
            }
            p += 1 + label.length
        }
        if (p >= len || buf[p].toInt() != 0) return DnsReply(false, -1, "unmatched_name")
        p++
        if (p + 4 > len) return DnsReply(false, -1, "short_question")
        if (u16(buf, p) != 1 || u16(buf, p + 2) != 1)
            return DnsReply(false, -1, "unmatched_type_class")
        val rcode = flags and 0x0F
        return if (rcode == 0) DnsReply(true, 0, "ok")
               else DnsReply(false, rcode, "rcode=$rcode")
    }

    /** Compatibility wrapper for older callers/tests. */
    fun isDnsResponse(buf: ByteArray, len: Int, id: Int,
                      expectedName: String? = null): Boolean =
        matchDnsReply(buf, len, id, expectedName ?: PROBE_NAME).ok

    private fun remainingMs(deadline: Long): Long =
        (deadline - System.nanoTime()) / 1_000_000L

    /** Path 1: direct UDP DNS. Keeps its own socket; shares the matcher. */
    fun probeDirect(
        dnsHost: String = DEFAULT_DNS_HOST,
        dnsPort: Int = DEFAULT_DNS_PORT,
        timeoutMs: Int = 5_000
    ): DnsReply {
        val id = Random().nextInt(0xFFFF)
        val query = buildDnsQuery(id)
        if (query.isEmpty()) return DnsReply(false, -1, "bad_query")
        val deadline = System.nanoTime() + timeoutMs * 1_000_000L
        return try {
            DatagramSocket().use { socket ->
                val addr = InetAddress.getByName(dnsHost)
                val target = InetSocketAddress(addr, dnsPort)
                socket.send(DatagramPacket(query, query.size, target))
                val buf = ByteArray(2048)
                var last = DnsReply(false, -1, "timeout")
                while (remainingMs(deadline) > 0) {
                    val left = remainingMs(deadline)
                    socket.soTimeout = maxOf(1, min(left, timeoutMs.toLong()).toInt())
                    val resp = DatagramPacket(buf, buf.size)
                    socket.receive(resp)
                    if (resp.address != addr || resp.port != dnsPort) {
                        last = DnsReply(false, -1, "unexpected_source")
                        continue
                    }
                    val m = matchDnsReply(buf, resp.length, id)
                    if (m.ok) return@use m
                    last = m
                }
                last
            }
        } catch (e: SocketTimeoutException) {
            DnsReply(false, -1, "timeout")
        } catch (e: Exception) {
            DnsReply(false, -1, "${e.javaClass.simpleName}: ${e.message}")
        }
    }

    fun dnsQueryViaUdp(
        dnsHost: String = DEFAULT_DNS_HOST,
        dnsPort: Int = DEFAULT_DNS_PORT,
        timeoutMs: Int = 5_000
    ): String? = probeDirect(dnsHost, dnsPort, timeoutMs).let { if (it.ok) null else it.reason }

    /**
     * Path 2: one SOCKS5 TCP handshake + UDP ASSOCIATE reused for every DNS
     * candidate. The old code redid the handshake per candidate, which piled
     * extra auth attempts onto the phone while the real session connected.
     */
    fun relayProbe(
        socksHost: String,
        socksPort: Int,
        dnsHosts: List<String>,
        dnsPort: Int = DEFAULT_DNS_PORT,
        timeoutMs: Int = 5_000,
        socksUser: String? = null,
        socksPass: String? = null,
        cancelled: (() -> Boolean)? = null
    ): RelayResult {
        var control: Socket? = null
        var relay: DatagramSocket? = null
        try {
            control = Socket()
            control.connect(InetSocketAddress(socksHost, socksPort), timeoutMs)
            control.soTimeout = timeoutMs
            val output = control.getOutputStream()
            val input = control.getInputStream()
            val g = Socks5Parser.clientGreeting(
                input, output, socksUser, socksPass,
                Socks5Parser.AuthPolicy.LEGACY_OK
            )
            if (g != null) return RelayResult(false, null, g)

            output.write(byteArrayOf(0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
            output.flush()
            val head = ByteArray(4)
            if (!readFully(input, head)) return RelayResult(false, null, "assoc_header_incomplete")
            if (head[0] != 0x05.toByte()) return RelayResult(false, null, "assoc_version")
            if (head[1] != 0x00.toByte())
                return RelayResult(false, null, "assoc_rejected_${head[1].toInt() and 0xFF}")
            val bnd = when (head[3].toInt()) {
                0x01 -> ByteArray(4).also { if (!readFully(input, it)) return RelayResult(false, null, "assoc_addr_incomplete") }
                0x03 -> {
                    val len = input.read()
                    if (len <= 0) return RelayResult(false, null, "assoc_domain_len")
                    ByteArray(len).also { if (!readFully(input, it)) return RelayResult(false, null, "assoc_domain_incomplete") }
                }
                0x04 -> ByteArray(16).also { if (!readFully(input, it)) return RelayResult(false, null, "assoc_ipv6_incomplete") }
                else -> return RelayResult(false, null, "assoc_atyp_${head[3].toInt() and 0xFF}")
            }
            val portBuf = ByteArray(2)
            if (!readFully(input, portBuf)) return RelayResult(false, null, "assoc_port_incomplete")
            val relayPort = u16(portBuf, 0)
            if (relayPort <= 0) return RelayResult(false, null, "assoc_port_invalid")
            // v0.8.1: ATYP=3 is a DOMAIN — interpret the bytes as a hostname.
            // The old code handed the raw domain bytes to getByAddress(),
            // which only accepts 4/16-byte addresses and threw
            // UnknownHostException for every legitimate domain-typed reply.
            val relayHost = when {
                head[3].toInt() == 0x03 && bnd.isNotEmpty() ->
                    String(bnd, Charsets.US_ASCII)
                bnd.all { it == 0.toByte() } -> socksHost
                else -> InetAddress.getByAddress(bnd).hostAddress ?: socksHost
            }

            relay = DatagramSocket()
            val relayAddr = InetAddress.getByName(relayHost)
            val buf = ByteArray(2048)
            var last = "timeout"
            for (dnsHost in dnsHosts) {
                if (cancelled?.invoke() == true) return RelayResult(false, null, "cancelled")
                val dnsAddr = InetAddress.getByName(dnsHost)
                if (dnsAddr.address.size != 4) { last = "dns_not_ipv4"; continue }
                val id = Random().nextInt(0xFFFF)
                val query = buildDnsQuery(id)
                if (query.isEmpty()) { last = "bad_query"; continue }
                val datagram = ByteArray(10 + query.size)
                datagram[3] = 0x01
                System.arraycopy(dnsAddr.address, 0, datagram, 4, 4)
                datagram[8] = (dnsPort shr 8).toByte()
                datagram[9] = dnsPort.toByte()
                System.arraycopy(query, 0, datagram, 10, query.size)
                relay.soTimeout = timeoutMs
                relay.send(DatagramPacket(datagram, datagram.size, relayAddr, relayPort))
                val stop = System.nanoTime() + timeoutMs * 1_000_000L
                while (true) {
                    val left = remainingMs(stop)
                    if (left <= 0) { last = "timeout"; break }
                    relay.soTimeout = maxOf(1, left.toInt())
                    val resp = DatagramPacket(buf, buf.size)
                    relay.receive(resp)
                    if (resp.address != relayAddr || resp.port != relayPort) {
                        last = "unexpected_source"; continue
                    }
                    val hdr = Socks5Parser.parseUdpHeader(buf, resp.length)
                    if (hdr == null) { last = "invalid_relay_header"; continue }
                    if (hdr.addressType != 0x01 ||
                        hdr.targetHost != dnsAddr.hostAddress || hdr.targetPort != dnsPort) {
                        last = "unexpected_target"; continue
                    }
                    val payload = buf.copyOfRange(hdr.headerLength, resp.length)
                    val m = matchDnsReply(payload, payload.size, id)
                    if (m.ok) return RelayResult(true, dnsHost, "ok")
                    last = m.reason
                }
            }
            return RelayResult(false, null, last)
        } catch (e: SocketTimeoutException) {
            return RelayResult(false, null, "timeout")
        } catch (e: Exception) {
            return RelayResult(false, null, "${e.javaClass.simpleName}: ${e.message}")
        } finally {
            runCatching { relay?.close() }
            runCatching { control?.close() }
        }
    }

    fun socks5UdpDnsProbe(
        socksHost: String,
        socksPort: Int,
        dnsHost: String = DEFAULT_DNS_HOST,
        dnsPort: Int = DEFAULT_DNS_PORT,
        timeoutMs: Int = 5_000,
        socksUser: String? = null,
        socksPass: String? = null
    ): String? {
        val r = relayProbe(socksHost, socksPort, listOf(dnsHost), dnsPort,
                           timeoutMs, socksUser, socksPass, null)
        return if (r.ok) null else r.reason
    }
}

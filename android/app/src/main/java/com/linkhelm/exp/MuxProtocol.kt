// LinkHelm-exp — LH-Mux/1 application protocol (Android mirror of lh_mux.h).
//
// This is a protocol/state-machine layer only. The shipped SOCKS5 data plane
// remains the default backend; a QUIC transport and listener are a separate
// dual-platform POC (see the v0.6.4 engineering review, stages C/D).
package com.linkhelm.exp

import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.concurrent.atomic.AtomicLong

object MuxProtocol {
    const val VERSION = 1
    const val MAX_CONTROL_PAYLOAD = 4096
    /** TCP stream frames are data, not control messages. */
    const val MAX_DATA_PAYLOAD = 64 * 1024
    const val DEFAULT_DATAGRAM_PAYLOAD = 1200
    const val MAX_TCP_STREAMS = 400
    const val MAX_DNS_OUTSTANDING = 64
    const val MAX_UDP_CONTEXTS = 256
    const val CAP_TCP = 0x0001
    const val CAP_DNS = 0x0002
    const val CAP_UDP_DATAGRAM = 0x0004
    const val CAP_ALL = CAP_TCP or CAP_DNS or CAP_UDP_DATAGRAM

    enum class Msg(val code: Int) {
        HELLO(0x01), AUTH(0x02), AUTH_OK(0x03), AUTH_FAIL(0x04),
        PING(0x05), PONG(0x06), GOAWAY(0x07), ERROR(0x08),
        TCP_OPEN(0x10), TCP_OPEN_OK(0x11), TCP_OPEN_ERR(0x12), TCP_FIN(0x13),
        TCP_DATA(0x14), TCP_RST(0x15), SERVER_HELLO(0x16),
        DNS_QUERY(0x20), DNS_REPLY(0x21),
        UDP_OPEN(0x30), UDP_OPEN_OK(0x31), UDP_CLOSE(0x32),
        UDP_CLOSE_ACK(0x33), DATAGRAM(0x34), INVALID(0xFF);

        companion object {
            fun from(value: Int): Msg = values().firstOrNull { it.code == value } ?: INVALID
        }
    }

    enum class State {
        DISCONNECTED, TRANSPORT_READY, AUTHENTICATING, AUTH_OK, ACTIVE, DRAINING, CLOSED
    }

    enum class Status {
        OK, BAD_ARGUMENT, INVALID_STATE, TRUNCATED, OVERSIZE, UNSUPPORTED_VERSION,
        UNKNOWN_CAPABILITY, UNKNOWN_CONTEXT, LIMIT_REACHED, AUTH_FAILED, TRANSPORT_ERROR
    }

    enum class TransportMode(val label: String) {
        LEGACY("legacy"), MUX("mux"), AUTO("auto");

        companion object {
            fun parse(value: String?): TransportMode =
                when (value?.trim()?.lowercase()) {
                    "mux" -> MUX
                    "auto" -> AUTO
                    else -> LEGACY
                }
        }
    }

    data class Envelope(
        val type: Msg,
        val flags: Int = 0,
        val reserved: Int = 0,
        val payload: ByteArray = ByteArray(0)
    )

    data class Limits(
        val maxTcpStreams: Int = MAX_TCP_STREAMS,
        val maxDnsOutstanding: Int = MAX_DNS_OUTSTANDING,
        val maxUdpContexts: Int = MAX_UDP_CONTEXTS,
        val maxDatagramPayload: Int = DEFAULT_DATAGRAM_PAYLOAD,
        val maxConcurrentDials: Int = 16,
        val idleMs: Int = 30_000
    )

    data class Hello(
        val version: Int = VERSION,
        val capabilities: Int = CAP_ALL,
        val limits: Limits = Limits()
    )

    private fun buffer(size: Int): ByteBuffer =
        ByteBuffer.allocate(size).order(ByteOrder.BIG_ENDIAN)

    fun encode(msg: Envelope): ByteArray? {
        val cap = if (msg.type == Msg.TCP_DATA) MAX_DATA_PAYLOAD else MAX_CONTROL_PAYLOAD
        if (msg.payload.size > cap) return null
        val out = buffer(8 + msg.payload.size)
        out.put(msg.type.code.toByte())
        out.put(msg.flags.toByte())
        out.putShort((msg.reserved and 0xFFFF).toShort())
        out.putInt(msg.payload.size)
        out.put(msg.payload)
        return out.array()
    }

    /** 0 = need more bytes; -1 = declared length over the 4 KiB bound. */
    fun frameLength(data: ByteArray, available: Int): Int {
        if (available < 8) return 0
        val n = ((data[4].toInt() and 0xFF) shl 24) or
                ((data[5].toInt() and 0xFF) shl 16) or
                ((data[6].toInt() and 0xFF) shl 8) or
                (data[7].toInt() and 0xFF)
        val cap = if ((data[0].toInt() and 0xFF) == Msg.TCP_DATA.code)
            MAX_DATA_PAYLOAD else MAX_CONTROL_PAYLOAD
        if (n < 0 || n > cap) return -1
        return 8 + n
    }

    fun decode(data: ByteArray, available: Int): Pair<Status, Envelope?> {
        val need = frameLength(data, available)
        if (need < 0) return Status.OVERSIZE to null
        if (need == 0 || need > available) return Status.TRUNCATED to null
        val p = buffer(need)
        p.put(data, 0, need)
        p.flip()
        val type = Msg.from(p.get().toInt() and 0xFF)
        val flags = p.get().toInt() and 0xFF
        val reserved = p.short.toInt() and 0xFFFF
        val len = p.int
        if (len != need - 8) return Status.BAD_ARGUMENT to null
        val payload = ByteArray(len)
        p.get(payload)
        return Status.OK to Envelope(type, flags, reserved, payload)
    }

    fun writeHello(h: Hello): ByteArray {
        val p = buffer(27)
        p.put(h.version.toByte())
        p.putShort(h.capabilities.toShort())
        p.putInt(h.limits.maxTcpStreams)
        p.putInt(h.limits.maxDnsOutstanding)
        p.putInt(h.limits.maxUdpContexts)
        p.putInt(h.limits.maxDatagramPayload)
        p.putInt(h.limits.maxConcurrentDials)
        p.putInt(h.limits.idleMs)
        return p.array()
    }

    fun readHello(e: Envelope): Pair<Status, Hello?> {
        if (e.type != Msg.HELLO && e.type != Msg.SERVER_HELLO)
            return Status.BAD_ARGUMENT to null
        if (e.payload.size < 27) return Status.TRUNCATED to null
        val p = ByteBuffer.wrap(e.payload).order(ByteOrder.BIG_ENDIAN)
        val version = p.get().toInt() and 0xFF
        val caps = p.short.toInt() and 0xFFFF
        if (version != VERSION) return Status.UNSUPPORTED_VERSION to null
        if (caps and CAP_ALL.inv() != 0) return Status.UNKNOWN_CAPABILITY to null
        val lim = Limits(p.int, p.int, p.int, p.int, p.int, p.int)
        return Status.OK to Hello(version, caps, lim)
    }

    fun u32Pair(a: Int, b: Int): ByteArray {
        val p = buffer(8)
        p.putInt(a); p.putInt(b)
        return p.array()
    }

    fun readU32Pair(e: Envelope): Pair<Int, Int>? {
        if (e.payload.size != 8) return null
        val p = ByteBuffer.wrap(e.payload).order(ByteOrder.BIG_ENDIAN)
        return p.int to p.int
    }

    fun idFromU32Pair(e: Envelope): Long? {
        val pair = readU32Pair(e) ?: return null
        return ((pair.first.toLong() and 0xFFFFFFFFL) shl 32) or
               (pair.second.toLong() and 0xFFFFFFFFL)
    }

    fun writeTcpOpen(flowId: Long, ipv4Net: Int, portNet: Int): ByteArray {
        val p = buffer(14)
        // Endpoint convention (v0.6.7): ipv4Net is the HOST-NUMERIC value
        // (127.0.0.1 == 0x7F000001) and portNet a plain port; both go on the
        // wire as big-endian bytes. Same wire format as the C++ side.
        p.putLong(flowId)
        p.putInt(ipv4Net)
        p.putShort(portNet.toShort())
        return p.array()
    }

    fun readTcpOpen(e: Envelope): Triple<Long, Int, Int>? {
        if (e.type != Msg.TCP_OPEN || e.payload.size != 14) return null
        val p = ByteBuffer.wrap(e.payload).order(ByteOrder.BIG_ENDIAN)
        val id = p.long
        val ip = p.int            // host numeric, no double swap
        val port = p.short.toInt() and 0xFFFF
        return Triple(id, ip, port)
    }

    fun idPayload(id: Long): ByteArray {
        val p = buffer(8)
        p.putInt((id shr 32).toInt()); p.putInt(id.toInt())
        return p.array()
    }

    /** TCP_DATA payload = flow_id:u64 | raw bytes. */
    fun tcpDataPayload(flowId: Long, data: ByteArray, len: Int): ByteArray? {
        if (len <= 0 || len > MAX_DATA_PAYLOAD - 8) return null
        val p = buffer(8 + len)
        p.putLong(flowId); p.put(data, 0, len)
        return p.array()
    }

    fun readTcpData(e: Envelope): Pair<Long, ByteArray>? {
        if (e.type != Msg.TCP_DATA || e.payload.size <= 8) return null
        val p = ByteBuffer.wrap(e.payload).order(ByteOrder.BIG_ENDIAN)
        val id = p.long
        val body = ByteArray(e.payload.size - 8)
        p.get(body)
        return id to body
    }

    fun writeDnsQuery(queryId: Long, resolverNet: Int, portNet: Int,
                      wire: ByteArray): ByteArray? {
        if (wire.isEmpty() || wire.size > MAX_CONTROL_PAYLOAD - 18) return null
        val p = buffer(18 + wire.size)
        p.putLong(queryId)
        p.putInt(resolverNet)
        p.putShort(portNet.toShort())
        p.putInt(wire.size); p.put(wire)
        return p.array()
    }

    fun readDnsQuery(e: Envelope): Quintuple<Long, Int, Int, ByteArray>? {
        // Header is 8 id + 4 ip + 2 port + 4 len = 18 bytes (review 08: the
        // v0.6.6 code subtracted 19 and rejected every legal query).
        if (e.type != Msg.DNS_QUERY || e.payload.size < 19) return null
        val p = ByteBuffer.wrap(e.payload).order(ByteOrder.BIG_ENDIAN)
        val id = p.long
        val ip = p.int
        val port = p.short.toInt() and 0xFFFF
        val n = p.int
        if (n <= 0 || n != e.payload.size - 18) return null
        val wire = ByteArray(n); p.get(wire)
        return Quintuple(id, ip, port, wire)
    }

    fun writeDatagram(
        contextId: Long, ipv4Net: Int, portNet: Int,
        payload: ByteArray, maxPayload: Int
    ): ByteArray? {
        if (payload.isEmpty() || payload.size > maxPayload) return null
        val p = buffer(15 + payload.size)
        p.putLong(contextId)
        p.put(0x01)
        p.putInt(ipv4Net)
        p.putShort(portNet.toShort())
        p.put(payload)
        return p.array()
    }

    fun readDatagram(data: ByteArray): Quintuple<Long, Int, Int, ByteArray>? {
        if (data.size <= 15) return null
        val p = ByteBuffer.wrap(data).order(ByteOrder.BIG_ENDIAN)
        val id = p.long
        if (p.get().toInt() != 0x01) return null
        val ip = p.int
        val port = p.short.toInt() and 0xFFFF
        val body = ByteArray(data.size - 15)
        p.get(body)
        return Quintuple(id, ip, port, body)
    }

    data class Quintuple<A, B, C, D>(val first: A, val second: B, val third: C, val fourth: D)
}

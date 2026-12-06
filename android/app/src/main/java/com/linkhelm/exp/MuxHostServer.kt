// LinkHelm-exp v0.6.6 — HostMuxServer: the Android side of a real
// three-channel data plane. One authenticated session carries:
//   * TCP_OPEN / TCP_DATA / TCP_FIN / TCP_RST  (reliable logical streams)
//   * DNS_QUERY / DNS_REPLY                  (short transactions, phone pool)
//   * UDP_OPEN / DATAGRAM / UDP_CLOSE         (unreliable contexts)
// Legacy SOCKS5 (8080/8082), HTTP proxy (8081) and VPN are untouched.
package com.linkhelm.exp

import java.io.DataInputStream
import java.io.IOException
import java.io.OutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketException
import java.net.SocketTimeoutException
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

internal class MuxHostServer(
    private val config: Config,
    private val logger: (ProxyLogLevel, String) -> Unit
) {
    data class Config(
        val port: Int = 1084,
        val bindAddress: String = "0.0.0.0",
        val allowedClientRanges: List<String> = emptyList(),
        val user: String,
        val pass: String,
        val maxTcpStreams: Int = 400,
        val maxDnsOutstanding: Int = 64,
        val maxUdpContexts: Int = 256,
        val maxDatagramPayload: Int = 1200,
        val connectTimeoutMs: Int = 15_000,
        val dnsTimeoutMs: Int = 8_000
    )

    private val running = AtomicBoolean(false)
    private val started = AtomicBoolean(false)
    private val nextSessionId = AtomicLong(1)
    private var serverSocket: ServerSocket? = null
    private var acceptThread: Thread? = null
    private val sessions = ConcurrentHashMap<Long, Session>()

    fun start() {
        if (!running.compareAndSet(false, true)) return
        try {
            val socket = ServerSocket()
            socket.reuseAddress = true
            socket.bind(InetSocketAddress(config.bindAddress, config.port), 64)
            socket.soTimeout = 1000
            serverSocket = socket
            started.set(true)
            acceptThread = Thread({ acceptLoop(socket) }, "MuxHostServer-Accept").apply {
                isDaemon = true
                start()
            }
            logger(ProxyLogLevel.DEBUG, "MuxHostServer listening ${config.bindAddress}:${config.port}")
        } catch (e: IOException) {
            started.set(false)
            running.set(false)
            logger(ProxyLogLevel.WARN, "MuxHostServer bind failed ${config.port}: ${e.message}")
        }
    }

    fun awaitStarted(timeoutMs: Long): Boolean {
        val end = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < end && !started.get()) Thread.sleep(20)
        return started.get()
    }

    fun stop() {
        running.set(false)
        started.set(false)
        try { serverSocket?.close() } catch (_: IOException) {}
        serverSocket = null
        sessions.values.forEach { it.close("SERVER_STOP") }
        sessions.clear()
        try { acceptThread?.join(1500) } catch (_: InterruptedException) {}
        acceptThread = null
    }

    private fun acceptLoop(socket: ServerSocket) {
        while (running.get()) {
            val client = try {
                socket.accept()
            } catch (e: SocketTimeoutException) {
                continue
            } catch (_: IOException) {
                break
            }
            val remote = client.inetAddress.hostAddress ?: ""
            if (config.allowedClientRanges.isNotEmpty() &&
                config.allowedClientRanges.none {
                    parseCidr(it)?.let { cidr -> ipMatchesCidr(remote, cidr) } == true
                }) {
                logger(ProxyLogLevel.WARN, "MuxHostServer rejected client $remote (not in allow-list)")
                try { client.close() } catch (_: IOException) {}
                continue
            }
            val id = nextSessionId.getAndIncrement()
            val session = Session(id, client, remote)
            sessions[id] = session
            Thread({ session.run(); sessions.remove(id) }, "MuxHostSession-$id").apply {
                isDaemon = true
                start()
            }
        }
    }

    private inner class Session(
        private val id: Long,
        private val socket: Socket,
        private val remote: String
    ) {
        private val input = DataInputStream(socket.getInputStream())
        private val output: OutputStream = socket.getOutputStream()
        private val writeLock = Any()
        private val flows = ConcurrentHashMap<Long, TcpFlow>()
        private val contexts = ConcurrentHashMap<Long, UdpContext>()
        private val dns = ConcurrentHashMap<Long, Boolean>()
        private val closed = AtomicBoolean(false)
        private var authenticated = false

        fun run() {
            try {
                socket.soTimeout = 15_000
                val hello = readFrame() ?: return
                if (hello.type != MuxProtocol.Msg.HELLO) {
                    logger(ProxyLogLevel.WARN, "Mux session $id: expected HELLO, got ${hello.type}")
                    return
                }
                val parsed = MuxProtocol.readHello(hello)
                if (parsed.first != MuxProtocol.Status.OK || parsed.second == null) {
                    logger(ProxyLogLevel.WARN, "Mux session $id: invalid HELLO")
                    return
                }
                val limits = MuxProtocol.Limits(
                    maxTcpStreams = minOf(config.maxTcpStreams, parsed.second!!.limits.maxTcpStreams),
                    maxDnsOutstanding = minOf(config.maxDnsOutstanding, parsed.second!!.limits.maxDnsOutstanding),
                    maxUdpContexts = minOf(config.maxUdpContexts, parsed.second!!.limits.maxUdpContexts),
                    maxDatagramPayload = minOf(config.maxDatagramPayload, parsed.second!!.limits.maxDatagramPayload)
                )
                val serverHello = MuxProtocol.Hello(
                    capabilities = MuxProtocol.CAP_ALL,
                    limits = limits
                )
                if (!send(MuxProtocol.Msg.SERVER_HELLO, MuxProtocol.writeHello(serverHello))) return

                val auth = readFrame() ?: return
                if (auth.type != MuxProtocol.Msg.AUTH) return
                val credential = String(auth.payload, Charsets.UTF_8)
                if (credential != "${config.user}:${config.pass}") {
                    send(MuxProtocol.Msg.AUTH_FAIL, ByteArray(0))
                    logger(ProxyLogLevel.WARN, "Mux session $id: authentication rejected from $remote")
                    return
                }
                authenticated = true
                socket.soTimeout = 0
                if (!send(MuxProtocol.Msg.AUTH_OK, MuxProtocol.u32Pair(
                        (id shr 32).toInt(), id.toInt()))) return
                logger(ProxyLogLevel.DEBUG, "Mux session $id AUTH_OK from $remote (3 channels ready)")

                while (running.get() && !closed.get()) {
                    val frame = readFrame() ?: break
                    dispatch(frame, limits)
                }
            } catch (e: SocketTimeoutException) {
                logger(ProxyLogLevel.WARN, "Mux session $id handshake timeout")
            } catch (_: IOException) {
                // peer closed; cleanup below
            } finally {
                close("PEER_CLOSED")
            }
        }

        private fun readFrame(): MuxProtocol.Envelope? {
            val head = ByteArray(8)
            input.readFully(head)
            val need = MuxProtocol.frameLength(head, 8)
            if (need <= 0) throw IOException("invalid frame length")
            val frame = ByteArray(need)
            System.arraycopy(head, 0, frame, 0, 8)
            input.readFully(frame, 8, need - 8)
            val result = MuxProtocol.decode(frame, need)
            if (result.first != MuxProtocol.Status.OK || result.second == null)
                throw IOException("frame decode failed")
            return result.second
        }

        private fun send(type: MuxProtocol.Msg, payload: ByteArray): Boolean {
            if (closed.get()) return false
            val bytes = MuxProtocol.encode(MuxProtocol.Envelope(type, payload = payload))
                ?: return false
            return synchronized(writeLock) {
                try {
                    output.write(bytes)
                    output.flush()
                    true
                } catch (_: IOException) {
                    close("WRITE_FAILED")
                    false
                }
            }
        }

        private fun dispatch(msg: MuxProtocol.Envelope, limits: MuxProtocol.Limits) {
            if (!authenticated) return
            when (msg.type) {
                MuxProtocol.Msg.PING -> send(MuxProtocol.Msg.PONG, msg.payload)
                MuxProtocol.Msg.TCP_OPEN -> {
                    val t = MuxProtocol.readTcpOpen(msg)
                    if (t == null) {
                        send(MuxProtocol.Msg.TCP_OPEN_ERR, errorPayload(0, 0x02, 0x01))
                        return
                    }
                    if (flows.size >= limits.maxTcpStreams) {
                        send(MuxProtocol.Msg.TCP_OPEN_ERR, errorPayload(t.first, 0x01, 0x03))
                        return
                    }
                    val flow = TcpFlow(t.first)
                    flows[t.first] = flow
                    Thread({
                        val ok = flow.connect(t.second, t.third, config.connectTimeoutMs)
                        if (ok) {
                            send(MuxProtocol.Msg.TCP_OPEN_OK, MuxProtocol.idPayload(t.first))
                            flow.pumpToSession()
                        } else {
                            flows.remove(t.first)
                            flow.close()
                            send(MuxProtocol.Msg.TCP_OPEN_ERR, errorPayload(t.first, 0x02, flow.reason))
                        }
                    }, "MuxTcp-$id-${t.first}").apply { isDaemon = true; start() }
                }
                MuxProtocol.Msg.TCP_DATA -> {
                    val (fid, payload) = MuxProtocol.readTcpData(msg) ?: return
                    val flow = flows[fid] ?: return
                    flow.writeToTarget(payload)
                }
                MuxProtocol.Msg.TCP_FIN -> {
                    val fid = MuxProtocol.idFromU32Pair(msg) ?: return
                    flows[fid]?.halfClose()
                }
                MuxProtocol.Msg.TCP_RST -> {
                    val fid = MuxProtocol.idFromU32Pair(msg) ?: return
                    flows.remove(fid)?.close()
                }
                MuxProtocol.Msg.DNS_QUERY -> {
                    val q = MuxProtocol.readDnsQuery(msg)
                    if (q == null) {
                        // Recover the query id from the raw payload when it
                        // is present so the PC gets an immediate verdict.
                        val errId = if (msg.payload.size >= 8) {
                            ByteBuffer.wrap(msg.payload)
                                .order(ByteOrder.BIG_ENDIAN).long
                        } else 0L
                        send(MuxProtocol.Msg.DNS_REPLY,
                             dnsPayload(errId, 0x02, ByteArray(0)))
                        return
                    }
                    if (dns.size >= limits.maxDnsOutstanding) {
                        send(MuxProtocol.Msg.DNS_REPLY, dnsPayload(q.first, 0x02, ByteArray(0)))
                        return
                    }
                    dns[q.first] = true
                    Thread({
                        val reply = queryDns(q.second, q.third, q.fourth)
                        dns.remove(q.first)
                        val status: Byte = if (reply != null && isValidDnsReply(reply, q.fourth)) 0 else 1
                        send(MuxProtocol.Msg.DNS_REPLY,
                             dnsPayload(q.first, status, reply ?: ByteArray(0)))
                    }, "MuxDns-$id-${q.first}").apply { isDaemon = true; start() }
                }
                MuxProtocol.Msg.UDP_OPEN -> {
                    val cid = MuxProtocol.idFromU32Pair(msg) ?: return
                    if (contexts.size >= limits.maxUdpContexts) {
                        send(MuxProtocol.Msg.UDP_CLOSE_ACK, MuxProtocol.idPayload(cid))
                        return
                    }
                    val ctx = UdpContext(cid)
                    contexts[cid] = ctx
                    if (!ctx.open()) {
                        contexts.remove(cid)
                        send(MuxProtocol.Msg.UDP_CLOSE_ACK, MuxProtocol.idPayload(cid))
                        return
                    }
                    send(MuxProtocol.Msg.UDP_OPEN_OK, MuxProtocol.idPayload(cid))
                    Thread({ ctx.pumpToSession() }, "MuxUdp-$id-$cid").apply {
                        isDaemon = true
                        start()
                    }
                }
                MuxProtocol.Msg.DATAGRAM -> {
                    val d = MuxProtocol.readDatagram(msg.payload) ?: return
                    val ctx = contexts[d.first] ?: return
                    val target = d.second
                    val port = d.third
                    if (target == 0 || port == 0) return
                    ctx.sendTo(d.fourth, target, port)
                }
                MuxProtocol.Msg.UDP_CLOSE -> {
                    val cid = MuxProtocol.idFromU32Pair(msg) ?: return
                    contexts.remove(cid)?.close()
                    send(MuxProtocol.Msg.UDP_CLOSE_ACK, MuxProtocol.idPayload(cid))
                }
                else -> Unit
            }
        }

        private fun queryDns(resolverIp: Int, resolverPort: Int, wire: ByteArray): ByteArray? {
            val resolver = InetAddress.getByAddress(intToIpv4(resolverIp))
            val port = if (resolverPort == 0) 53 else resolverPort and 0xFFFF
            return try {
                Socket().use { s ->
                    s.connect(InetSocketAddress(resolver, port), config.dnsTimeoutMs)
                    s.soTimeout = config.dnsTimeoutMs
                    val out = s.getOutputStream()
                    out.write((wire.size shr 8) and 0xFF)
                    out.write(wire.size and 0xFF)
                    out.write(wire)
                    out.flush()
                    val input = DataInputStream(s.getInputStream())
                    val len = (input.readUnsignedByte() shl 8) or input.readUnsignedByte()
                    if (len <= 0 || len > 65535) null else {
                        val reply = ByteArray(len)
                        input.readFully(reply)
                        reply
                    }
                }
            } catch (_: IOException) {
                null
            }
        }

        private fun isValidDnsReply(reply: ByteArray, query: ByteArray): Boolean {
            if (reply.size < 12 || query.size < 12) return false
            val rid = ((query[0].toInt() and 0xFF) shl 8) or (query[1].toInt() and 0xFF)
            val did = ((reply[0].toInt() and 0xFF) shl 8) or (reply[1].toInt() and 0xFF)
            val qr = (reply[2].toInt() and 0xFF) shr 7
            return did == rid && qr == 1
        }

        fun close(reason: String) {
            if (!closed.compareAndSet(false, true)) return
            flows.values.forEach { it.close() }; flows.clear()
            contexts.values.forEach { it.close() }; contexts.clear()
            try { socket.close() } catch (_: IOException) {}
            logger(ProxyLogLevel.DEBUG, "Mux session $id closed ($reason)")
        }

        private inner class TcpFlow(val flowId: Long) {
            @Volatile private var target: Socket? = null
            @Volatile private var outputStream: OutputStream? = null
            @Volatile var reason: Int = 0x01
            private val targetLock = Any()

            fun connect(ipNet: Int, portNet: Int, timeoutMs: Int): Boolean {
                return try {
                    val address = InetAddress.getByAddress(intToIpv4(ipNet))
                    val port = portNet and 0xFFFF
                    if (port == 0) { reason = 0x05; return false }
                    val s = Socket()
                    s.connect(InetSocketAddress(address, port), timeoutMs)
                    s.tcpNoDelay = true
                    target = s
                    outputStream = s.getOutputStream()
                    true
                } catch (e: SocketTimeoutException) {
                    reason = 0x06; false
                } catch (e: IOException) {
                    reason = when (e) {
                        is java.net.NoRouteToHostException -> 0x03
                        is java.net.UnknownHostException -> 0x04
                        else -> 0x05
                    }
                    false
                }
            }

            fun writeToTarget(payload: ByteArray) {
                val out = outputStream ?: return
                synchronized(targetLock) {
                    try { out.write(payload); out.flush() } catch (_: IOException) {
                        close()
                    }
                }
            }

            fun halfClose() {
                try { target?.shutdownOutput() } catch (_: IOException) {}
            }

            fun pumpToSession() {
                val s = target ?: return
                try {
                    val buf = ByteArray(16 * 1024)
                    while (running.get() && !closed.get()) {
                        val n = s.getInputStream().read(buf)
                        if (n < 0) break
                        if (n > 0) {
                            val payload = MuxProtocol.tcpDataPayload(flowId, buf, n)
                                ?: break
                            if (!send(MuxProtocol.Msg.TCP_DATA, payload)) break
                        }
                    }
                } catch (_: IOException) {
                    // remote reset: end this logical flow only
                } finally {
                    close()
                    send(MuxProtocol.Msg.TCP_FIN, MuxProtocol.idPayload(flowId))
                }
            }

            fun close() {
                try { target?.close() } catch (_: IOException) {}
                target = null
                outputStream = null
            }
        }

        private inner class UdpContext(val contextId: Long) {
            @Volatile private var socket: DatagramSocket? = null

            fun open(): Boolean = try {
                socket = DatagramSocket(0)
                true
            } catch (_: SocketException) {
                false
            }

            fun sendTo(payload: ByteArray, ipNet: Int, portNet: Int) {
                val s = socket ?: return
                try {
                    val packet = DatagramPacket(payload, payload.size,
                        InetAddress.getByAddress(intToIpv4(ipNet)), portNet and 0xFFFF)
                    s.send(packet)
                } catch (_: IOException) {
                    // datagram loss is local; never fall back to direct egress
                }
            }

            fun pumpToSession() {
                val s = socket ?: return
                val buf = ByteArray(config.maxDatagramPayload)
                while (running.get() && !closed.get()) {
                    try {
                        val packet = DatagramPacket(buf, buf.size)
                        s.receive(packet)
                        if (packet.length <= 0) continue
                        val src = packet.address.address
                        if (src.size != 4) continue
                        val ipNet = ipv4ToInt(src)
                        val payload = ByteArray(packet.length)
                        System.arraycopy(packet.data, packet.offset, payload, 0, packet.length)
                        val wire = MuxProtocol.writeDatagram(contextId, ipNet,
                                       packet.port, payload,
                                       config.maxDatagramPayload) ?: continue
                        send(MuxProtocol.Msg.DATAGRAM, wire)
                    } catch (_: IOException) {
                        break
                    }
                }
                close()
            }

            fun close() {
                try { socket?.close() } catch (_: Exception) {}
                socket = null
            }
        }
    }

    companion object {
        private fun intToIpv4(v: Int): ByteArray = byteArrayOf(
            (v ushr 24).toByte(), (v ushr 16).toByte(), (v ushr 8).toByte(), v.toByte())

        private fun ipv4ToInt(b: ByteArray): Int =
            ((b[0].toInt() and 0xFF) shl 24) or ((b[1].toInt() and 0xFF) shl 16) or
            ((b[2].toInt() and 0xFF) shl 8) or (b[3].toInt() and 0xFF)

        private fun errorPayload(flowId: Long, stage: Int, reason: Int): ByteArray {
            val p = ByteBuffer.allocate(10).order(ByteOrder.BIG_ENDIAN)
            p.putLong(flowId); p.put(stage.toByte()); p.put(reason.toByte())
            return p.array()
        }

        private fun dnsPayload(id: Long, status: Byte, wire: ByteArray): ByteArray {
            val p = ByteBuffer.allocate(13 + wire.size).order(ByteOrder.BIG_ENDIAN)
            p.putLong(id); p.put(status); p.putInt(wire.size); p.put(wire)
            return p.array()
        }
    }
}

package com.linkhelm.exp

import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.nio.channels.ServerSocketChannel
import java.nio.channels.SocketChannel
import java.net.Socket
import java.net.SocketException
import java.net.SocketTimeoutException
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutorService
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.SynchronousQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.concurrent.thread

/**
 * v1.4.0 — Independent HTTP proxy module ("iPhone proxy-free" / no-VPN clients).
 *
 * WHY THIS EXISTS
 * SOCKS5 (ProxyServer on 8080) is invisible to iPhones: iOS offers no system-wide
 * SOCKS setting. Both iOS and Android DO offer a per-network *manual HTTP proxy*
 * in their Wi-Fi settings, though. Pointing that setting at this listener gives a
 * no-app, no-VPN, no-jailbreak data path:
 *
 *   client (iPhone / Android without VPN)
 *     → Wi-Fi manual HTTP proxy 192.168.49.1:8081
 *     → this module (plain GET/POST absolute-URI forward + CONNECT tunnel)
 *     → phone default network (cellular) → internet
 *
 * SCOPE / BOUNDARIES (per the "standalone module" design doc):
 *  - ProxyServer.kt and HostService P2P logic stay frozen; this runs alongside on
 *    its own port and lifecycle.
 *  - It is a PROXY, not a transparent NAT: only traffic explicitly pointed at it
 *    is carried. UDP/games/QUIC bypass it (use the Connect tab for those).
 *  - Same client allow-list policy as the SOCKS5 server (loopback + P2P /24).
 */
internal class HttpProxyServer(
    private val port: Int = 8081,
    private val bindAddress: String = "0.0.0.0",
    private val allowedClientRanges: List<String> = emptyList(),
    // v1.4.4: shares the SOCKS5 server's kick blocklist so a device the host
    // disconnected cannot simply switch to the HTTP proxy port instead.
    private val blockedClients: Set<String> = emptySet(),
    private val connectTimeoutMs: Int = 15_000,
    private val handshakeTimeoutMs: Int = 15_000,
    private val sharedIo: NioRelayPool? = null,
) {
    private val running = AtomicBoolean(false)
    private val ownerLock = Any()
    private val activeSockets = ConcurrentHashMap.newKeySet<Socket>()
    private val io = sharedIo ?: NioRelayPool()
    @Volatile private var serverSocket: ServerSocket? = null
    @Volatile private var acceptThread: Thread? = null
    @Volatile private var executor: ExecutorService? = null

    private fun track(socket: Socket): Boolean = synchronized(ownerLock) {
        if (!running.get() || activeSockets.size>=256) false else { activeSockets.add(socket); true }
    }

    private fun closeTracked(socket: Socket) {
        tryClose(socket)
        activeSockets.remove(socket)
    }

    private fun openUpstream(host: String, port: Int, readTimeout: Int): Socket {
        val socket = SocketChannel.open().socket()
        if (!track(socket)) { tryClose(socket); throw SocketException("HTTP proxy stopping") }
        try {
            socket.tcpNoDelay = true
            socket.connect(InetSocketAddress(host, port), connectTimeoutMs)
            socket.soTimeout = readTimeout
            return socket
        } catch (error: Throwable) {
            closeTracked(socket)
            throw error
        }
    }
    private val startLatch = CountDownLatch(1)

    /** Non-null after a successful start; the OS-assigned port (== [port] unless 0). */
    @Volatile
    var listeningPort: Int = -1
        private set

    fun start() {
        require(port in 0..65535) { "invalid http proxy port: $port" }
        allowedClientRanges.forEach { require(parseCidr(it) != null) { "invalid CIDR range: $it" } }
        synchronized(ownerLock) {
            if (!running.compareAndSet(false, true)) return
            try { if(sharedIo==null)io.resize(NioRelayPool.NORMAL) } catch(e: Exception) { running.set(false);io.stop();startLatch.countDown();return }
            acceptThread = thread(name = "HttpProxy-Accept", isDaemon = true) { acceptLoop() }
        }
    }

    fun stop() {
        synchronized(ownerLock) { running.set(false) }
        try { serverSocket?.close() } catch (_: IOException) {}
        acceptThread?.interrupt()
        activeSockets.toTypedArray().forEach { tryClose(it) }
        executor?.shutdownNow()
        if(sharedIo==null)io.stop() else io.wakeAll()
    }

    fun awaitStarted(timeoutMs: Long = 5_000L): Boolean =
        startLatch.await(timeoutMs, TimeUnit.MILLISECONDS) && running.get() && listeningPort >= 0

    internal fun awaitStopped(timeoutMs: Long = 8_000L): Boolean {
        val deadline = elapsedRealtimeMs() + timeoutMs.coerceAtLeast(0L)
        fun left() = (deadline - elapsedRealtimeMs()).coerceAtLeast(0L)
        fun join(t: Thread?): Boolean {
            if (t == null || !t.isAlive) return true
            if (t === Thread.currentThread() || left() == 0L) return false
            t.join(left().coerceAtLeast(1L)); return !t.isAlive
        }
        if (running.get()) return false
        return try {
            if (!join(acceptThread)) return false
            if (executor?.awaitTermination(left(), TimeUnit.MILLISECONDS) == false) return false
            if(sharedIo==null && !io.awaitStopped(left()))return false
            while(activeSockets.isNotEmpty() && left()>0L)Thread.sleep(minOf(20L,left()))
            activeSockets.isEmpty()
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt(); false
        }
    }

    private fun acceptLoop() {
        var pool: ExecutorService? = null
        var localSocket: ServerSocket? = null
        try {
            val socket = ServerSocketChannel.open().socket().also { localSocket = it }
            socket.reuseAddress = true
            socket.bind(InetSocketAddress(bindAddress, port), 64)
            val newPool = ThreadPoolExecutor(0,32,30L,TimeUnit.SECONDS,SynchronousQueue<Runnable>(),
                { r -> Thread(r,"HttpProxy-Dial").apply { isDaemon=true } },ThreadPoolExecutor.AbortPolicy())
            pool = newPool
            val published = synchronized(ownerLock) {
                if (!running.get()) false else {
                    serverSocket = socket
                    listeningPort = socket.localPort
                    executor = newPool
                    true
                }
            }
            startLatch.countDown()
            if (!published) {
                try { socket.close() } catch (_: IOException) {}
                newPool.shutdownNow()
                return
            }
            LogCompat.d("HttpProxyServer", "HTTP proxy listening on 0.0.0.0:$listeningPort (ranges=$allowedClientRanges)")

            while (running.get() && !socket.isClosed) {
                val client = try {
                    socket.accept()
                } catch (error: SocketException) {
                    if (running.get()) LogCompat.w("HttpProxyServer", "accept failed: ${error.message}")
                    continue
                } catch (error: IOException) {
                    if (running.get()) LogCompat.w("HttpProxyServer", "accept failed: ${error.message}")
                    continue
                }
                if (!clientAllowed(client)) {
                    LogCompat.w("HttpProxyServer", "rejected client ${client.inetAddress.hostAddress}: outside allowed ranges")
                    tryClose(client)
                    continue
                }
                if (!track(client)) { tryClose(client); if (!running.get()) break else continue }
                try {
                    newPool.execute {
                        var handedOff=false
                        try { handedOff=handleClient(client) }
                        catch (_: Throwable) { /* isolate this client */ }
                        finally { if(!handedOff)closeTracked(client) }
                    }
                } catch (_: RejectedExecutionException) { closeTracked(client) }
            }
        } catch (error: Throwable) {
            if (running.get()) LogCompat.e("HttpProxyServer", "HTTP proxy failed to start", error)
            startLatch.countDown()
            stop()
            pool?.shutdownNow()
        } finally {
            try {
                localSocket?.close()
            } catch (_: IOException) {
            }
        }
    }

    private fun clientAllowed(client: Socket): Boolean {
        val clientIp = client.inetAddress.hostAddress ?: return false
        // v1.4.4: host-kicked devices are denied on this port too.
        if (clientIp in blockedClients) return false
        if (allowedClientRanges.isEmpty()) return true
        return allowedClientRanges.any { range ->
            parseCidr(range)?.let { ipMatchesCidr(clientIp, it) } == true
        }
    }

    private fun handleClient(client: Socket): Boolean {
        client.tcpNoDelay = true
        client.soTimeout = handshakeTimeoutMs
        val c=client
        run {
            val reader = c.getInputStream()
            val out = c.getOutputStream()
            // A client may issue several requests on one connection (keep-alive);
            // serve them sequentially until idle timeout or EOF.
            while (running.get()) {
                val requestLine = readLine(reader) ?: return false
                if (requestLine.isBlank()) continue
                val parts = requestLine.split(" ")
                if (parts.size < 3) {
                    out.writeBadRequest("malformed request line")
                    return false
                }
                val method = parts[0].uppercase(Locale.US)
                when {
                    method == "CONNECT" -> {
                        // drain the rest of the CONNECT request (headers + blank line) so
                        // no request bytes leak into the tunnel data stream
                        // v0.8.1: bound the drain — a slow client could send
                        // endless non-empty header lines and hold a worker
                        // forever (each line only resets the read timeout).
                        var drained = 0
                        while (true) {
                            val headerLine = readLine(reader) ?: break
                            if (headerLine.isEmpty()) break
                            if (++drained > 100) {
                                out.writeBadRequest("too many request headers")
                                return false
                            }
                        }
                        return handleConnect(c, parts[1])
                    }
                    method in HTTP_METHODS -> {
                        if (!handlePlainRequest(reader, out, requestLine)) return false
                    }
                    else -> {
                        out.writeBadRequest("unsupported method $method")
                        return false
                    }
                }
            }
        }
        return false
    }

    /**
     * Plain HTTP forward. The request line uses absolute-URI form
     * ("GET http://host/path HTTP/1.1"); falls back to the Host header.
     * We force "Connection: close" upstream and close the client socket after
     * the response stream ends — every mainstream HTTP stack re-connects for
     * the next request, so this keeps the handler dead simple and leak-free.
     */
    private fun handlePlainRequest(reader: InputStream, out: OutputStream, requestLine: String): Boolean {
        val headers = mutableMapOf<String, String>()
        var contentLength = -1
        var contentLengthCount = 0
        // v0.8.1: header count bound — the map used to grow without limit
        // (slowloris-style clients could OOM the proxy worker).
        var headerCount = 0
        while (true) {
            val line = readLine(reader) ?: return false
            if (line.isEmpty()) break
            if (++headerCount > 100) {
                out.writeBadRequest("too many request headers")
                return false
            }
            val idx = line.indexOf(':')
            if (idx <= 0) continue
            val name = line.substring(0, idx).trim()
            // v0.8.1: strip stray CR/LF/NUL from the value before forwarding
            // (readLine only strips the trailing newline; a value with an
            // embedded CR is a request-smuggling primitive for lenient origins).
            val value = line.substring(idx + 1).trim().filter { it != '\r' && it != '\n' }
            headers[name.lowercase(Locale.US)] = value
            if (name.equals("content-length", ignoreCase = true)) {
                contentLength = value.toIntOrNull() ?: -1
                contentLengthCount++
            }
        }
        // v1.0.0 (review A03): validate the body contract BEFORE touching the
        // body — the old code buffered the declared length in memory first
        // (client-controlled size, copied again by toByteArray) and only then
        // noticed an unsupported Transfer-Encoding.
        if (headers.containsKey("transfer-encoding")) {
            out.writeBadRequest("Transfer-Encoding not supported by this proxy")
            return false
        }
        if (contentLength > MAX_BODY_BYTES) {
            out.writeBadRequest("request body too large")
            return false
        }
        if (contentLengthCount > 1 || contentLength < -1) {
            out.writeBadRequest("invalid Content-Length")
            return false
        }

        val target = resolveTarget(requestLine, headers["host"])
            ?: run {
                out.writeBadRequest("cannot resolve target host")
                return false
            }

        val upstream = try {
            openUpstream(target.first, target.second, handshakeTimeoutMs)
        } catch (error: IOException) {
            if (running.get()) {
                LogCompat.w("HttpProxyServer", "upstream connect failed ${target.first}:${target.second}: ${error.message}")
                out.writeBadGateway()
            }
            return false
        }

        try {
            upstream.use { up ->
                val upOut = up.getOutputStream()
                // rewrite to origin-form and pin close semantics upstream
                val parts = requestLine.split(" ")
                val path = extractPath(parts[1])
                upOut.write("${parts[0]} $path HTTP/1.1\r\n".toByteArray())
                headers.forEach { (name, value) ->
                    if (name in HOP_BY_HOP || name == "host") return@forEach
                    if (name == "connection" || name == "proxy-connection") return@forEach
                    if (name == "keep-alive") return@forEach
                    // v0.8.1: proxy credentials must never reach the origin.
                    if (name == "proxy-authorization" || name == "proxy-authenticate") return@forEach
                    if (name == "content-length") return@forEach // body already drained; re-add below
                    upOut.write("$name: $value\r\n".toByteArray())
                }
                upOut.write("Host: ${headers["host"] ?: "${target.first}:${target.second}"}\r\n".toByteArray())
                if (contentLength > 0) upOut.write("Content-Length: $contentLength\r\n".toByteArray())
                upOut.write("Connection: close\r\n\r\n".toByteArray())
                // v1.0.0 (review A03): stream the body in bounded 8 KiB
                // chunks instead of buffering a client-declared size. A
                // truncated body is an explicit failure on BOTH sides — the
                // origin never receives a Content-Length it cannot satisfy.
                if (contentLength > 0) {
                    val chunk = ByteArray(8 * 1024)
                    var remaining = contentLength
                    while (remaining > 0) {
                        val want = minOf(chunk.size.toLong(), remaining.toLong()).toInt()
                        val n = reader.read(chunk, 0, want)
                        if (n < 0) throw IOException("client closed mid-body ($remaining bytes missing)")
                        upOut.write(chunk, 0, n)
                        remaining -= n
                    }
                }
                upOut.flush()
                // request fully forwarded; go straight to relaying the response
                // until the server closes.
                copyResponseUntilEof(up.getInputStream(), out)
            }
        } catch (error: IOException) {
            if (running.get()) LogCompat.w("HttpProxyServer", "relay error: ${error.message}")
            return false
        } finally { closeTracked(upstream) }
        // close the client side; the next keep-alive request opens a new connection
        return false
    }

    /** CONNECT host:port — raw bidirectional tunnel after a 200 reply. */
    private fun handleConnect(client: Socket, authority: String): Boolean {
        val idx = authority.lastIndexOf(':')
        if (idx <= 0) {
            client.getOutputStream().writeBadRequest("bad CONNECT authority")
            return false
        }
        val host = authority.substring(0, idx)
        val port = authority.substring(idx + 1).toIntOrNull()
        if (port == null || port !in 1..65535) {
            client.getOutputStream().writeBadRequest("bad CONNECT port")
            return false
        }
        val ticket=io.reserve() ?: run { client.getOutputStream().writeBadGateway();return false }
        val upstream = try {
            openUpstream(host, port, 0)
        } catch (error: IOException) {
            if (running.get()) {
                LogCompat.w("HttpProxyServer", "CONNECT $host:$port failed: ${error.message}")
                try { client.getOutputStream().writeBadGateway() } catch (_: IOException) {}
            }
            ticket.close();return false
        }
        var handedOff=false
        try {
            client.getOutputStream().write("HTTP/1.1 200 Connection Established\r\n\r\n".toByteArray())
            client.getOutputStream().flush()
            val a=client.channel ?: return false
            val b=upstream.channel ?: return false
            handedOff=io.submitReserved(ticket,a,b,{10_800_000L}) { _ -> closeTracked(upstream);closeTracked(client) }
            return handedOff
        } catch (_: IOException) { return false }
        finally { ticket.close();if(!handedOff)closeTracked(upstream) }
    }

    private fun resolveTarget(requestLine: String, hostHeader: String?): Pair<String, Int>? {
        val parts = requestLine.split(" ")
        if (parts.size < 2) return null
        val uri = parts[1]
        val absMatch = Regex("^https?://([^/:]+)(?::(\\d+))?").find(uri)
        if (absMatch != null) {
            return absMatch.groupValues[1] to (absMatch.groupValues[2].toIntOrNull() ?: 80)
        }
        // origin-form: rely on Host header ("host" or "host:port")
        if (hostHeader != null) {
            val hIdx = hostHeader.lastIndexOf(':')
            return if (hIdx > 0) {
                hostHeader.substring(0, hIdx) to (hostHeader.substring(hIdx + 1).toIntOrNull() ?: 80)
            } else {
                hostHeader to 80
            }
        }
        return null
    }

    private fun extractPath(uri: String): String {
        val schemeIdx = uri.indexOf("://")
        if (schemeIdx > 0) {
            val slash = uri.indexOf('/', schemeIdx + 3)
            return if (slash > 0) uri.substring(slash) else "/"
        }
        return if (uri.startsWith("/")) uri else "/$uri"
    }

    private fun copyResponseUntilEof(input: InputStream, output: OutputStream) {
        val buf = ByteArray(64 * 1024)
        while (true) {
            val n = try {
                input.read(buf)
            } catch (_: SocketTimeoutException) {
                return
            } catch (_: IOException) {
                return
            }
            if (n < 0) return
            output.write(buf, 0, n)
            output.flush()
        }
    }

    /** Reads a CRLF/LF-terminated line as Latin-1 (HTTP header bytes are ASCII-safe here). */
    private fun readLine(input: InputStream): String? {
        val sb = StringBuilder(80)
        while (true) {
            val b = try {
                input.read()
            } catch (_: SocketTimeoutException) {
                return if (sb.isEmpty()) null else sb.toString()
            } catch (_: IOException) {
                return if (sb.isEmpty()) null else sb.toString()
            }
            if (b < 0) return if (sb.isEmpty()) null else sb.toString()
            if (b == '\n'.code) {
                if (sb.isNotEmpty() && sb.last() == '\r') sb.setLength(sb.length - 1)
                return sb.toString()
            }
            sb.append(b.toChar())
            if (sb.length > 16 * 1024) return sb.toString() // header line cap
        }
    }

    // Shared write+flush for the fixed diagnostic responses (400 keeps its
    // body, 502 stays empty — wording unchanged).
    private fun OutputStream.writeRaw(text: String) {
        runCatching {
            write(text.toByteArray())
            flush()
        }
    }

    private fun OutputStream.writeBadRequest(reason: String) = writeRaw(
        "HTTP/1.1 400 Bad Request\r\n" +
            "Content-Type: text/plain\r\n" +
            "Connection: close\r\n\r\n" +
            "LinkHelm HTTP proxy: $reason\r\n"
    )

    private fun OutputStream.writeBadGateway() = writeRaw(
        "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
    )

    private fun tryClose(socket: Socket?) {
        runCatching { socket?.close() }
    }

    private companion object {
        val HTTP_METHODS = setOf("GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH")
        // v1.0.0 (review A03): hard cap on a buffered request body. Larger
        // uploads are refused up front (413-style bad request) instead of
        // letting a client-declared Content-Length drive the allocation.
        const val MAX_BODY_BYTES = 32 * 1024 * 1024
        val HOP_BY_HOP = setOf("te", "trailers", "upgrade", "via")
    }
}

/**
 * Log shim: on-device this forwards to android.util.Log; JVM unit tests inject
 * [jvmSink] so no android.jar stubbing is needed.
 */
internal object LogCompat {
    @Volatile
    var jvmSink: ((level: Char, tag: String, msg: String, error: Throwable?) -> Unit)? = null

    private fun emit(level: Char, tag: String, msg: String, error: Throwable?) {
        val sink = jvmSink
        if (sink != null) {
            sink(level, tag, msg, error)
        } else {
            when (level) {
                'D' -> android.util.Log.d(tag, msg, error)
                'W' -> android.util.Log.w(tag, msg, error)
                else -> android.util.Log.e(tag, msg, error)
            }
        }
    }

    fun d(tag: String, msg: String) = emit('D', tag, msg, null)

    fun w(tag: String, msg: String) = emit('W', tag, msg, null)

    fun e(tag: String, msg: String, error: Throwable? = null) = emit('E', tag, msg, error)
}

/*
 * Copyright (C) 2026 HYDRA
 *
 * This file is part of HYDRA, a fork of SlipNet.
 *
 * SlipNet is free software: you can redistribute it and/or modify it under
 * the terms of the GNU Affero General Public License as published by the
 * Free Software Foundation, either version 3 of the License, or (at your
 * option) any later version.
 *
 * SlipNet is distributed in the hope that it will be useful, but WITHOUT ANY
 * WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS
 * FOR A PARTICULAR PURPOSE. See the GNU Affero General Public License for
 * more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with SlipNet. If not, see <https://www.gnu.org/licenses/>.
 */

package net.hydra.tunnel.tunnel

import net.hydra.tunnel.util.AppLog as Log
import java.io.BufferedInputStream
import java.io.InputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

/**
 * VMess AEAD tunnel bridge.
 *
 * Same architecture as [VlessBridge] — a local SOCKS5 proxy that hev-socks5-tunnel
 * dials, then one outbound connection per flow:
 * ```
 * App -> hev-socks5-tunnel -> VmessBridge SOCKS5 (listenPort)
 *   -> [SniFragmentForwarder (listenPort+1)] -> server:port
 *     -> TLS (optional) -> [WebSocket upgrade] -> VMess AEAD header
 *       -> chunked AES-128-CFB body -> Internet
 * ```
 *
 * Unlike VLESS, VMess has real framing: every flow carries a sealed AEAD
 * header (auth id + GCM length + GCM payload) and then a chunked CFB body.
 * The framing and key schedule are in [VmessStream] / [VmessKdf].
 *
 * Transports: plain TCP (with or without TLS) and WebSocket (with or
 * without TLS). WebSocket wraps the whole VMess byte stream in WS binary
 * frames, exactly like the VLESS implementation.
 */
object VmessBridge {
    private const val TAG = "VmessBridge"
    private const val BUFFER_SIZE = 65536
    private const val TCP_CONNECT_TIMEOUT_MS = 30000
    private const val BIND_MAX_RETRIES = 10
    private const val BIND_RETRY_DELAY_MS = 200L
    private const val PROBE_TIMEOUT_MS = 8000

    var debugLogging = false
    private fun logd(msg: String) { if (debugLogging) Log.d(TAG, msg) }

    private var fragmentForwarder: SniFragmentForwarder? = null
    private var serverSocket: ServerSocket? = null
    private var acceptorThread: Thread? = null
    private val running = AtomicBoolean(false)
    private val connectionThreads = CopyOnWriteArrayList<Thread>()
    private val tunnelTxBytes = AtomicLong(0)
    private val tunnelRxBytes = AtomicLong(0)

    // ── Configuration (set by start(), read-only afterwards) ─────────
    private var serverHost: String = ""
    private var serverPort: Int = 443
    private var vmessUuid: String = ""
    private var vmessSecurity: String = "none"
    private var vmessTransport: String = "tcp"
    private var wsPath: String = "/"
    private var wsHostHeader: String = ""
    private var sni: String = ""
    private var fragmentEnabled: Boolean = false
    private var fragmentStrategy: String = "sni_split"
    private var fragmentDelayMs: Int = 100
    private var sniSpoofTtl: Int = 8
    private var fakeDecoyHost: String = ""
    private var tcpMaxSeg: Int = 0
    private var wsHeaderObfuscation: Boolean = false
    private var wsPaddingEnabled: Boolean = false
    private var chPaddingEnabled: Boolean = false
    private val random = SecureRandom()

    /**
     * @param vmessSecurity `"tls"`, `"none"` or `"reality"` (reality is
     *        rejected — see [VlessBridge.REALITY_UNSUPPORTED_MESSAGE]).
     * @param vmessTransport `"tcp"` (raw) or `"ws"` (WebSocket).
     */
    fun start(
        listenPort: Int,
        listenHost: String = "127.0.0.1",
        serverHost: String,
        serverPort: Int = 443,
        vmessUuid: String,
        vmessSecurity: String = "none",
        vmessTransport: String = "tcp",
        wsPath: String = "/",
        wsHostHeader: String = "",
        sni: String = "",
        fragmentEnabled: Boolean = false,
        fragmentStrategy: String = "sni_split",
        fragmentDelayMs: Int = 100,
        sniSpoofTtl: Int = 8,
        fakeDecoyHost: String = "",
        tcpMaxSeg: Int = 0,
        chPaddingEnabled: Boolean = false,
        wsHeaderObfuscation: Boolean = false,
        wsPaddingEnabled: Boolean = false
    ): Result<Unit> {
        Log.i(TAG, "========================================")
        Log.i(TAG, "Starting VMess Bridge")
        Log.i(TAG, "  Server: $serverHost:$serverPort")
        Log.i(TAG, "  UUID: ${vmessUuid.take(8)}...")
        Log.i(TAG, "  Security: $vmessSecurity")
        Log.i(TAG, "  Transport: $vmessTransport")
        if (vmessTransport == "ws") Log.i(TAG, "  WS path: $wsPath host=${wsHostHeader.ifBlank { serverHost }}")
        if (sni.isNotBlank()) Log.i(TAG, "  TLS SNI: $sni")
        Log.i(TAG, "  Listen: $listenHost:$listenPort")
        Log.i(TAG, "========================================")

        if (vmessUuid.isBlank()) return Result.failure(IllegalArgumentException("VMess UUID is required"))
        if (serverHost.isBlank()) return Result.failure(IllegalArgumentException("VMess server host is required"))
        try {
            VmessKdf.uuidBytes(vmessUuid)
        } catch (e: Exception) {
            return Result.failure(IllegalArgumentException("Invalid VMess UUID: $vmessUuid"))
        }
        if (vmessSecurity.equals("reality", ignoreCase = true)) {
            Log.e(TAG, VlessBridge.REALITY_UNSUPPORTED_MESSAGE)
            return Result.failure(UnsupportedOperationException(VlessBridge.REALITY_UNSUPPORTED_MESSAGE))
        }

        stop()

        this.serverHost = serverHost
        this.serverPort = serverPort
        this.vmessUuid = vmessUuid
        this.vmessSecurity = vmessSecurity.lowercase().ifBlank { "none" }
        this.vmessTransport = if (vmessTransport.lowercase() in setOf("ws", "websocket")) "ws" else "tcp"
        this.wsPath = wsPath.ifBlank { "/" }
        this.wsHostHeader = wsHostHeader
        this.sni = sni
        this.fragmentEnabled = fragmentEnabled
        this.fragmentStrategy = fragmentStrategy
        this.fragmentDelayMs = fragmentDelayMs
        this.sniSpoofTtl = sniSpoofTtl
        this.fakeDecoyHost = fakeDecoyHost
        this.tcpMaxSeg = tcpMaxSeg
        this.chPaddingEnabled = chPaddingEnabled
        this.wsHeaderObfuscation = wsHeaderObfuscation
        this.wsPaddingEnabled = wsPaddingEnabled

        return try {
            if (fragmentEnabled) {
                val fragmentPort = listenPort + 1
                fragmentForwarder = SniFragmentForwarder("vmess").apply {
                    this.connectIp = serverHost
                    this.connectPort = serverPort
                    this.fragmentStrategy = fragmentStrategy
                    this.fragmentDelayMs = fragmentDelayMs
                    this.chPaddingEnabled = chPaddingEnabled
                    this.lowTtl = sniSpoofTtl
                    this.fakeDecoyHost = fakeDecoyHost
                    this.tcpMaxSeg = tcpMaxSeg
                    this.debugLogging = debugLogging
                }
                val fragResult = fragmentForwarder!!.start(fragmentPort, "127.0.0.1")
                if (fragResult.isFailure) {
                    return Result.failure(
                        fragResult.exceptionOrNull() ?: Exception("Failed to start fragment forwarder")
                    )
                }
                Log.i(TAG, "Fragment forwarder started on port $fragmentPort")
            }

            val ss = bindServerSocket(listenHost, listenPort)
            serverSocket = ss
            running.set(true)

            acceptorThread = Thread({
                while (running.get() && !Thread.currentThread().isInterrupted) {
                    try {
                        val client = ss.accept()
                        val t = Thread({ handleSocks5Connection(client) }, "vmess-conn-${System.nanoTime()}")
                        t.isDaemon = true
                        connectionThreads.add(t)
                        t.start()
                    } catch (e: Exception) {
                        if (running.get()) Log.w(TAG, "Accept error: ${e.message}")
                    }
                }
            }, "vmess-acceptor")
            acceptorThread!!.isDaemon = true
            acceptorThread!!.start()

            Log.i(TAG, "VMess Bridge started on $listenHost:$listenPort")
            Result.success(Unit)
        } catch (e: Exception) {
            Log.e(TAG, "Failed to start VMess bridge: ${e.message}", e)
            stop()
            Result.failure(e)
        }
    }

    fun stop() {
        if (!running.getAndSet(false) && fragmentForwarder == null) return
        Log.i(TAG, "Stopping VMess Bridge")
        try { serverSocket?.close() } catch (_: Exception) {}
        acceptorThread?.interrupt()
        connectionThreads.forEach { it.interrupt() }
        connectionThreads.clear()
        fragmentForwarder?.stop()
        fragmentForwarder = null
        serverSocket = null
        acceptorThread = null
    }

    fun isRunning(): Boolean = running.get() && serverSocket?.isClosed == false
    fun isClientHealthy(): Boolean = isRunning()
    fun getTunnelTxBytes(): Long = tunnelTxBytes.get()
    fun getTunnelRxBytes(): Long = tunnelRxBytes.get()

    fun resetTrafficStats() {
        tunnelTxBytes.set(0)
        tunnelRxBytes.set(0)
    }

    /**
     * Structural probe: opens one outbound connection, does the TLS (if any)
     * and WebSocket upgrade (if any), then sends a sealed VMess header for a
     * throwaway destination and waits for the response header.
     *
     * Unlike [VlessBridge.probe] this *does* authenticate: VMess replies with
     * a 4-byte header that must echo a random byte we chose, so a wrong UUID
     * or wrong transport surfaces immediately instead of as "0 bytes".
     *
     * @return success when the server accepted the header.
     */
    fun probe(timeoutMs: Int = 10_000): Result<Unit> {
        if (!isRunning()) return Result.failure(IllegalStateException("VmessBridge not running"))
        var raw: Socket? = null
        var tunnel: Socket? = null
        return try {
            val sock = Socket()
            raw = sock
            sock.tcpNoDelay = true
            val target = if (fragmentEnabled) {
                InetSocketAddress("127.0.0.1", (serverSocket?.localPort ?: 0) + 1)
            } else {
                InetSocketAddress(serverHost, serverPort)
            }
            sock.connect(target, TCP_CONNECT_TIMEOUT_MS)
            sock.soTimeout = timeoutMs

            val streams = openTransport(sock)
            tunnel = if (streams.socket === sock) null else streams.socket

            val vmess = VmessStream(vmessUuid, streams.input, streams.output)
            // example.com:80 is the canonical probe target in v2ray's own docs
            // and is routable from virtually any server-side exit.
            val addr = VmessRequest.addressFor("example.com", 80)
            vmess.handshake(addr, ByteArray(0))
            vmess.readResponseHeader()
            Log.i(TAG, "VMess probe succeeded (header accepted)")
            Result.success(Unit)
        } catch (e: Exception) {
            Log.w(TAG, "VMess probe failed: ${e.javaClass.simpleName} ${e.message}")
            Result.failure(e)
        } finally {
            try { tunnel?.close() } catch (_: Exception) {}
            try { raw?.close() } catch (_: Exception) {}
        }
    }

    // ── Transport ────────────────────────────────────────────────────

    private class Transport(var socket: Socket, val input: InputStream, val output: OutputStream)

    /**
     * Apply TLS and/or the WebSocket upgrade on top of a connected socket and
     * return the resulting byte streams. Shared by the probe and the relay.
     */
    private fun openTransport(rawSocket: Socket): Transport {
        var socket: Socket = rawSocket
        var input: InputStream
        var output: OutputStream

        val useTls = vmessSecurity == "tls"
        if (useTls) {
            val serverName = sni.ifBlank { if (wsHostHeader.isNotBlank()) wsHostHeader else serverHost }
            val ctx = SSLContext.getInstance("TLS")
            ctx.init(null, trustAllManagers(), SecureRandom())
            val ssl = ctx.socketFactory.createSocket(socket, serverName, serverPort, true) as SSLSocket
            ssl.sslParameters = ssl.sslParameters.apply { serverNames = listOf(SNIHostName(serverName)) }
            ssl.startHandshake()
            logd("TLS handshake complete (${ssl.session.protocol})")
            socket = ssl
        }
        input = BufferedInputStream(socket.getInputStream())
        output = socket.getOutputStream()

        if (vmessTransport == "ws") {
            val key = newWsKey()
            output.write(buildWsUpgradeRequest(key).toByteArray(Charsets.US_ASCII))
            output.flush()
            val status = readLine(input)
            if (status == null || "101" !in status) {
                throw java.io.IOException("WebSocket upgrade failed: $status (check wsPath / Host)")
            }
            while (true) {
                val line = readLine(input) ?: break
                if (line.isEmpty()) break
            }
            // Wrap the raw (already TLS'd, if requested) stream in WS framing.
            val wsIn = WsInputStream(input)
            val wsOut = WsOutputStream(output)
            return Transport(socket, wsIn, wsOut)
        }

        return Transport(socket, input, output)
    }

    // ── SOCKS5 acceptor ──────────────────────────────────────────────

    private fun handleSocks5Connection(client: Socket) {
        try {
            client.tcpNoDelay = true
            val input = BufferedInputStream(client.getInputStream())
            val output = client.getOutputStream()

            val ver = input.read()
            if (ver != 0x05) { client.close(); return }
            val nMethods = input.read()
            if (nMethods < 0) { client.close(); return }
            readExactly(input, nMethods)
            output.write(byteArrayOf(0x05, 0x00))
            output.flush()

            val reqVer = input.read()
            val cmd = input.read()
            input.read() // rsv
            val atyp = input.read()
            if (reqVer != 0x05 || cmd != 0x01) {
                output.write(byteArrayOf(0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
                output.flush()
                client.close()
                return
            }

            val destHost: String
            when (atyp) {
                0x01 -> {
                    val a = readExactly(input, 4)
                    destHost = "${a[0].toInt() and 0xFF}.${a[1].toInt() and 0xFF}.${a[2].toInt() and 0xFF}.${a[3].toInt() and 0xFF}"
                }
                0x03 -> {
                    val len = input.read()
                    if (len < 0) { client.close(); return }
                    destHost = String(readExactly(input, len), Charsets.US_ASCII)
                }
                0x04 -> {
                    val a = readExactly(input, 16)
                    val sb = StringBuilder()
                    for (i in 0 until 16 step 2) {
                        if (i > 0) sb.append(':')
                        sb.append(String.format("%02x%02x", a[i], a[i + 1]))
                    }
                    destHost = sb.toString()
                }
                else -> { client.close(); return }
            }
            val portHi = input.read()
            val portLo = input.read()
            if (portHi < 0 || portLo < 0) { client.close(); return }
            val destPort = (portHi shl 8) or portLo

            output.write(byteArrayOf(0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
            output.flush()

            // Read the first payload (e.g. a TLS ClientHello) so it can be
            // bundled into the VMess header — servers often wait for client
            // data before replying.
            val first = ByteArray(BUFFER_SIZE)
            val firstLen = input.read(first)
            val initial = if (firstLen > 0) first.copyOf(firstLen) else ByteArray(0)

            relay(client, destHost, destPort, initial)
        } catch (e: Exception) {
            logd("SOCKS5 error: ${e.message}")
        } finally {
            try { client.close() } catch (_: Exception) {}
            connectionThreads.remove(Thread.currentThread())
        }
    }

    private fun relay(client: Socket, destHost: String, destPort: Int, initial: ByteArray) {
        val raw = Socket()
        try {
            val target = if (fragmentEnabled) {
                InetSocketAddress("127.0.0.1", (serverSocket?.localPort ?: 0) + 1)
            } else {
                InetSocketAddress(serverHost, serverPort)
            }
            raw.tcpNoDelay = true
            raw.connect(target, TCP_CONNECT_TIMEOUT_MS)

            val t = openTransport(raw)
            val vmess = VmessStream(vmessUuid, t.input, t.output)
            vmess.handshake(VmessRequest.addressFor(destHost, destPort), initial)
            vmess.readResponseHeader()

            // Only credit payload bytes once the server has accepted the flow.
            if (initial.isNotEmpty()) tunnelTxBytes.addAndGet(initial.size.toLong())
            Log.i(TAG, "VMess session established for $destHost:$destPort")

            val clientIn = client.getInputStream()
            val clientOut = client.getOutputStream()
            val pool = Executors.newFixedThreadPool(2)

            val up = pool.submit {
                try {
                    val buf = ByteArray(BUFFER_SIZE)
                    while (!Thread.currentThread().isInterrupted) {
                        val n = clientIn.read(buf)
                        if (n <= 0) break
                        vmess.write(buf, 0, n)
                        tunnelTxBytes.addAndGet(n.toLong())
                    }
                } catch (_: Exception) {}
            }
            val down = pool.submit {
                try {
                    val buf = ByteArray(BUFFER_SIZE)
                    while (!Thread.currentThread().isInterrupted) {
                        val n = vmess.read(buf, 0, buf.size)
                        if (n <= 0) break
                        clientOut.write(buf, 0, n)
                        clientOut.flush()
                        tunnelRxBytes.addAndGet(n.toLong())
                    }
                } catch (_: Exception) {}
            }
            try { up.get() } catch (_: Exception) {}
            try { down.get() } catch (_: Exception) {}
            pool.shutdownNow()
        } catch (e: Exception) {
            logd("VMess relay error for $destHost:$destPort: ${e.message}")
        } finally {
            try { raw.close() } catch (_: Exception) {}
        }
    }

    // ── WebSocket framing (RFC 6455), same shape as VlessBridge ───────

    /** Output stream that frames everything written into masked WS binary messages. */
    private class WsOutputStream(private val out: OutputStream) : OutputStream() {
        override fun write(b: Int) = write(byteArrayOf(b.toByte()), 0, 1)

        override fun write(b: ByteArray, off: Int, len: Int) {
            writeWsFrame(out, b, off, len, 0x02)
        }

        override fun flush() { out.flush() }
        override fun close() { out.close() }
    }

    /** Input stream that unwraps WS frames and skips control frames. */
    private class WsInputStream(private val input: InputStream) : InputStream() {
        private var buf: ByteArray = ByteArray(0)
        private var pos = 0

        override fun read(): Int {
            val one = ByteArray(1)
            return if (read(one, 0, 1) <= 0) -1 else one[0].toInt() and 0xFF
        }

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            while (pos >= buf.size) {
                val frame = readWsFrame(input) ?: return -1
                if (frame.isEmpty()) continue
                buf = frame
                pos = 0
            }
            val n = minOf(len, buf.size - pos)
            System.arraycopy(buf, pos, b, off, n)
            pos += n
            return n
        }
    }

    private fun writeWsFrame(out: OutputStream, payload: ByteArray, off: Int, len: Int, opcode: Int) {
        val header = java.io.ByteArrayOutputStream(14)
        header.write(0x80 or opcode)
        when {
            len <= 125 -> header.write(0x80 or len)
            len <= 65535 -> {
                header.write(0x80 or 126)
                header.write(len shr 8 and 0xFF)
                header.write(len and 0xFF)
            }
            else -> {
                header.write(0x80 or 127)
                for (i in 7 downTo 0) header.write((len.toLong() shr (i * 8) and 0xFF).toInt())
            }
        }
        val mask = ByteArray(4)
        SecureRandom().nextBytes(mask)
        header.write(mask)
        val masked = ByteArray(len)
        for (i in 0 until len) masked[i] = (payload[off + i].toInt() xor mask[i % 4].toInt()).toByte()
        out.write(header.toByteArray())
        out.write(masked)
        out.flush()
    }

    private fun readWsFrame(input: InputStream): ByteArray? {
        val b0 = input.read()
        if (b0 < 0) return null
        val b1 = input.read()
        if (b1 < 0) return null
        val opcode = b0 and 0x0F
        val masked = (b1 and 0x80) != 0
        var len = (b1 and 0x7F).toLong()
        if (len == 126L) {
            val hi = input.read(); val lo = input.read()
            if (hi < 0 || lo < 0) return null
            len = ((hi shl 8) or lo).toLong()
        } else if (len == 127L) {
            var v = 0L
            for (i in 0 until 8) {
                val b = input.read()
                if (b < 0) return null
                v = (v shl 8) or b.toLong()
            }
            len = v
        }
        var mask: ByteArray? = null
        if (masked) { mask = ByteArray(4); readExactly(input, mask) }
        if (len > 16L * 1024 * 1024) return null
        val payload = ByteArray(len.toInt())
        if (len > 0) {
            readExactly(input, payload)
            if (mask != null) for (i in payload.indices) payload[i] = (payload[i].toInt() xor mask[i % 4].toInt()).toByte()
        }
        return when (opcode) {
            0x01, 0x02, 0x00 -> payload
            0x08 -> null
            0x09, 0x0A -> ByteArray(0)
            else -> payload
        }
    }

    private val userAgents = listOf(
        "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.6261.64 Mobile Safari/537.36",
        "Mozilla/5.0 (Linux; Android 13; SM-S918B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.6167.101 Mobile Safari/537.36"
    )

    private fun buildWsUpgradeRequest(wsKey: String): String {
        val host = wsHostHeader.ifBlank { serverHost }
        if (!wsHeaderObfuscation) {
            return "GET $wsPath HTTP/1.1\r\n" +
                "Host: $host\r\n" +
                "Upgrade: websocket\r\n" +
                "Connection: Upgrade\r\n" +
                "Sec-WebSocket-Key: $wsKey\r\n" +
                "Sec-WebSocket-Version: 13\r\n\r\n"
        }
        val headers = mutableListOf(
            "Host: $host",
            "Upgrade: websocket",
            "Connection: Upgrade",
            "Sec-WebSocket-Key: $wsKey",
            "Sec-WebSocket-Version: 13",
            "User-Agent: ${userAgents[random.nextInt(userAgents.size)]}",
            "Accept-Language: en-US,en;q=0.9",
            "Accept-Encoding: gzip, deflate, br",
            "Cache-Control: no-cache",
            "Pragma: no-cache"
        )
        headers.shuffle(random)
        return "GET $wsPath HTTP/1.1\r\n" + headers.joinToString("\r\n") + "\r\n\r\n"
    }

    // ── Utility ──────────────────────────────────────────────────────

    private fun newWsKey(): String {
        val b = ByteArray(16)
        SecureRandom().nextBytes(b)
        return android.util.Base64.encodeToString(b, android.util.Base64.NO_WRAP)
    }

    private fun readExactly(input: InputStream, buf: ByteArray) {
        var off = 0
        while (off < buf.size) {
            val n = input.read(buf, off, buf.size - off)
            if (n <= 0) throw java.io.EOFException("Unexpected EOF")
            off += n
        }
    }

    private fun readLine(input: InputStream): String? {
        val sb = StringBuilder()
        while (true) {
            val b = input.read()
            if (b < 0) return if (sb.isEmpty()) null else sb.toString()
            if (b == '\n'.code) {
                val s = sb.toString()
                return if (s.endsWith('\r')) s.dropLast(1) else s
            }
            sb.append(b.toChar())
        }
    }

    private fun trustAllManagers(): Array<TrustManager> = arrayOf(object : X509TrustManager {
        override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {}
        override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {}
        override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
    })

    private fun bindServerSocket(host: String, port: Int): ServerSocket {
        for (attempt in 0 until BIND_MAX_RETRIES) {
            try {
                val ss = ServerSocket()
                ss.reuseAddress = true
                ss.bind(InetSocketAddress(host, port))
                return ss
            } catch (e: Exception) {
                if (attempt < BIND_MAX_RETRIES - 1) Thread.sleep(BIND_RETRY_DELAY_MS) else throw e
            }
        }
        throw IllegalStateException("Failed to bind after $BIND_MAX_RETRIES attempts")
    }
}

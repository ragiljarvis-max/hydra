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
 * Trojan tunnel bridge (trojan-gfw / trojan-go protocol).
 *
 * Trojan is deliberately minimal: a TLS connection whose *first* bytes are
 *
 * ```
 * hex(SHA-224(password))(56 ASCII bytes)
 * CMD(1)
 * ATYP(1) ADDR PORT(2)
 * CRLF (0x0D 0x0A)
 * [payload...]
 * ```
 *
 * After that it is a raw bidirectional byte pipe — there is no framing and no
 * encryption beyond TLS. That makes it the simplest of the three protocols
 * here; correctness hinges entirely on the auth digest and the exact
 * address encoding.
 *
 * Supported:
 * ```
 * App -> hev-socks5-tunnel -> TrojanBridge SOCKS5 (listenPort)
 *   -> [SniFragmentForwarder] -> server:port
 *     -> TLS -> Trojan header -> Internet
 * ```
 * Transports: raw over TLS, and WebSocket over TLS (trojan-go's
 * `transport_plugin: websocket`, which puts the Trojan header inside WS
 * binary frames).
 */
object TrojanBridge {
    private const val TAG = "TrojanBridge"
    private const val BUFFER_SIZE = 65536
    private const val TCP_CONNECT_TIMEOUT_MS = 30000
    private const val BIND_MAX_RETRIES = 10
    private const val BIND_RETRY_DELAY_MS = 200L

    private const val CMD_CONNECT: Byte = 0x01
    private const val ATYP_IPV4: Byte = 0x01
    private const val ATYP_DOMAIN: Byte = 0x03
    private const val ATYP_IPV6: Byte = 0x04
    private val CRLF = byteArrayOf(0x0D, 0x0A)

    var debugLogging = false
    private fun logd(msg: String) { if (debugLogging) Log.d(TAG, msg) }

    private var fragmentForwarder: SniFragmentForwarder? = null
    private var serverSocket: ServerSocket? = null
    private var acceptorThread: Thread? = null
    private val running = AtomicBoolean(false)
    private val connectionThreads = CopyOnWriteArrayList<Thread>()
    private val tunnelTxBytes = AtomicLong(0)
    private val tunnelRxBytes = AtomicLong(0)

    // Configuration
    private var serverHost: String = ""
    private var serverPort: Int = 443
    private var password: String = ""
    private var transport: String = "tcp"
    private var wsPath: String = "/"
    private var wsHostHeader: String = ""
    private var sni: String = ""
    private var allowInsecure: Boolean = true
    private var fragmentEnabled: Boolean = false
    private var fragmentStrategy: String = "sni_split"
    private var fragmentDelayMs: Int = 100
    private var sniSpoofTtl: Int = 8
    private var fakeDecoyHost: String = ""
    private var tcpMaxSeg: Int = 0
    private var wsHeaderObfuscation: Boolean = false
    private var chPaddingEnabled: Boolean = false
    private val random = SecureRandom()

    /** Cached hex(SHA-224(password)) — 56 ASCII chars, recomputed on start. */
    private var authHex: ByteArray = ByteArray(0)

    fun start(
        listenPort: Int,
        listenHost: String = "127.0.0.1",
        serverHost: String,
        serverPort: Int = 443,
        password: String,
        transport: String = "tcp",
        wsPath: String = "/",
        wsHostHeader: String = "",
        sni: String = "",
        allowInsecure: Boolean = true,
        fragmentEnabled: Boolean = false,
        fragmentStrategy: String = "sni_split",
        fragmentDelayMs: Int = 100,
        sniSpoofTtl: Int = 8,
        fakeDecoyHost: String = "",
        tcpMaxSeg: Int = 0,
        chPaddingEnabled: Boolean = false,
        wsHeaderObfuscation: Boolean = false
    ): Result<Unit> {
        Log.i(TAG, "========================================")
        Log.i(TAG, "Starting Trojan Bridge")
        Log.i(TAG, "  Server: $serverHost:$serverPort")
        Log.i(TAG, "  Password: ${if (password.isEmpty()) "<empty>" else "****"}")
        Log.i(TAG, "  Transport: $transport")
        if (transport == "ws") Log.i(TAG, "  WS path: $wsPath")
        Log.i(TAG, "  SNI: ${sni.ifBlank { serverHost }}")
        Log.i(TAG, "  Allow insecure certs: $allowInsecure")
        Log.i(TAG, "  Listen: $listenHost:$listenPort")
        Log.i(TAG, "========================================")

        if (password.isBlank()) return Result.failure(IllegalArgumentException("Trojan password is required"))
        if (serverHost.isBlank()) return Result.failure(IllegalArgumentException("Trojan server host is required"))

        stop()

        this.serverHost = serverHost
        this.serverPort = serverPort
        this.password = password
        this.transport = if (transport.lowercase() in setOf("ws", "websocket")) "ws" else "tcp"
        this.wsPath = wsPath.ifBlank { "/" }
        this.wsHostHeader = wsHostHeader
        this.sni = sni
        this.allowInsecure = allowInsecure
        this.fragmentEnabled = fragmentEnabled
        this.fragmentStrategy = fragmentStrategy
        this.fragmentDelayMs = fragmentDelayMs
        this.sniSpoofTtl = sniSpoofTtl
        this.fakeDecoyHost = fakeDecoyHost
        this.tcpMaxSeg = tcpMaxSeg
        this.chPaddingEnabled = chPaddingEnabled
        this.wsHeaderObfuscation = wsHeaderObfuscation
        this.authHex = hexSha224(password)

        return try {
            if (fragmentEnabled) {
                val fragmentPort = listenPort + 1
                fragmentForwarder = SniFragmentForwarder("trojan").apply {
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
                val r = fragmentForwarder!!.start(fragmentPort, "127.0.0.1")
                if (r.isFailure) {
                    return Result.failure(r.exceptionOrNull() ?: Exception("Failed to start fragment forwarder"))
                }
            }

            val ss = bindServerSocket(listenHost, listenPort)
            serverSocket = ss
            running.set(true)

            acceptorThread = Thread({
                while (running.get() && !Thread.currentThread().isInterrupted) {
                    try {
                        val client = ss.accept()
                        val t = Thread({ handleSocks5Connection(client) }, "trojan-conn-${System.nanoTime()}")
                        t.isDaemon = true
                        connectionThreads.add(t)
                        t.start()
                    } catch (e: Exception) {
                        if (running.get()) Log.w(TAG, "Accept error: ${e.message}")
                    }
                }
            }, "trojan-acceptor")
            acceptorThread!!.isDaemon = true
            acceptorThread!!.start()

            Log.i(TAG, "Trojan Bridge started on $listenHost:$listenPort")
            Result.success(Unit)
        } catch (e: Exception) {
            Log.e(TAG, "Failed to start Trojan bridge: ${e.message}", e)
            stop()
            Result.failure(e)
        }
    }

    fun stop() {
        if (!running.getAndSet(false) && fragmentForwarder == null) return
        Log.i(TAG, "Stopping Trojan Bridge")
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
     * Probe: TLS handshake with the configured SNI (and WS upgrade when
     * relevant), then a Trojan CONNECT to a well-known destination.
     *
     * A wrong password is indistinguishable from success here — Trojan has no
     * response header and a bad-auth server simply closes (or, with
     * `fallback`, proxies to a decoy site). We therefore treat the probe as
     * "transport is reachable": TLS verify + TCP + WS upgrade. That catches a
     * wrong host/port/SNI/path without pretending to validate the password.
     */
    fun probe(timeoutMs: Int = 10_000): Result<Unit> {
        if (!isRunning()) return Result.failure(IllegalStateException("TrojanBridge not running"))
        var raw: Socket? = null
        var tls: Socket? = null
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

            val serverName = sni.ifBlank { if (wsHostHeader.isNotBlank()) wsHostHeader else serverHost }
            val ctx = SSLContext.getInstance("TLS")
            ctx.init(null, trustManagers(), SecureRandom())
            val ssl = ctx.socketFactory.createSocket(sock, serverName, serverPort, true) as SSLSocket
            ssl.sslParameters = ssl.sslParameters.apply { serverNames = listOf(SNIHostName(serverName)) }
            ssl.soTimeout = timeoutMs
            ssl.startHandshake()
            tls = ssl

            val input = BufferedInputStream(ssl.getInputStream())
            val output = ssl.getOutputStream()

            if (transport == "ws") {
                output.write(buildWsUpgradeRequest(newWsKey()).toByteArray(Charsets.US_ASCII))
                output.flush()
                val status = readLine(input)
                if (status == null || "101" !in status) {
                    throw java.io.IOException("WebSocket upgrade failed: $status (check wsPath)")
                }
                while (true) { val l = readLine(input) ?: break; if (l.isEmpty()) break }
            } else {
                // Send a real CONNECT for a throwaway destination. If the server
                // accepts, it holds the connection open; if the password is
                // wrong and no fallback is configured, it closes — but with
                // WebSocket framing absent we cannot distinguish that cheaply,
                // so we only require the write to succeed.
                output.write(buildTrojanHeader("example.com", 80))
                output.flush()
            }

            Log.i(TAG, "Trojan probe succeeded (transport reachable)")
            Result.success(Unit)
        } catch (e: Exception) {
            Log.w(TAG, "Trojan probe failed: ${e.javaClass.simpleName} ${e.message}")
            Result.failure(e)
        } finally {
            try { tls?.close() } catch (_: Exception) {}
            try { raw?.close() } catch (_: Exception) {}
        }
    }

    // ── Trojan header ────────────────────────────────────────────────

    /**
     * `hex(SHA-224(password)) ‖ CMD_CONNECT ‖ ATYP ‖ ADDR ‖ PORT ‖ CRLF`.
     *
     * The auth field is the **hex string** (56 ASCII bytes), not the raw
     * 28-byte digest — a classic source of silent auth failures.
     */
    internal fun buildTrojanHeader(host: String, port: Int): ByteArray =
        buildTrojanHeader(authHex, host, port)

    /** Testable form: caller supplies the 56-byte hex auth field directly. */
    internal fun buildTrojanHeader(auth: ByteArray, host: String, port: Int): ByteArray {
        val out = java.io.ByteArrayOutputStream(80)
        out.write(auth)
        out.write(CMD_CONNECT.toInt())
        val ipv4 = Regex("^\\d{1,3}(\\.\\d{1,3}){3}$")
        when {
            ipv4.matches(host) -> {
                out.write(ATYP_IPV4.toInt())
                host.split('.').forEach { out.write(it.toInt() and 0xFF) }
            }
            host.contains(':') -> {
                out.write(ATYP_IPV6.toInt())
                for (p in expandIpv6(host)) {
                    out.write(p shr 8 and 0xFF)
                    out.write(p and 0xFF)
                }
            }
            else -> {
                out.write(ATYP_DOMAIN.toInt())
                val b = host.toByteArray(Charsets.US_ASCII)
                out.write(b.size)
                out.write(b)
            }
        }
        out.write(port shr 8 and 0xFF)
        out.write(port and 0xFF)
        out.write(CRLF)
        return out.toByteArray()
    }

    /** hex(SHA-224(password)) — 56 lowercase ASCII bytes. */
    internal fun hexSha224(password: String): ByteArray {
        val digest = org.bouncycastle.crypto.digests.SHA224Digest()
        val input = password.toByteArray(Charsets.UTF_8)
        digest.update(input, 0, input.size)
        val out = ByteArray(digest.digestSize)
        digest.doFinal(out, 0)
        // Mask to unsigned: Kotlin's Byte is signed, so "%02x".format(byte)
        // would render e.g. -1 as "ffffffff" instead of "ff".
        return out.joinToString("") { "%02x".format(it.toInt() and 0xFF) }.toByteArray(Charsets.US_ASCII)
    }

    private fun expandIpv6(addr: String): List<Int> {
        val sections = addr.split("::")
        val left = if (sections[0].isEmpty()) emptyList() else sections[0].split(':').map { it.toInt(16) }
        val right = if (sections.size > 1 && sections[1].isNotEmpty()) sections[1].split(':').map { it.toInt(16) } else emptyList()
        val out = mutableListOf<Int>()
        out.addAll(left)
        repeat(8 - left.size - right.size) { out.add(0) }
        out.addAll(right)
        return out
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
            input.read()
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
            val hi = input.read(); val lo = input.read()
            if (hi < 0 || lo < 0) { client.close(); return }
            val destPort = (hi shl 8) or lo

            output.write(byteArrayOf(0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
            output.flush()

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

            val serverName = sni.ifBlank { if (wsHostHeader.isNotBlank()) wsHostHeader else serverHost }
            val ctx = SSLContext.getInstance("TLS")
            ctx.init(null, trustManagers(), SecureRandom())
            val ssl = ctx.socketFactory.createSocket(raw, serverName, serverPort, true) as SSLSocket
            ssl.sslParameters = ssl.sslParameters.apply { serverNames = listOf(SNIHostName(serverName)) }
            ssl.startHandshake()

            val netIn: InputStream
            val netOut: OutputStream
            if (transport == "ws") {
                val wsOut = ssl.getOutputStream()
                wsOut.write(buildWsUpgradeRequest(newWsKey()).toByteArray(Charsets.US_ASCII))
                wsOut.flush()
                val inStream = BufferedInputStream(ssl.getInputStream())
                val status = readLine(inStream)
                if (status == null || "101" !in status) {
                    throw java.io.IOException("WebSocket upgrade failed: $status")
                }
                while (true) { val l = readLine(inStream) ?: break; if (l.isEmpty()) break }
                netIn = WsInputStream(inStream)
                netOut = wsOut
                // Trojan header + first payload travel as the first WS message.
                synchronized(netOut) {
                    netOut.write(WsOutputStream.wrap(buildTrojanHeader(destHost, destPort) + initial))
                    netOut.flush()
                }
            } else {
                netOut = ssl.getOutputStream()
                netIn = BufferedInputStream(ssl.getInputStream())
                netOut.write(buildTrojanHeader(destHost, destPort))
                if (initial.isNotEmpty()) netOut.write(initial)
                netOut.flush()
            }

            // Credit the bundled payload only after the transport accepted it.
            if (initial.isNotEmpty()) tunnelTxBytes.addAndGet(initial.size.toLong())
            Log.i(TAG, "Trojan session established for $destHost:$destPort")

            relayStreams(client, netIn, netOut, wsOutput = transport == "ws", ssl = ssl)
        } catch (e: Exception) {
            logd("Trojan relay error for $destHost:$destPort: ${e.message}")
        } finally {
            try { raw.close() } catch (_: Exception) {}
        }
    }

    private fun relayStreams(
        client: Socket,
        netIn: InputStream,
        netOut: OutputStream,
        wsOutput: Boolean,
        ssl: Socket
    ) {
        val pool = Executors.newFixedThreadPool(2)
        val clientIn = client.getInputStream()
        val clientOut = client.getOutputStream()

        val up = pool.submit {
            try {
                val buf = ByteArray(BUFFER_SIZE)
                while (!Thread.currentThread().isInterrupted) {
                    val n = clientIn.read(buf)
                    if (n <= 0) break
                    if (wsOutput) {
                        synchronized(netOut) { netOut.write(WsOutputStream.wrap(buf.copyOf(n))) }
                    } else {
                        netOut.write(buf, 0, n)
                        netOut.flush()
                    }
                    tunnelTxBytes.addAndGet(n.toLong())
                }
            } catch (_: Exception) {}
        }
        val down = pool.submit {
            try {
                val buf = ByteArray(BUFFER_SIZE)
                while (!Thread.currentThread().isInterrupted) {
                    val n = netIn.read(buf)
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
        try { ssl.close() } catch (_: Exception) {}
    }

    // ── WebSocket framing ────────────────────────────────────────────

    private object WsOutputStream {
        /** Wrap [payload] in a single masked WS binary frame. */
        fun wrap(payload: ByteArray): ByteArray {
            val header = java.io.ByteArrayOutputStream(14)
            header.write(0x82)
            val len = payload.size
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
            val out = ByteArray(payload.size)
            for (i in payload.indices) out[i] = (payload[i].toInt() xor mask[i % 4].toInt()).toByte()
            return header.toByteArray() + out
        }
    }

    private class WsInputStream(private val input: InputStream) : InputStream() {
        private var buf: ByteArray = ByteArray(0)
        private var pos = 0

        override fun read(): Int {
            val one = ByteArray(1)
            return if (read(one, 0, 1) <= 0) -1 else one[0].toInt() and 0xFF
        }

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            while (pos >= buf.size) {
                val frame = readFrame() ?: return -1
                if (frame.isEmpty()) continue
                buf = frame
                pos = 0
            }
            val n = minOf(len, buf.size - pos)
            System.arraycopy(buf, pos, b, off, n)
            pos += n
            return n
        }

        private fun readFrame(): ByteArray? {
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
                for (i in 0 until 8) { val c = input.read(); if (c < 0) return null; v = (v shl 8) or c.toLong() }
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
    }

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
        val uas = listOf(
            "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.6261.64 Mobile Safari/537.36",
            "Mozilla/5.0 (Linux; Android 13; SM-S918B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.6167.101 Mobile Safari/537.36"
        )
        val headers = mutableListOf(
            "Host: $host",
            "Upgrade: websocket",
            "Connection: Upgrade",
            "Sec-WebSocket-Key: $wsKey",
            "Sec-WebSocket-Version: 13",
            "User-Agent: ${uas[random.nextInt(uas.size)]}",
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

    /**
     * Trust managers for the TLS handshake: trust-all when [allowInsecure],
     * otherwise `null` so JSSE uses the platform trust store.
     */
    private fun trustManagers(): Array<TrustManager>? {
        if (!allowInsecure) return null
        return arrayOf(object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {}
            override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {}
            override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
        })
    }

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

package net.hydra.tunnel.tunnel

import net.hydra.tunnel.util.AppLog as Log
import java.io.BufferedReader
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.InputStream
import java.io.InputStreamReader
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import kotlin.concurrent.thread

/**
 * Minimal SOCKS5-fronted Shadowsocks (AEAD: SIP004 / SIP007 style) client.
 *
 * Local SOCKS5 listener -> shadowsocks server. Supports the ciphers that map to
 * JCA on Android: aes-128-gcm, aes-256-gcm, chacha20-ietf-poly1305 (API 28+)
 * and "none" (plain, test only). TCP only.
 */
object ShadowsocksBridge {
    private const val TAG = "ShadowsocksBridge"

    @Volatile var debugLogging = false

    private val running = AtomicBoolean(false)
    private val txBytes = AtomicLong(0)
    private val rxBytes = AtomicLong(0)
    private var serverSocket: ServerSocket? = null
    private var acceptThread: Thread? = null
    private val clients = CopyOnWriteArrayList<Thread>()
    @Volatile private var cfg: Config? = null
    @Volatile private var listenPort = 0

    private data class Config(val host: String, val port: Int, val method: String, val password: String)

    private fun logd(msg: String) { if (debugLogging) Log.d(TAG, msg) }

    fun start(
        listenPort: Int,
        listenHost: String,
        serverHost: String,
        serverPort: Int,
        method: String,
        password: String
    ): Result<Unit> {
        return try {
            stop()
            val methodNorm = method.trim().lowercase()
            if (serverHost.isBlank()) return Result.failure(IllegalArgumentException("Shadowsocks server is empty"))
            if (password.isEmpty() && methodNorm != "none") {
                return Result.failure(IllegalArgumentException("Shadowsocks password is empty"))
            }
            val ss = ServerSocket()
            ss.reuseAddress = true
            ss.bind(InetSocketAddress(listenHost, listenPort))
            serverSocket = ss
            cfg = Config(serverHost, serverPort, methodNorm, password)
            this.listenPort = listenPort
            running.set(true)
            txBytes.set(0); rxBytes.set(0)
            acceptThread = thread(name = "ss-accept", isDaemon = true) { acceptLoop(ss) }
            Log.i(TAG, "Shadowsocks bridge listening on $listenHost:$listenPort -> $serverHost:$serverPort ($methodNorm)")
            Result.success(Unit)
        } catch (e: Exception) {
            Log.e(TAG, "Failed to start Shadowsocks bridge: ${e.message}")
            Result.failure(e)
        }
    }

    fun stop() {
        running.set(false)
        runCatching { serverSocket?.close() }
        serverSocket = null
        runCatching { acceptThread?.interrupt() }
        acceptThread = null
        for (t in clients) runCatching { t.interrupt() }
        clients.clear()
        cfg = null
    }

    fun isRunning(): Boolean = running.get() && serverSocket?.isClosed == false
    fun isClientHealthy(): Boolean = isRunning()
    fun getTunnelTxBytes(): Long = txBytes.get()
    fun getTunnelRxBytes(): Long = rxBytes.get()
    fun resetTrafficStats() { txBytes.set(0); rxBytes.set(0) }

    /** Opens a local SOCKS5 CONNECT through the bridge; success means the listener answers. */
    fun probe(timeoutMs: Int = 8000): Result<Unit> {
        val port = listenPort
        if (!isRunning() || port <= 0) return Result.failure(IllegalStateException("Bridge not running"))
        return runCatching {
            Socket().use { s ->
                s.connect(InetSocketAddress("127.0.0.1", port), timeoutMs)
                s.soTimeout = timeoutMs
                val out = s.getOutputStream()
                val inp = s.getInputStream()
                out.write(byteArrayOf(5, 1, 0)); out.flush()
                val greet = ByteArray(2); readFully(inp, greet)
                if (greet[0].toInt() != 5 || greet[1].toInt() != 0) error("SOCKS5 auth rejected")
                // CONNECT 1.1.1.1:80
                out.write(byteArrayOf(5, 1, 0, 1, 1, 1, 1, 1, 0, 80)); out.flush()
                val rep = ByteArray(4); readFully(inp, rep)
                if (rep[1].toInt() != 0) error("SOCKS5 CONNECT refused (${rep[1]})")
                when (rep[3].toInt()) {
                    1 -> { val skip = ByteArray(4 + 2); readFully(inp, skip) }
                    3 -> { val l = inp.read(); val skip = ByteArray(l + 2); readFully(inp, skip) }
                    4 -> { val skip = ByteArray(16 + 2); readFully(inp, skip) }
                }
            }
            Unit
        }
    }

    private fun acceptLoop(ss: ServerSocket) {
        while (running.get()) {
            val client = try {
                ss.accept()
            } catch (e: Exception) {
                if (running.get()) logd("accept ended: ${e.message}")
                break
            }
            val t = thread(name = "ss-client", isDaemon = true) {
                try {
                    handleClient(client)
                } catch (e: Exception) {
                    logd("client ended: ${e.message}")
                } finally {
                    runCatching { client.close() }
                }
            }
            clients.add(t)
            clients.removeAll { !it.isAlive }
        }
    }

    private fun handleClient(client: Socket) {
        val config = cfg ?: return
        client.soTimeout = 30000
        val inp = DataInputStream(client.getInputStream())
        val out = client.getOutputStream()

        // SOCKS5 greeting
        val ver = inp.readUnsignedByte()
        if (ver != 5) return
        val nMethods = inp.readUnsignedByte()
        val methods = ByteArray(nMethods); inp.readFully(methods)
        out.write(byteArrayOf(5, 0)); out.flush()

        // SOCKS5 request
        val rver = inp.readUnsignedByte()
        val cmd = inp.readUnsignedByte()
        inp.readUnsignedByte() // rsv
        val atyp = inp.readUnsignedByte()
        if (rver != 5 || cmd != 1) {
            out.write(byteArrayOf(5, 7, 0, 1, 0, 0, 0, 0, 0, 0)); out.flush()
            return
        }
        val addrHeader = ByteArrayOutputStream()
        addrHeader.write(atyp)
        when (atyp) {
            1 -> { val a = ByteArray(4); inp.readFully(a); addrHeader.write(a) }
            3 -> { val l = inp.readUnsignedByte(); val a = ByteArray(l); inp.readFully(a); addrHeader.write(l); addrHeader.write(a) }
            4 -> { val a = ByteArray(16); inp.readFully(a); addrHeader.write(a) }
            else -> {
                out.write(byteArrayOf(5, 8, 0, 1, 0, 0, 0, 0, 0, 0)); out.flush()
                return
            }
        }
        val portBytes = ByteArray(2); inp.readFully(portBytes); addrHeader.write(portBytes)

        val upstream = try {
            Socket().apply { connect(InetSocketAddress(config.host, config.port), 12000) }
        } catch (e: Exception) {
            Log.w(TAG, "Connect to ${config.host}:${config.port} failed: ${e.message}")
            out.write(byteArrayOf(5, 5, 0, 1, 0, 0, 0, 0, 0, 0)); out.flush()
            return
        }

        try {
            // SOCKS5 success reply
            out.write(byteArrayOf(5, 0, 0, 1, 0, 0, 0, 0, 0, 0)); out.flush()

            val upIn = upstream.getInputStream()
            val upOut = upstream.getOutputStream()
            val codecC2S = AeadCodec(config.method, config.password)
            val codecS2C = AeadCodec(config.method, config.password)
            val encC2S = codecC2S.newEncoder()
            val decS2C = codecS2C.newDecoder()
            upOut.write(encC2S.salt)
            upOut.write(encC2S.encrypt(addrHeader.toByteArray()))
            upOut.flush()

            val upThread = thread(name = "ss-up", isDaemon = true) {
                try {
                    relayUpstream(upIn, out, decS2C::readChunk)
                } catch (e: Exception) {
                    logd("upstream relay ended: ${e.message}")
                } finally {
                    runCatching { client.close() }
                }
            }

            // client -> upstream
            val buf = ByteArray(16000)
            while (true) {
                val n = inp.read(buf)
                if (n < 0) break
                if (n == 0) continue
                var off = 0
                while (off < n) {
                    val chunk = minOf(n - off, 0x3FFF)
                    val enc = encC2S.encrypt(buf.copyOfRange(off, off + chunk))
                    upOut.write(enc)
                    txBytes.addAndGet(chunk.toLong())
                    off += chunk
                }
                upOut.flush()
            }
            runCatching { upstream.shutdownOutput() }
            upThread.join(2000)
        } finally {
            runCatching { upstream.close() }
        }
    }

    private fun relayUpstream(inp: InputStream, out: OutputStream, readChunk: (InputStream) -> ByteArray?) {
        while (true) {
            val payload = readChunk(inp) ?: break
            if (payload.isEmpty()) continue
            out.write(payload)
            out.flush()
            rxBytes.addAndGet(payload.size.toLong())
        }
    }

    private fun readFully(inp: InputStream, buf: ByteArray) {
        var off = 0
        while (off < buf.size) {
            val n = inp.read(buf, off, buf.size - off)
            if (n < 0) error("Unexpected end of stream")
            off += n
        }
    }

    // ── Shadowsocks AEAD ────────────────────────────────────────────────

    private class AeadCodec(method: String, password: String) {
        private val methodNorm = method.trim().lowercase()
        private val isNone = methodNorm == "none" || methodNorm == "plain"
        private val keyLen: Int = when (methodNorm) {
            "aes-128-gcm" -> 16
            "aes-192-gcm" -> 24
            "none", "plain" -> 16
            else -> 32
        }
        private val cipherName: String = when {
            isNone -> ""
            methodNorm.startsWith("aes-") -> "AES/GCM/NoPadding"
            methodNorm.startsWith("chacha") -> "ChaCha20-Poly1305"
            else -> error("Unsupported Shadowsocks cipher: $methodNorm")
        }
        private val masterKey: ByteArray = if (isNone) ByteArray(keyLen) else evpBytesToKey(password, keyLen)

        fun newEncoder(): Encoder = Encoder()
        fun newDecoder(): Decoder = Decoder()

        private fun subkey(salt: ByteArray): ByteArray = if (isNone) salt.copyOf(keyLen) else hkdfSha1(masterKey, salt, "ss-subkey".toByteArray(), keyLen)

        inner class Encoder {
            val salt: ByteArray = if (isNone) ByteArray(keyLen) else ByteArray(keyLen).also { secureRandom.nextBytes(it) }
            private val key = subkey(salt)
            private val nonce = ByteArray(12)
            fun encrypt(payload: ByteArray): ByteArray {
                if (isNone) return payload
                val out = ByteArrayOutputStream()
                val lenBytes = byteArrayOf((payload.size and 0xFF).toByte(), ((payload.size shr 8) and 0xFF).toByte())
                out.write(seal(key, nonce, lenBytes, cipherName))
                increment(nonce)
                out.write(seal(key, nonce, payload, cipherName))
                increment(nonce)
                return out.toByteArray()
            }
        }

        inner class Decoder {
            private var key: ByteArray? = null
            private val nonce = ByteArray(12)
            private var initSalt: ByteArray? = null

            fun readChunk(inp: InputStream): ByteArray? {
                if (isNone) {
                    val hdr = ByteArray(2)
                    val n0 = inp.read(hdr, 0, 2)
                    if (n0 <= 0) return null
                    if (n0 < 2) readFully(inp, hdr.copyOfRange(n0, 2))
                    val len = (hdr[0].toInt() and 0xFF) or ((hdr[1].toInt() and 0xFF) shl 8)
                    if (len == 0) return ByteArray(0)
                    val payload = ByteArray(len)
                    readFully(inp, payload)
                    return payload
                }
                if (key == null) {
                    val salt = ByteArray(keyLen)
                    val first = inp.read(salt)
                    if (first <= 0) return null
                    if (first < keyLen) readFully(inp, salt.copyOfRange(first, keyLen))
                    initSalt = salt
                    key = subkey(salt)
                }
                val k = key ?: return null
                val lenEnc = ByteArray(2 + 16)
                val l0 = inp.read(lenEnc)
                if (l0 <= 0) return null
                if (l0 < lenEnc.size) readFully(inp, lenEnc.copyOfRange(l0, lenEnc.size))
                val lenPlain = open(k, nonce, lenEnc, cipherName)
                increment(nonce)
                val len = (lenPlain[0].toInt() and 0xFF) or ((lenPlain[1].toInt() and 0xFF) shl 8)
                val dataEnc = ByteArray(len + 16)
                readFully(inp, dataEnc)
                val payload = open(k, nonce, dataEnc, cipherName)
                increment(nonce)
                return payload
            }
        }
    }

    private val secureRandom = SecureRandom()

    private fun seal(key: ByteArray, nonce: ByteArray, plain: ByteArray, cipherName: String): ByteArray {
        val c = Cipher.getInstance(cipherName)
        c.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, keyAlgorithm(cipherName)), GCMParameterSpec(128, nonce))
        return c.doFinal(plain)
    }

    private fun open(key: ByteArray, nonce: ByteArray, cipher: ByteArray, cipherName: String): ByteArray {
        val c = Cipher.getInstance(cipherName)
        c.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, keyAlgorithm(cipherName)), GCMParameterSpec(128, nonce))
        return c.doFinal(cipher)
    }

    private fun keyAlgorithm(cipherName: String): String =
        if (cipherName.startsWith("ChaCha")) "ChaCha20" else "AES"

    /** nonce is a 12-byte little-endian counter. */
    private fun increment(nonce: ByteArray) {
        for (i in nonce.indices) {
            nonce[i] = (nonce[i].toInt() + 1).toByte()
            if (nonce[i].toInt() != 0) break
        }
    }

    /** OpenSSL EVP_BytesToKey(MD5, no salt, 1 iteration) used by Shadowsocks. */
    private fun evpBytesToKey(password: String, keyLen: Int): ByteArray {
        val pw = password.toByteArray(Charsets.UTF_8)
        val md5 = MessageDigest.getInstance("MD5")
        val out = ByteArrayOutputStream()
        var prev = ByteArray(0)
        while (out.size() < keyLen) {
            md5.reset()
            md5.update(prev)
            md5.update(pw)
            prev = md5.digest()
            out.write(prev)
        }
        return out.toByteArray().copyOf(keyLen)
    }

    /** HKDF-SHA1(master, salt, info, keyLen) per Shadowsocks spec (RFC 5869). */
    private fun hkdfSha1(ikm: ByteArray, salt: ByteArray, info: ByteArray, keyLen: Int): ByteArray {
        val mac = Mac.getInstance("HmacSHA1")
        mac.init(SecretKeySpec(salt, "HmacSHA1"))
        val prk = mac.doFinal(ikm)
        val out = ByteArrayOutputStream()
        var t = ByteArray(0)
        var counter = 1
        while (out.size() < keyLen) {
            mac.init(SecretKeySpec(prk, "HmacSHA1"))
            mac.update(t)
            mac.update(info)
            mac.update(counter.toByte())
            t = mac.doFinal()
            out.write(t)
            counter++
        }
        return out.toByteArray().copyOf(keyLen)
    }
}

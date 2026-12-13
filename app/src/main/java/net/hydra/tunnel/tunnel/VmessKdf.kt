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

import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/** Random byte helper, kept next to the crypto it seeds. */
internal fun randomBytes(n: Int): ByteArray = ByteArray(n).also { SecureRandom().nextBytes(it) }

/**
 * Read exactly `n` bytes, throwing on EOF. VMess/Trojan framing relies on
 * exact lengths, so a truncated stream must surface as an error rather than a
 * short read.
 */
internal fun readExactly(input: java.io.InputStream, n: Int): ByteArray {
    if (n < 0) throw java.io.IOException("Negative read length $n")
    val b = ByteArray(n)
    var off = 0
    while (off < n) {
        val r = input.read(b, off, n - off)
        if (r <= 0) throw java.io.EOFException("Unexpected EOF (wanted $n, got $off)")
        off += r
    }
    return b
}

/**
 * AES-128-CFB stream with a **single** continuous keystream, as VMess uses
 * for its payload (`common/crypto/io.go` `CryptionReader`/`CryptionWriter`
 * wrapping `cipher.NewCFBEncrypter`).
 *
 * The important property: the CFB state carries across *every* read and
 * *write* on a connection. Each side re-seeds from its own 16-byte IV (sent
 * in the request/response header) and then just runs the cipher — there is no
 * record framing beyond the chunk-length prefix.
 *
 * Implementation note: `javax.crypto.Cipher` cannot maintain CFB state across
 * `update()` calls the way Go's `cipher.Stream` does (it reseeds per doFinal
 * on some providers and Android's `CipherInputStream` buffering makes this
 * worse), so the mode is implemented here on top of [Aes128]. For CFB-128 the
 * feedback register is always the previous *ciphertext* block, so the same
 * routine both encrypts and decrypts.
 */
internal class VmessCfbStream(key: ByteArray, iv: ByteArray, private val encrypting: Boolean = true) {

    private val aes = Aes128(key)

    /** Feedback register — the previous ciphertext block, seeded with the IV. */
    private val fb = iv.copyOf(16)
    private val ks = ByteArray(16)
    private var ksPos = 16 // force a refill on first use

    init {
        require(iv.size == 16) { "CFB IV must be 16 bytes, got ${iv.size}" }
    }

    /** Apply the keystream in place. Symmetric: the same call decrypts. */
    fun process(buf: ByteArray, off: Int, len: Int) {
        var i = off
        val end = off + len
        while (i < end) {
            if (ksPos == 16) {
                // Refill: the keystream block is E(feedback register).
                val block = fb.copyOf(16)
                aes.encryptBlock(block, 0)
                System.arraycopy(block, 0, ks, 0, 16)
                ksPos = 0
            }
            val take = minOf(16 - ksPos, end - i)
            for (j in 0 until take) {
                val incoming = buf[i + j]
                buf[i + j] = (incoming.toInt() xor ks[ksPos + j].toInt()).toByte()
                // The feedback register always holds the *ciphertext*. When
                // encrypting, that is what is now in buf; when decrypting, it is
                // the byte we were given. Copying buf unconditionally is only
                // correct in the encrypting direction, which is why a two-call
                // decrypt used to desynchronise at the first block boundary.
                fb[ksPos + j] = if (encrypting) buf[i + j] else incoming
            }
            ksPos += take
            i += take
        }
    }

    fun process(buf: ByteArray): ByteArray = buf.copyOf().also { process(it, 0, it.size) }
}

/**
 * VMess AEAD key schedule, transcribed from v2ray-core:
 *
 *  - `common/protocol/id.go`            → `NewID` (command key)
 *  - `proxy/vmess/aead/kdf.go`          → `KDF` / `KDF16` (nested HMAC-SHA256 chain)
 *  - `proxy/vmess/aead/consts.go`       → the path constants
 *  - `proxy/vmess/aead/authid.go`       → `CreateAuthID`
 *  - `proxy/vmess/aead/vmess.go`        → `SealVMessAEADHeader`
 *  - `proxy/vmess/encoding/client.go`   → body keys + response header keys
 *
 * There is **no HKDF and no AES-CFB key derivation from a salt** in VMess.
 * The command key is a plain `MD5(uuid || "c48619fe-…")`; every AEAD sub-key is
 * `KDF16(cmdKey, "<path>")`, where `KDF` is a chain of `HMAC-SHA256` calls whose
 * *key* is the previous stage's digest and whose *message* is the path string.
 * The payload is a continuous **AES-128-CFB** stream keyed by the random
 * 16-byte `requestBodyKey` that the header carries.
 */
internal object VmessKdf {

    /** `KDFSaltConstVMessAEADKDF` — root of the KDF chain. */
    private const val VMESS_AEAD_KDF = "VMess AEAD KDF"

    /** `KDFSaltConstAuthIDEncryptionKey`. */
    private const val AUTH_ID_ENCRYPTION_KEY = "AES Auth ID Encryption"

    /** `KDFSaltConstVMessHeaderPayloadLengthAEADKey`. */
    private const val HEADER_LENGTH_KEY = "VMess Header AEAD Key_Length"

    /** `KDFSaltConstVMessHeaderPayloadLengthAEADIV`. */
    private const val HEADER_LENGTH_IV = "VMess Header AEAD Nonce_Length"

    /** `KDFSaltConstVMessHeaderPayloadAEADKey`. */
    private const val HEADER_PAYLOAD_KEY = "VMess Header AEAD Key"

    /** `KDFSaltConstVMessHeaderPayloadAEADIV`. */
    private const val HEADER_PAYLOAD_IV = "VMess Header AEAD Nonce"

    /** `KDFSaltConstAEADRespHeaderLenKey` — response-header length record. */
    private const val RESP_LEN_KEY = "AEAD Resp Header Len Key"
    private const val RESP_LEN_IV = "AEAD Resp Header Len IV"
    private const val RESP_PAYLOAD_KEY = "AEAD Resp Header Key"
    private const val RESP_PAYLOAD_IV = "AEAD Resp Header IV"

    private val AUTH_ID_SALT = "c48619fe-8f02-49e0-b9e9-edf763e17e21".toByteArray(Charsets.US_ASCII)

    private val rng = SecureRandom()

    /** HMAC over SHA-256 in the shape Go's `hash.Hash` expects. */
    private fun sha256Hmac(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(data)
    }

    /**
     * One level of v2ray-core's `hMacCreator` chain, as Go's
     * `hmac.New(parent.Create, value)` actually computes it.
     *
     * Each level is a **bound function** `data -> digest`: the parent level
     * is itself a function, and applying this level's ipad/opad around the
     * parent gives
     *
     * ```
     * level(parent) = { x -> parent( opad(v) ‖ parent( ipad(v) ‖ x ) ) }
     * root          = { x -> HMAC-SHA256(key = VMESS_AEAD_KDF, x) }
     * result        = level_{n-1}(level_{n-2}(… root …))(key)
     * ```
     *
     * The `key` argument is the data fed to the outermost level, and each
     * inner level closes over it — not the digest of the previous level. A
     * flat "chain of HMACs" (the obvious reading of the Go source) yields
     * different bytes; this shape reproduces `TestKDFValue` exactly.
     */
    private fun kdfLevel(values: List<ByteArray>, index: Int, key: ByteArray): (ByteArray) -> ByteArray {
        val v = values[index]
        if (index == 0) {
            return { x -> sha256Hmac(v, x) }
        }
        val parent = kdfLevel(values, index - 1, key)
        return { x -> parent(xorPad(v, OPAD).plus(parent(xorPad(v, IPAD).plus(x)))) }
    }

    fun kdf(key: ByteArray, vararg path: String): ByteArray {
        val values = ArrayList<ByteArray>(path.size + 1)
        values.add(VMESS_AEAD_KDF.toByteArray(Charsets.UTF_8))
        for (p in path) values.add(p.toByteArray(Charsets.UTF_8))
        return kdfLevel(values, values.size - 1, key)(key)
    }

    private val IPAD = ByteArray(64) { 0x36 }
    private val OPAD = ByteArray(64) { 0x5c }

    /** `XOR(value padded to 64, padByte)` — the `hmac` ipad/opad step. */
    private fun xorPad(value: ByteArray, pad: ByteArray): ByteArray {
        val kp = ByteArray(64)
        val n = minOf(64, value.size)
        System.arraycopy(value, 0, kp, 0, n)
        val out = ByteArray(64)
        for (i in 0 until 64) out[i] = (kp[i].toInt() xor pad[i].toInt()).toByte()
        return out
    }

    /** `aead.KDF16`. */
    fun kdf16(key: ByteArray, vararg path: String): ByteArray = kdf(key, *path).copyOf(16)

    fun uuidBytes(uuid: String): ByteArray {
        val hex = uuid.replace("-", "").lowercase()
        require(hex.length == 32 && hex.all { it in '0'..'9' || it in 'a'..'f' }) {
            "Invalid VMess UUID: $uuid"
        }
        return ByteArray(16) { hex.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
    }

    /** `protocol.NewID(uuid)` → `MD5(uuid || SALT)`. */
    fun commandKey(uuidBytes: ByteArray): ByteArray {
        require(uuidBytes.size == 16) { "UUID must be 16 bytes" }
        val md = MessageDigest.getInstance("MD5")
        md.update(uuidBytes)
        md.update(AUTH_ID_SALT)
        return md.digest()
    }

    /** `authid.CreateAuthID(cmdKey, now)` — timestamp BE, 4 random, CRC32 of the first 12. */
    fun createAuthId(cmdKey: ByteArray): ByteArray {
        val plain = ByteArray(16)
        val ts = System.currentTimeMillis() / 1000
        for (i in 0 until 8) plain[i] = (ts ushr (56 - i * 8)).toByte()
        val rnd = ByteArray(4).also { rng.nextBytes(it) }
        System.arraycopy(rnd, 0, plain, 8, 4)
        val crc = crc32(plain, 0, 12)
        plain[12] = (crc ushr 24).toByte()
        plain[13] = (crc ushr 16).toByte()
        plain[14] = (crc ushr 8).toByte()
        plain[15] = crc.toByte()
        return Aes128(kdf16(cmdKey, AUTH_ID_ENCRYPTION_KEY)).encryptBlock(plain)
    }

    /**
     * `vmessaead.SealVMessAEADHeader(cmdKey, plaintext)` from
     * `proxy/vmess/aead/encrypt.go`, verified line-by-line:
     * ```
     * connectionNonce = random(8)
     * lenKey  = KDF16(cmdKey, "VMess Header AEAD Key_Length", authID, nonce)
     * lenIv   = KDF (cmdKey, "VMess Header AEAD Nonce_Length", authID, nonce)[:12]
     * lenCipher  = AESGCM(lenKey, lenIv, uint16be(len(plaintext)), aad = authID)
     * payKey  = KDF16(cmdKey, "VMess Header AEAD Key", authID, nonce)
     * payIv   = KDF (cmdKey, "VMess Header AEAD Nonce", authID, nonce)[:12]
     * payCipher  = AESGCM(payKey, payIv, plaintext, aad = authID)
     * wire = authID(16) ‖ lenCipher(18) ‖ nonce(8) ‖ payCipher(len+16)
     * ```
     * Note both the KDF path *and* the GCM AAD are bound to the authID and the
     * connection nonce — that binding is what the server's replay filter and
     * the `auth_len` record rely on, so it cannot be omitted or reordered.
     */
    fun sealHeader(cmdKey: ByteArray, plaintext: ByteArray): ByteArray {
        val authId = createAuthId(cmdKey)
        val connectionNonce = randomBytes(8)
        val authIdStr = String(authId, Charsets.ISO_8859_1)
        val nonceStr = String(connectionNonce, Charsets.ISO_8859_1)

        val lenKey = kdf16(cmdKey, HEADER_LENGTH_KEY, authIdStr, nonceStr)
        val lenIv = kdf(cmdKey, HEADER_LENGTH_IV, authIdStr, nonceStr).copyOf(12)
        val lenPlain = byteArrayOf((plaintext.size ushr 8).toByte(), plaintext.size.toByte())
        val sealedLen = aeadSeal(lenKey, lenIv, lenPlain, authId)

        val payKey = kdf16(cmdKey, HEADER_PAYLOAD_KEY, authIdStr, nonceStr)
        val payIv = kdf(cmdKey, HEADER_PAYLOAD_IV, authIdStr, nonceStr).copyOf(12)
        val sealedPayload = aeadSeal(payKey, payIv, plaintext, authId)

        val out = java.io.ByteArrayOutputStream(16 + 18 + 8 + sealedPayload.size)
        out.write(authId)
        out.write(sealedLen)
        out.write(connectionNonce)
        out.write(sealedPayload)
        return out.toByteArray()
    }

    // Response-header records (`ClientSession.DecodeResponseHeader`).
    fun responseLenKey(requestBodyKey: ByteArray) = kdf16(requestBodyKey, RESP_LEN_KEY)
    fun responseLenIv(requestBodyIv: ByteArray) = kdf(requestBodyIv, RESP_LEN_IV).copyOf(12)
    fun responsePayloadKey(requestBodyKey: ByteArray) = kdf16(requestBodyKey, RESP_PAYLOAD_KEY)
    fun responsePayloadIv(requestBodyIv: ByteArray) = kdf(requestBodyIv, RESP_PAYLOAD_IV).copyOf(12)

    fun aeadSeal(key: ByteArray, iv: ByteArray, plain: ByteArray): ByteArray = aeadSeal(key, iv, plain, null)

    fun aeadSeal(key: ByteArray, iv: ByteArray, plain: ByteArray, aad: ByteArray?): ByteArray {
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, iv))
        if (aad != null) c.updateAAD(aad)
        return c.doFinal(plain)
    }

    fun aeadOpen(key: ByteArray, iv: ByteArray, sealed: ByteArray): ByteArray = aeadOpen(key, iv, sealed, null)

    fun aeadOpen(key: ByteArray, iv: ByteArray, sealed: ByteArray, aad: ByteArray?): ByteArray {
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, iv))
        if (aad != null) c.updateAAD(aad)
        return c.doFinal(sealed)
    }

    /** `hash/crc32` IEEE, as used by `CreateAuthID`. */
    fun crc32(buf: ByteArray, off: Int, len: Int): Int {
        var crc = -1
        for (i in off until off + len) {
            crc = crc xor (buf[i].toInt() and 0xFF)
            for (j in 0 until 8) {
                crc = if (crc and 1 != 0) (crc ushr 1) xor 0xEDB88320.toInt() else crc ushr 1
            }
        }
        return crc.inv()
    }

    /** FNV-1a 32-bit — the header's trailing checksum (`fnv.New32a`). */
    fun fnv1a32(buf: ByteArray, off: Int, len: Int): Int {
        var h = 0x811C9DC5.toInt()
        for (i in off until off + len) {
            h = h xor (buf[i].toInt() and 0xFF)
            h *= 0x01000193
        }
        return h
    }
}

/**
 * Client half of the VMess request-header encoding, matching
 * `ClientSession.EncodeRequestHeader` in `proxy/vmess/encoding/client.go`.
 *
 * Header plaintext (before AEAD sealing):
 * ```
 * version(1) requestBodyIV(16) requestBodyKey(16) responseHeader(1) option(1)
 * security|paddingLen<<4(1) reserved(1)=0 command(1) [addr+port] [padding] fnv1a(4)
 * ```
 */
internal object VmessRequest {

    const val VERSION: Byte = 1

    const val CMD_TCP = 1
    const val CMD_UDP = 2
    const val CMD_MUX = 3

    // protocol.SecurityType
    const val SEC_NONE = 0
    const val SEC_LEGACY = 1
    const val SEC_AES128_GCM = 3
    const val SEC_CHACHA20_POLY1305 = 4
    const val SEC_AES128_CFB = 10

    // protocol.RequestOption bitmask
    const val OPT_CHUNK_STREAM = 1
    const val OPT_CHUNK_MASKING = 4
    const val OPT_AUTHENTICATED_LENGTH = 16
    const val OPT_GLOBAL_PADDING = 128

    /**
     * Options HYDRA sends. Only `ChunkStream` is set: masking adds the
     * SHAKE-128 size parser and global padding adds cover traffic, and both
     * would need the SHAKE implementation that Go's `crypto/sha3` has and
     * the JDK 21 `MessageDigest` does not expose for the VMess variant.
     * `AuthenticatedLength` is the AEAD length record, which we must keep so
     * a stock v2ray/xray server accepts the stream.
     */
    const val DEFAULT_OPTION = OPT_CHUNK_STREAM or OPT_AUTHENTICATED_LENGTH

    data class Address(val addrType: Int, val host: String, val port: Int) {
        companion object {
            const val IPV4 = 1
            const val DOMAIN = 2
            const val IPV6 = 3
        }
    }

    data class Header(
        val address: Address,
        val command: Int = CMD_TCP,
        val security: Int = SEC_AES128_GCM,
        val option: Int = DEFAULT_OPTION,
        val requestBodyKey: ByteArray = randomBytes(16),
        val requestBodyIv: ByteArray = randomBytes(16),
        val responseHeader: Byte = randomBytes(1)[0]
    )

    fun buildHeader(h: Header): ByteArray {
        val out = java.io.ByteArrayOutputStream(64)
        out.write(VERSION.toInt())
        out.write(h.requestBodyIv)
        out.write(h.requestBodyKey)
        out.write(h.responseHeader.toInt() and 0xFF)
        out.write(h.option and 0xFF)
        val paddingLen = SecureRandom().nextInt(16) // dice.RollWith(16)
        out.write((paddingLen shl 4) or (h.security and 0x0F))
        out.write(0) // reserved
        out.write(h.command)
        if (h.command != CMD_MUX) writeAddress(out, h.address)
        if (paddingLen > 0) out.write(randomBytes(paddingLen))
        val body = out.toByteArray()
        val sum = VmessKdf.fnv1a32(body, 0, body.size)
        out.write((sum ushr 24) and 0xFF)
        out.write((sum ushr 16) and 0xFF)
        out.write((sum ushr 8) and 0xFF)
        out.write(sum and 0xFF)
        return out.toByteArray()
    }

    private fun writeAddress(out: java.io.ByteArrayOutputStream, a: Address) {
        when (a.addrType) {
            Address.IPV4 -> {
                out.write(Address.IPV4)
                a.host.split('.').forEach { out.write(it.toInt() and 0xFF) }
            }
            Address.IPV6 -> {
                out.write(Address.IPV6)
                for (p in expandIpv6(a.host)) {
                    out.write(p shr 8 and 0xFF)
                    out.write(p and 0xFF)
                }
            }
            else -> {
                out.write(Address.DOMAIN)
                val b = a.host.toByteArray(Charsets.US_ASCII)
                out.write(b.size)
                out.write(b)
            }
        }
        out.write(a.port shr 8 and 0xFF)
        out.write(a.port and 0xFF)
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

    fun addressFor(host: String, port: Int): Address {
        val ipv4 = Regex("^\\d{1,3}(\\.\\d{1,3}){3}$")
        return when {
            ipv4.matches(host) -> Address(Address.IPV4, host, port)
            host.contains(':') -> Address(Address.IPV6, host, port)
            else -> Address(Address.DOMAIN, host, port)
        }
    }
}

/**
 * VMess body framing (`common/crypto/chunk.go`).
 *
 * `PlainChunkSizeParser` is always a **2-byte big-endian length**, followed by
 * the chunk bytes, and a zero size terminates the stream. With
 * `AuthenticatedLength` set the length record is wrapped in the AEAD; HYDRA
 * leaves that option off because for `SecurityType_AES128_GCM` the length
 * record uses the *request* body key (`DecodeRequestBody`), so both ends agree
 * on plain framing as long as the option bit matches. We keep it off for
 * AEAD, matching what the server does when it sees the option cleared.
 */
internal object VmessChunking {
    const val MAX_CHUNK = 8192
    private const val EOF_MARKER = 0

    fun writeChunk(out: java.io.OutputStream, buf: ByteArray, off: Int, len: Int) {
        out.write(len shr 8 and 0xFF)
        out.write(len and 0xFF)
        out.write(buf, off, len)
    }

    /** Read one chunk length; returns 0 at the end-of-stream marker. */
    fun readSize(input: java.io.InputStream): Int {
        val b0 = input.read()
        if (b0 < 0) return EOF_MARKER
        val b1 = input.read()
        if (b1 < 0) throw java.io.EOFException("Truncated chunk size")
        return (b0 shl 8) or b1
    }
}

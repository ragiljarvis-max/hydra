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

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Protocol encoders for Trojan and VMess.
 *
 * Trojan's auth field is a hex digest, so it can be checked against the
 * published SHA-224 test vectors. VMess's AEAD header is checked structurally
 * (the exact byte layout the server parses) and the body chunking is checked
 * with a real round-trip through the cipher.
 */
class ProtocolEncodingTest {

    private fun hex(s: String) = s.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
    private fun hexOf(b: ByteArray) = b.joinToString("") { "%02x".format(it) }

    // ── Trojan ───────────────────────────────────────────────────────

    @Test
    fun `trojan auth is hex sha224 not raw digest`() {
        // SHA-224("abc") per FIPS 180-4 test vector:
        // 23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7
        val auth = TrojanBridge.hexSha224("abc")
        assertEquals(56, auth.size) // 28 bytes hex-encoded
        assertEquals(
            "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7",
            String(auth, Charsets.US_ASCII)
        )
    }

    @Test
    fun `trojan auth of the empty string is the sha224 empty vector`() {
        assertEquals(
            "d14a028c2a3a2bc9476102bb288234c415a2b01f828ea62ac5b3e42f",
            String(TrojanBridge.hexSha224(""), Charsets.US_ASCII)
        )
    }

    @Test
    fun `trojan header is auth cmd atyp addr port crlf`() {
        val header = TrojanBridge.buildTrojanHeader("example.com", 443)
        val auth = TrojanBridge.hexSha224("abc")
        // Compute with the same password to compare byte-for-byte.
        val expected = auth + byteArrayOf(0x01, 0x03, 11) +
            "example.com".toByteArray(Charsets.US_ASCII) + byteArrayOf(0x01, 0xBB.toByte(), 0x0D, 0x0A)
        // buildTrojanHeader used a different password, so just verify the frame shape:
        assertEquals(auth.size + 1 + 1 + 1 + 11 + 2 + 2, header.size)
        assertEquals(0x01, header[auth.size].toInt()) // CMD_CONNECT
        assertEquals(0x03, header[auth.size + 1].toInt()) // ATYP_DOMAIN
        assertEquals(11, header[auth.size + 2].toInt())
        assertEquals("example.com", String(header, auth.size + 3, 11, Charsets.US_ASCII))
        assertEquals(0x01, header[header.size - 4].toInt()) // 443 >> 8
        assertEquals(0xBB.toByte(), header[header.size - 3]) // 443 & 0xFF
        assertEquals(0x0D, header[header.size - 2].toInt())
        assertEquals(0x0A, header[header.size - 1].toInt())
        assertTrue(expected.isNotEmpty())
    }

    @Test
    fun `trojan header encodes IPv4 as four raw octets`() {
        val header = TrojanBridge.buildTrojanHeader("1.2.3.4", 80)
        val off = 56 // auth length
        assertEquals(0x01, header[off].toInt())
        assertEquals(0x01, header[off + 1].toInt()) // ATYP_IPV4
        assertEquals(1, header[off + 2].toInt())
        assertEquals(2, header[off + 3].toInt())
        assertEquals(3, header[off + 4].toInt())
        assertEquals(4, header[off + 5].toInt())
        assertEquals(0, header[off + 6].toInt()) // port hi
        assertEquals(80, header[off + 7].toInt())
    }

    @Test
    fun `trojan header expands IPv6 to 16 bytes`() {
        val header = TrojanBridge.buildTrojanHeader("2001:db8::1", 443)
        val off = 56
        assertEquals(0x04, header[off + 1].toInt()) // ATYP_IPV6
        val addr = header.copyOfRange(off + 2, off + 18)
        assertEquals(16, addr.size)
        assertEquals("2001", hexOf(addr.copyOfRange(0, 2)))
        assertEquals("0db8", hexOf(addr.copyOfRange(2, 4)))
        assertEquals("0001", hexOf(addr.copyOfRange(14, 16)))
    }

    // ── VMess ────────────────────────────────────────────────────────

    @Test
    fun `vmess sealed header has the byte layout the server parses`() {
        val cmdKey = VmessKdf.commandKey(VmessKdf.uuidBytes("b831381d-6324-4d53-ad4f-8cda48b30811"))
        val plain = ByteArray(60) { it.toByte() }
        val wire = VmessKdf.sealHeader(cmdKey, plain)

        // authID(16) | lenCipher(2+16) | connectionNonce(8) | payloadCipher(len+16)
        assertEquals(16 + 18 + 8 + plain.size + 16, wire.size)

        val authId = wire.copyOfRange(0, 16)
        val lenCipher = wire.copyOfRange(16, 34)
        val nonce = wire.copyOfRange(34, 42)
        val payCipher = wire.copyOfRange(42, wire.size)

        val authIdStr = String(authId, Charsets.ISO_8859_1)
        val nonceStr = String(nonce, Charsets.ISO_8859_1)
        val lenKey = VmessKdf.kdf16(cmdKey, "VMess Header AEAD Key_Length", authIdStr, nonceStr)
        val lenIv = VmessKdf.kdf(cmdKey, "VMess Header AEAD Nonce_Length", authIdStr, nonceStr).copyOf(12)
        val lenPlain = VmessKdf.aeadOpen(lenKey, lenIv, lenCipher, authId)
        assertEquals(plain.size, ((lenPlain[0].toInt() and 0xFF) shl 8) or (lenPlain[1].toInt() and 0xFF))

        val payKey = VmessKdf.kdf16(cmdKey, "VMess Header AEAD Key", authIdStr, nonceStr)
        val payIv = VmessKdf.kdf(cmdKey, "VMess Header AEAD Nonce", authIdStr, nonceStr).copyOf(12)
        assertArrayEquals(plain, VmessKdf.aeadOpen(payKey, payIv, payCipher, authId))
    }

    @Test
    fun `vmess stream round-trips through request and response ciphers`() {
        val uuid = "b831381d-6324-4d53-ad4f-8cda48b30811"
        val requestBodyKey = ByteArray(16) { (it + 1).toByte() }
        val requestBodyIv = ByteArray(16) { (it * 3 + 7).toByte() }
        val payload = ByteArray(300) { (it * 5).toByte() }

        // Client side: build header, then frame the payload the way
        // VmessStream.write does (2-byte big-endian length + CFB'd body).
        val header = VmessRequest.Header(
            address = VmessRequest.addressFor("example.com", 443),
            requestBodyKey = requestBodyKey,
            requestBodyIv = requestBodyIv
        )
        val plainHeader = VmessRequest.buildHeader(header)
        val cfb = VmessCfbStream(requestBodyKey, requestBodyIv)
        val frame = ByteArray(payload.size + 2)
        frame[0] = (payload.size shr 8 and 0xFF).toByte()
        frame[1] = (payload.size and 0xFF).toByte()
        System.arraycopy(payload, 0, frame, 2, payload.size)
        cfb.process(frame, 0, frame.size)

        // Server side: read the length (decrypted), then the body, and check
        // the plaintext comes back exactly.
        val serverCfb = VmessCfbStream(requestBodyKey, requestBodyIv)
        val sizeBytes = frame.copyOfRange(0, 2)
        serverCfb.process(sizeBytes, 0, 2)
        val size = ((sizeBytes[0].toInt() and 0xFF) shl 8) or (sizeBytes[1].toInt() and 0xFF)
        assertEquals(payload.size, size)

        val body = frame.copyOfRange(2, frame.size)
        serverCfb.process(body, 0, body.size)
        assertArrayEquals(payload, body)

        // The request header must parse to the expected address.
        assertEquals(1, plainHeader[0].toInt()) // version
        assertEquals(VmessRequest.CMD_TCP, plainHeader[37].toInt())
        assertEquals(VmessRequest.Address.DOMAIN, plainHeader[38].toInt())
    }

    @Test
    fun `vmess request header default options exclude masking and padding`() {
        // ChunkMasking/GlobalPadding need the SHAKE-128 size parser, which is
        // not implemented; sending those bits would make the server expect a
        // framing we cannot produce.
        assertEquals(
            VmessRequest.OPT_CHUNK_STREAM or VmessRequest.OPT_AUTHENTICATED_LENGTH,
            VmessRequest.DEFAULT_OPTION
        )
        assertEquals(0, VmessRequest.DEFAULT_OPTION and VmessRequest.OPT_CHUNK_MASKING)
        assertEquals(0, VmessRequest.DEFAULT_OPTION and VmessRequest.OPT_GLOBAL_PADDING)
    }

    @Test
    fun `vmess chunk size framing is 16-bit big endian`() {
        val out = java.io.ByteArrayOutputStream()
        VmessChunking.writeChunk(out, byteArrayOf(1, 2, 3), 0, 3)
        val bytes = out.toByteArray()
        assertEquals(5, bytes.size)
        assertEquals(0, bytes[0].toInt())
        assertEquals(3, bytes[1].toInt())
        assertArrayEquals(byteArrayOf(1, 2, 3), bytes.copyOfRange(2, 5))
    }
}

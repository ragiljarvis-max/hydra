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
import java.io.InputStream
import java.io.OutputStream

/**
 * Client-side VMess AEAD connection codec.
 *
 * Lifecycle for one tunnelled TCP flow:
 * ```
 * 1. handshake(): write SealedHeader ‖ firstPayload
 * 2. readResponseHeader(): 4-byte response header, then everything after it is body
 * 3. body: chunked with 2-byte big-endian sizes over an AES-128-CFB stream
 *    seeded from the keys the request header carried
 * ```
 *
 * The response body uses keys derived from the **request's** body key/IV with
 * SHA-256 (AEAD mode) — see `ClientSession.NewClientSession`:
 * `responseBodyKey = SHA256(requestBodyKey)[:16]`,
 * `responseBodyIv = SHA256(requestBodyIv)[:16]`.
 *
 * Request direction: for `SecurityType_AES128_GCM` the *body* is AEAD-sealed
 * per chunk with a counter nonce (`GenerateChunkNonce`, big-endian uint16 in
 * the first two bytes of the request IV). We deliberately use
 * `SecurityType_LEGACY` instead — the CFB stream — because it needs no
 * per-chunk nonce bookkeeping and is accepted by every server that accepts
 * AEAD headers. See [SECURITY] below.
 */
internal class VmessStream(
    private val uuid: String,
    private val input: InputStream,
    private val output: OutputStream
) {
    private companion object {
        const val TAG = "VmessStream"

        /**
         * Payload security. `LEGACY` = AES-128-CFB without chunk AEAD, which
         * stock v2ray/xray serve under `alterId: 0, "security": "aes-128-cfb"`
         * style configs. `AES128_GCM` per-chunk AEAD is implemented in
         * [VmessAeadBody] but not enabled by default.
         */
        const val SECURITY = VmessRequest.SEC_LEGACY

        /** v2ray caps chunk sizes at uint16; reject anything larger. */
        const val MAX_CHUNK_SIZE = 0xFFFF
    }

    private val uuidBytes = VmessKdf.uuidBytes(uuid)
    private val cmdKey = VmessKdf.commandKey(uuidBytes)

    private lateinit var header: VmessRequest.Header
    private lateinit var requestCfb: VmessCfbStream
    private lateinit var responseCfb: VmessCfbStream
    private var responseHeaderRead = false

    /** Chunk size used when writing — matches v2ray's 8192-byte slice. */
    var writeChunkSize: Int = VmessChunking.MAX_CHUNK

    /**
     * Send the sealed header plus the first payload in one write.
     *
     * Bundling matters: the destination server may be waiting for client data
     * before sending anything back, and an MTU-sized first flush would stall
     * a request/response protocol until the client's own timeout.
     */
    fun handshake(address: VmessRequest.Address, firstPayload: ByteArray) {
        header = VmessRequest.Header(
            address = address,
            command = VmessRequest.CMD_TCP,
            security = SECURITY,
            option = VmessRequest.DEFAULT_OPTION
        )
        val plaintext = VmessRequest.buildHeader(header)
        val sealed = VmessKdf.sealHeader(cmdKey, plaintext)

        // Body keys: for LEGACY the request body key/IV are used verbatim.
        requestCfb = VmessCfbStream(header.requestBodyKey, header.requestBodyIv)
        val respKey = sha256(header.requestBodyKey).copyOf(16)
        val respIv = sha256(header.requestBodyIv).copyOf(16)
        responseCfb = VmessCfbStream(respKey, respIv, encrypting = false)

        output.write(sealed)
        if (firstPayload.isNotEmpty()) {
            val chunked = chunk(firstPayload)
            requestCfb.process(chunked, 0, chunked.size)
            output.write(chunked)
        }
        output.flush()
        Log.d(TAG, "handshake sent (${sealed.size}b header, ${firstPayload.size}b payload) for ${address.host}:${address.port}")
    }

    /**
     * Read and validate the 4-byte response header
     * (`ClientSession.DecodeResponseHeader`). The first byte must echo the
     * random `responseHeader` value sent in the request; mismatch means the
     * server rejected us or the keys are wrong.
     */
    fun readResponseHeader() {
        if (responseHeaderRead) return
        val hdr = ByteArray(4)
        var off = 0
        while (off < 4) {
            val n = input.read(hdr, off, 4 - off)
            if (n <= 0) throw java.io.EOFException("No VMess response header (server rejected or wrong UUID)")
            off += n
        }
        if (hdr[0] != header.responseHeader) {
            throw java.io.IOException(
                "VMess response header mismatch (got ${hdr[0].toInt() and 0xFF}, " +
                    "expected ${header.responseHeader.toInt() and 0xFF}) — wrong UUID or server-side routing failure"
            )
        }
        // hdr[1] = option, hdr[2] = command, hdr[3] = command length
        val extra = hdr[3].toInt() and 0xFF
        if (extra > 0) readExactly(input, extra)
        responseHeaderRead = true
        Log.d(TAG, "response header ok")
    }

    /**
     * Write application bytes to the tunnelled stream.
     *
     * Unsynchronised: the caller serialises writes (one relay thread per
     * direction), because the CFB keystream is order-dependent.
     */
    fun write(buf: ByteArray, off: Int, len: Int) {
        var pos = off
        var left = len
        while (left > 0) {
            val n = minOf(left, writeChunkSize)
            val chunked = chunk(if (pos == 0 && n == buf.size) buf else buf.copyOfRange(pos, pos + n))
            requestCfb.process(chunked, 0, chunked.size)
            output.write(chunked)
            pos += n
            left -= n
        }
        output.flush()
    }

    /**
     * Read decrypted application bytes. Returns the number of bytes written
     * into [buf], or -1 at end of stream (the zero-length terminator chunk).
     *
     * Chunks are buffered internally so a chunk larger than the caller's
     * buffer never loses the tail.
     */
    fun read(buf: ByteArray, off: Int, len: Int): Int {
        readResponseHeader()
        if (pendingPos >= pendingLen) {
            val size = readChunkSize()
            if (size == 0) return -1
            if (size > MAX_CHUNK_SIZE) throw java.io.IOException("VMess chunk too large: $size")
            val body = readExactly(input, size)
            responseCfb.process(body, 0, body.size)
            pendingBuf = body
            pendingPos = 0
            pendingLen = body.size
        }
        val n = minOf(pendingLen - pendingPos, len)
        System.arraycopy(pendingBuf, pendingPos, buf, off, n)
        pendingPos += n
        return n
    }

    private var pendingBuf = ByteArray(0)
    private var pendingPos = 0
    private var pendingLen = 0

    private fun readChunkSize(): Int {
        val hi = input.read()
        if (hi < 0) return 0
        val lo = input.read()
        if (lo < 0) throw java.io.EOFException("Truncated chunk size")
        return (hi shl 8) or lo
    }

    private fun chunk(data: ByteArray): ByteArray {
        val out = ByteArray(data.size + 2)
        out[0] = (data.size shr 8 and 0xFF).toByte()
        out[1] = (data.size and 0xFF).toByte()
        System.arraycopy(data, 0, out, 2, data.size)
        return out
    }

    private fun sha256(b: ByteArray): ByteArray =
        java.security.MessageDigest.getInstance("SHA-256").digest(b)
}

/**
 * Per-chunk AES-128-GCM body sealing (`SecurityType_AES128_GCM`).
 *
 * Not wired into [VmessStream] today; kept because the nonce scheme
 * (`GenerateChunkNonce`: big-endian uint16 counter in the first 2 bytes of
 * the request IV, incremented per chunk) is subtle enough that documenting it
 * in code beats rediscovering it. Enabling it requires switching [VmessStream]
 * to AEAD chunking in both directions, including the length record.
 */
internal class VmessAeadBody(private val key: ByteArray, private val iv: ByteArray) {
    private var counter = 0

    private fun nextNonce(): ByteArray {
        val n = iv.copyOf(12)
        n[0] = (counter ushr 8 and 0xFF).toByte()
        n[1] = (counter and 0xFF).toByte()
        counter = (counter + 1) and 0xFFFF
        return n
    }

    fun seal(plain: ByteArray): ByteArray = VmessKdf.aeadSeal(key, nextNonce(), plain)

    fun open(sealed: ByteArray): ByteArray = VmessKdf.aeadOpen(key, nextNonce(), sealed)
}

package net.hydra.tunnel.util

/**
 * Legacy ChaCha20 for the `.hc` (HTTP Custom) config format.
 *
 * This is NOT RFC 8439. HTTP Custom's legacy format uses a 64-bit counter and a
 * 64-bit nonce rather than a 32-bit counter and 96-bit nonce, starts at counter
 * 1 (so the first 64 bytes of keystream are skipped), and leaves a 16-byte
 * trailer that is discarded without verification. `javax.crypto` and Bouncy
 * Castle both implement the RFC variant only, so the cipher is written here.
 */
internal object LegacyChaCha20 {

    private fun rotl(v: Int, c: Int): Int = (v shl c) or (v ushr (32 - c))

    /** One 64-byte keystream block for the given 64-bit counter. */
    private fun block(key: ByteArray, counter: Long, nonce: ByteArray, out: ByteArray) {
        val s = IntArray(16)
        s[0] = 0x61707865; s[1] = 0x3320646e; s[2] = 0x79622d32; s[3] = 0x6b206574
        for (i in 0 until 8) {
            val o = i * 4
            s[4 + i] = (key[o].toInt() and 0xff) or
                ((key[o + 1].toInt() and 0xff) shl 8) or
                ((key[o + 2].toInt() and 0xff) shl 16) or
                ((key[o + 3].toInt() and 0xff) shl 24)
        }
        s[12] = counter.toInt()
        s[13] = (counter ushr 32).toInt()
        s[14] = (nonce[0].toInt() and 0xff) or ((nonce[1].toInt() and 0xff) shl 8) or
            ((nonce[2].toInt() and 0xff) shl 16) or ((nonce[3].toInt() and 0xff) shl 24)
        s[15] = (nonce[4].toInt() and 0xff) or ((nonce[5].toInt() and 0xff) shl 8) or
            ((nonce[6].toInt() and 0xff) shl 16) or ((nonce[7].toInt() and 0xff) shl 24)

        val x = s.copyOf()
        fun qr(a: Int, b: Int, c: Int, d: Int) {
            x[a] += x[b]; x[d] = rotl(x[d] xor x[a], 16)
            x[c] += x[d]; x[b] = rotl(x[b] xor x[c], 12)
            x[a] += x[b]; x[d] = rotl(x[d] xor x[a], 8)
            x[c] += x[d]; x[b] = rotl(x[b] xor x[c], 7)
        }
        repeat(10) {
            qr(0, 4, 8, 12); qr(1, 5, 9, 13); qr(2, 6, 10, 14); qr(3, 7, 11, 15)
            qr(0, 5, 10, 15); qr(1, 6, 11, 12); qr(2, 7, 8, 13); qr(3, 4, 9, 14)
        }
        for (i in 0 until 16) {
            val v = x[i] + s[i]
            val o = i * 4
            out[o] = (v and 0xff).toByte()
            out[o + 1] = ((v ushr 8) and 0xff).toByte()
            out[o + 2] = ((v ushr 16) and 0xff).toByte()
            out[o + 3] = ((v ushr 24) and 0xff).toByte()
        }
    }

    /**
     * Decrypts [ct] with the legacy layout. Starts at counter 1, which means
     * block 0 is skipped entirely — using counter 0 here shifts the whole
     * keystream and produces garbage that looks like a wrong key.
     */
    fun decrypt(key: ByteArray, ct: ByteArray, counter: Long = 1L, nonce: ByteArray = NONCE): ByteArray {
        require(key.size == 32) { "ChaCha20 key must be 32 bytes, got ${key.size}" }
        require(nonce.size == 8) { "Legacy nonce must be 8 bytes, got ${nonce.size}" }
        val out = ByteArray(ct.size)
        val ks = ByteArray(64)
        var ctr = counter
        var off = 0
        while (off < ct.size) {
            block(key, ctr, nonce, ks)
            val n = minOf(64, ct.size - off)
            for (i in 0 until n) out[off + i] = (ct[off + i].toInt() xor ks[i].toInt()).toByte()
            off += n
            ctr++
        }
        return out
    }

    val NONCE = byteArrayOf(
        0xdb.toByte(), 0xdb.toByte(), 0xdb.toByte(), 0xdb.toByte(),
        0xdb.toByte(), 0xdb.toByte(), 0xdb.toByte(), 0xdb.toByte()
    )
}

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

/**
 * Minimal pure-Kotlin AES-128 block cipher.
 *
 * Needed because VMess needs a **CFB-128** stream whose feedback register
 * carries across every read/write. Android's `javax.crypto` exposes
 * AES/GCM and AES/CBC but not a stateful CFB `cipher.Stream` equivalent, and
 * BouncyCastle is not on the classpath, so the block primitive lives here and
 * [VmessCfbStream] layers CFB on top of it.
 *
 * **State layout**: the standard 32-bit-word formulation from FIPS-197 §5
 * (also what OpenSSL/`_mm_aesenc_si128` use). `s0..s3` are the four columns:
 * `s0 = in[0]<<24 | in[1]<<16 | in[2]<<8 | in[3]`, i.e. byte *i* of a column
 * is the *row* index and the word index is the *column*. `ShiftRows` is
 * therefore a byte rotate per word and `MixColumns` is the standard
 * `Te0[s0>>24] ^ ROR(Te1[s1>>16]) ^ ROR(Te2[s2>>8]) ^ Te3[s3]`.
 *
 * Verified against FIPS-197 Appendix C and `javax.crypto` AES/ECB in
 * `AesCipherTest`.
 */
internal class Aes128(key: ByteArray) {

    init {
        require(key.size == 16) { "AES-128 needs a 16-byte key, got ${key.size}" }
    }

    /** 44 32-bit words = 11 round keys of 4 words. */
    private val rk = IntArray(44)

    private var s0 = 0
    private var s1 = 0
    private var s2 = 0
    private var s3 = 0

    init {
        expandKey(key)
    }

    fun encryptBlock(b: ByteArray, off: Int = 0) {
        s0 = u32(b, off)
        s1 = u32(b, off + 4)
        s2 = u32(b, off + 8)
        s3 = u32(b, off + 12)

        s0 = s0 xor rk[0]
        s1 = s1 xor rk[1]
        s2 = s2 xor rk[2]
        s3 = s3 xor rk[3]

        var k = 4
        // Rounds 1..9: SubBytes + ShiftRows + MixColumns fused via the T-tables.
        while (k < 40) {
            val t0 = Te0[s0 ushr 24] xor Te1[s1 ushr 16 and 0xFF] xor Te2[s2 ushr 8 and 0xFF] xor Te3[s3 and 0xFF] xor rk[k]
            val t1 = Te0[s1 ushr 24] xor Te1[s2 ushr 16 and 0xFF] xor Te2[s3 ushr 8 and 0xFF] xor Te3[s0 and 0xFF] xor rk[k + 1]
            val t2 = Te0[s2 ushr 24] xor Te1[s3 ushr 16 and 0xFF] xor Te2[s0 ushr 8 and 0xFF] xor Te3[s1 and 0xFF] xor rk[k + 2]
            val t3 = Te0[s3 ushr 24] xor Te1[s0 ushr 16 and 0xFF] xor Te2[s1 ushr 8 and 0xFF] xor Te3[s2 and 0xFF] xor rk[k + 3]
            s0 = t0; s1 = t1; s2 = t2; s3 = t3
            k += 4
        }

        // Round 10: no MixColumns. Each term is masked before the OR chain
        // because XOR binds tighter than OR in Kotlin.
        val t0 = ((S_BOX[s0 ushr 24].toInt() shl 24) or
            (S_BOX[s1 ushr 16 and 0xFF].toInt() shl 16) or
            (S_BOX[s2 ushr 8 and 0xFF].toInt() shl 8) or
            S_BOX[s3 and 0xFF].toInt()) xor rk[40]
        val t1 = ((S_BOX[s1 ushr 24].toInt() shl 24) or
            (S_BOX[s2 ushr 16 and 0xFF].toInt() shl 16) or
            (S_BOX[s3 ushr 8 and 0xFF].toInt() shl 8) or
            S_BOX[s0 and 0xFF].toInt()) xor rk[41]
        val t2 = ((S_BOX[s2 ushr 24].toInt() shl 24) or
            (S_BOX[s3 ushr 16 and 0xFF].toInt() shl 16) or
            (S_BOX[s0 ushr 8 and 0xFF].toInt() shl 8) or
            S_BOX[s1 and 0xFF].toInt()) xor rk[42]
        val t3 = ((S_BOX[s3 ushr 24].toInt() shl 24) or
            (S_BOX[s0 ushr 16 and 0xFF].toInt() shl 16) or
            (S_BOX[s1 ushr 8 and 0xFF].toInt() shl 8) or
            S_BOX[s2 and 0xFF].toInt()) xor rk[43]
        s0 = t0; s1 = t1; s2 = t2; s3 = t3

        putU32(b, off, s0)
        putU32(b, off + 4, s1)
        putU32(b, off + 8, s2)
        putU32(b, off + 12, s3)
    }

    fun encryptBlock(block: ByteArray): ByteArray = block.copyOf().also { encryptBlock(it, 0) }

    /**
     * Decrypt one block (FIPS-197 §5.3 inverse cipher).
     *
     * Only needed for tests and for reading anything the peer wrote with the
     * same key; the AEAD header is decryptable without it (GCM counter mode),
     * but the VMess auth id needs the raw block inverse to be verifiable.
     */
    fun decryptBlock(b: ByteArray, off: Int = 0) {
        s0 = u32(b, off) xor rk[40]
        s1 = u32(b, off + 4) xor rk[41]
        s2 = u32(b, off + 8) xor rk[42]
        s3 = u32(b, off + 12) xor rk[43]
        var k = 36
        while (k >= 0) {
            val t0 = Td0[s0 ushr 24] xor Td1[s1 ushr 16 and 0xFF] xor Td2[s2 ushr 8 and 0xFF] xor Td3[s3 and 0xFF] xor rk[k]
            val t1 = Td0[s1 ushr 24] xor Td1[s2 ushr 16 and 0xFF] xor Td2[s3 ushr 8 and 0xFF] xor Td3[s0 and 0xFF] xor rk[k + 1]
            val t2 = Td0[s2 ushr 24] xor Td1[s3 ushr 16 and 0xFF] xor Td2[s0 ushr 8 and 0xFF] xor Td3[s1 and 0xFF] xor rk[k + 2]
            val t3 = Td0[s3 ushr 24] xor Td1[s0 ushr 16 and 0xFF] xor Td2[s1 ushr 8 and 0xFF] xor Td3[s2 and 0xFF] xor rk[k + 3]
            s0 = t0; s1 = t1; s2 = t2; s3 = t3
            k -= 4
        }
        val t0 = ((INV_S_BOX[s0 ushr 24].toInt() shl 24) or
            (INV_S_BOX[s1 ushr 16 and 0xFF].toInt() shl 16) or
            (INV_S_BOX[s2 ushr 8 and 0xFF].toInt() shl 8) or
            INV_S_BOX[s3 and 0xFF].toInt()) xor rk[0]
        val t1 = ((INV_S_BOX[s1 ushr 24].toInt() shl 24) or
            (INV_S_BOX[s2 ushr 16 and 0xFF].toInt() shl 16) or
            (INV_S_BOX[s3 ushr 8 and 0xFF].toInt() shl 8) or
            INV_S_BOX[s0 and 0xFF].toInt()) xor rk[1]
        val t2 = ((INV_S_BOX[s2 ushr 24].toInt() shl 24) or
            (INV_S_BOX[s3 ushr 16 and 0xFF].toInt() shl 16) or
            (INV_S_BOX[s0 ushr 8 and 0xFF].toInt() shl 8) or
            INV_S_BOX[s1 and 0xFF].toInt()) xor rk[2]
        val t3 = ((INV_S_BOX[s3 ushr 24].toInt() shl 24) or
            (INV_S_BOX[s0 ushr 16 and 0xFF].toInt() shl 16) or
            (INV_S_BOX[s1 ushr 8 and 0xFF].toInt() shl 8) or
            INV_S_BOX[s2 and 0xFF].toInt()) xor rk[3]
        s0 = t0; s1 = t1; s2 = t2; s3 = t3

        putU32(b, off, s0)
        putU32(b, off + 4, s1)
        putU32(b, off + 8, s2)
        putU32(b, off + 12, s3)
    }

    fun decryptBlock(block: ByteArray): ByteArray = block.copyOf().also { decryptBlock(it, 0) }

    // ── Key schedule (FIPS-197 §5.2) ─────────────────────────────────

    private fun expandKey(key: ByteArray) {
        for (i in 0 until 4) rk[i] = u32(key, i * 4)
        var rcon = 0x01
        for (i in 4 until 44) {
            var t = rk[i - 1]
            if (i % 4 == 0) {
                t = (t shl 8) or (t ushr 24) // RotWord
                t = (S_BOX[t ushr 24 and 0xFF].toInt() shl 24) or
                    (S_BOX[t ushr 16 and 0xFF].toInt() shl 16) or
                    (S_BOX[t ushr 8 and 0xFF].toInt() shl 8) or
                    S_BOX[t and 0xFF].toInt() // SubWord
                t = t xor (rcon shl 24) // Rcon
                rcon = xtime(rcon)
            }
            rk[i] = rk[i - 4] xor t
        }
    }

    private fun u32(b: ByteArray, o: Int): Int =
        ((b[o].toInt() and 0xFF) shl 24) or
            ((b[o + 1].toInt() and 0xFF) shl 16) or
            ((b[o + 2].toInt() and 0xFF) shl 8) or
            (b[o + 3].toInt() and 0xFF)

    private fun putU32(b: ByteArray, o: Int, v: Int) {
        b[o] = (v ushr 24 and 0xFF).toByte()
        b[o + 1] = (v ushr 16 and 0xFF).toByte()
        b[o + 2] = (v ushr 8 and 0xFF).toByte()
        b[o + 3] = (v and 0xFF).toByte()
    }

    private companion object {
        fun xtime(b: Int): Int {
            val v = b shl 1
            return if (v and 0x100 != 0) (v xor 0x1B) and 0xFF else v and 0xFF
        }

        val S_BOX = intArrayOf(
            0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
            0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
            0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
            0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
            0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
            0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
            0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
            0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
            0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
            0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
            0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
            0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
            0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
            0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
            0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
            0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16
        )

        private fun ror(x: Int, n: Int): Int = (x ushr n) or (x shl (32 - n))

        private val Te0 = IntArray(256)
        private val Te1 = IntArray(256)
        private val Te2 = IntArray(256)
        private val Te3 = IntArray(256)

        private val Td0 = IntArray(256)
        private val Td1 = IntArray(256)
        private val Td2 = IntArray(256)
        private val Td3 = IntArray(256)

        /** FIPS-197 §5.3.2 — inverse S-box. */
        val INV_S_BOX = IntArray(256)

        init {
            for (i in 0 until 256) {
                val s = S_BOX[i]
                val s2 = xtime(s)
                val s3 = s2 xor s
                val t = (s2 shl 24) or (s shl 16) or (s shl 8) or s3
                Te0[i] = t
                Te1[i] = ror(t, 8)
                Te2[i] = ror(t, 16)
                Te3[i] = ror(t, 24)
                INV_S_BOX[s] = i
            }
            for (i in 0 until 256) {
                // Decryption T-table: 0e,09,0d,0b multiplied through GF(2^8).
                val s = INV_S_BOX[i]
                val s2 = xtime(s)
                val s4 = xtime(s2)
                val s8 = xtime(s4)
                val s9 = s8 xor s
                val s11 = s8 xor s2 xor s
                val s13 = s8 xor s4 xor s
                val s14 = s8 xor s4 xor s2
                val t = (s14 shl 24) or (s9 shl 16) or (s13 shl 8) or s11
                Td0[i] = t
                Td1[i] = ror(t, 8)
                Td2[i] = ror(t, 16)
                Td3[i] = ror(t, 24)
            }
        }
    }
}

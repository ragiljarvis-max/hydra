package net.hydra.tunnel.tunnel

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * Isolates the CFB split-boundary question from the VMess framing question.
 *
 * These two properties are what the round-trip test in ProtocolEncodingTest
 * actually depends on, so testing them directly says whether a failure there is
 * a cipher bug or a test bug.
 */
class VmessCfbStreamTest {

    private val key = ByteArray(16) { (it + 1).toByte() }
    private val iv = ByteArray(16) { (it * 3 + 7).toByte() }

    /** Encrypting two parts in sequence equals encrypting the join in one go. */
    @Test
    fun `split calls produce the same keystream as one call`() {
        val data = ByteArray(302) { (it * 5).toByte() }

        val oneShot = VmessCfbStream(key, iv).process(data.copyOf())

        val split = data.copyOf()
        val s = VmessCfbStream(key, iv)
        s.process(split, 0, 2)
        s.process(split, 2, 300)

        assertArrayEquals(oneShot, split)
    }

    /** Encrypt then decrypt with a fresh stream returns the plaintext. */
    @Test
    fun `round trip with a fresh stream returns the plaintext`() {
        val plain = ByteArray(300) { (it * 5).toByte() }
        val frame = ByteArray(302)
        frame[0] = (300 shr 8 and 0xFF).toByte()
        frame[1] = (300 and 0xFF).toByte()
        System.arraycopy(plain, 0, frame, 2, 300)

        VmessCfbStream(key, iv).process(frame, 0, frame.size)

        // Reader side: length first, then body.
        val r = VmessCfbStream(key, iv, encrypting = false)
        val lenBytes = frame.copyOfRange(0, 2)
        r.process(lenBytes, 0, 2)
        val len = ((lenBytes[0].toInt() and 0xFF) shl 8) or (lenBytes[1].toInt() and 0xFF)
        assertEquals(300, len)

        val body = frame.copyOfRange(2, frame.size)
        r.process(body, 0, body.size)
        assertArrayEquals(plain, body)
    }

    /**
     * Decrypting in several calls must equal decrypting in one.
     *
     * This is the regression that the older code missed: it copied the buffer
     * into the feedback register after XOR-ing it, which is right when
     * encrypting (the buffer then holds ciphertext) but wrong when decrypting
     * (the buffer holds plaintext, and the register needs the ciphertext that
     * was handed in). The two directions therefore diverged at the first block
     * boundary, byte 14 of a 16-byte block, which is exactly where a round-trip
     * over a 300-byte payload failed.
     */
    @Test
    fun `decrypting in two calls equals the JDK reference`() {
        val key = byteArrayOf(
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae.toByte(), 0xd2.toByte(), 0xa6.toByte(),
            0xab.toByte(), 0xf7.toByte(), 0x15, 0x88.toByte(), 0x09, 0xcf.toByte(),
            0x4f, 0x3c
        )
        val iv = ByteArray(16) { it.toByte() }
        val ciphertext = ByteArray(302) { ((it * 37 + 11) and 0xFF).toByte() }

        val jdk = javax.crypto.Cipher.getInstance("AES/CFB128/NoPadding").run {
            init(
                javax.crypto.Cipher.DECRYPT_MODE,
                javax.crypto.spec.SecretKeySpec(key, "AES"),
                javax.crypto.spec.IvParameterSpec(iv)
            )
            doFinal(ciphertext.copyOf())
        }

        val r = VmessCfbStream(key, iv, encrypting = false)
        val head = ciphertext.copyOfRange(0, 2)
        r.process(head, 0, 2)
        val body = ciphertext.copyOfRange(2, ciphertext.size)
        r.process(body, 0, body.size)

        assertArrayEquals(jdk.copyOfRange(2, jdk.size), body)
    }
}

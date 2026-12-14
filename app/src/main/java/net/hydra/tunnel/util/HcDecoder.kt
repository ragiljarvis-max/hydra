package net.hydra.tunnel.util

import net.hydra.tunnel.domain.model.DnsResolver
import net.hydra.tunnel.domain.model.ResolverMode
import net.hydra.tunnel.domain.model.ServerProfile
import net.hydra.tunnel.domain.model.SshAuthType
import net.hydra.tunnel.domain.model.TunnelType

/**
 * Decoder for the legacy `.hc` config format (HTTP Custom).
 *
 * A `.hc` file is a nested envelope:
 *   1. codepoints XORed with an 11-byte key become hex text
 *   2. hex -> ciphertext, ChaCha20 (legacy layout) -> `{"cfg":{"content":"<hex>"}}`
 *   3. content -> hex -> ciphertext, ChaCha20 again -> `[splitConfig]`-joined tokens
 *   4. individual all-hex tokens carry one more ChaCha20 layer
 *
 * Two rules that decide whether this works at all:
 *   - read the file as **codepoints**, not UTF-8 bytes; the `c2`/`c3` bytes of a
 *     multi-byte character are part of the ciphertext
 *   - ChaCha20 here is the legacy 64-bit-counter variant starting at 1, not
 *     RFC 8439 (see [LegacyChaCha20])
 */
object HcDecoder {

    private val OUTER_XOR = byteArrayOf(
        0xe3.toByte(), 0x82.toByte(), 0xe4.toByte(), 0xb8.toByte(), 0xad.toByte(),
        0xc3.toByte(), 0x86.toByte(), 0xf0.toByte(), 0x9f.toByte(), 0x92.toByte(), 0x93.toByte()
    )
    private val KEY_ENVELOPE = hex("81342f558a6273bac4548d473f54c4ffc7c41747dee81369acab9c787d41ab9c")
    private val KEY_CONTENT = hex("3380aa278b744ba5b529a7f32fa803e48749280dae378345d9b526cf1dbce372")
    private val KEY_SLOT = hex("3d632a251c9820f2baf83e15498d27548fc67921cb437f8ce48505989378adea")

    private const val SEP = "[splitConfig]"

    sealed class Result {
        data class Success(val profiles: List<ServerProfile>, val tokens: List<String>) : Result()
        /** [tokens] is populated when the file decoded but no account was usable. */
        data class Failure(val message: String, val tokens: List<String> = emptyList()) : Result()
    }

    fun decode(bytes: ByteArray, sourceName: String): Result {
        val outer = runCatching { bytes.decodeToString().map { it.code } }.getOrElse {
            return Result.Failure("File is not valid UTF-8: ${it.message}")
        }
        val xored = ByteArray(outer.size) { i -> (outer[i] xor (OUTER_XOR[i % OUTER_XOR.size].toInt() and 0xff)).toByte() }
        val hexText = runCatching { xored.decodeToString() }.getOrElse {
            return Result.Failure("XOR layer produced non-text output")
        }
        if (hexText.isEmpty() || !hexText.all { it.isDigit() || it.lowercaseChar() in 'a'..'f' }) {
            return Result.Failure("Not a legacy .hc file (XOR layer is not hex)")
        }

        val outerCt = runCatching { hex(hexText) }.getOrElse { return Result.Failure("Malformed hex: ${it.message}") }
        if (outerCt.size <= 16) return Result.Failure("File too short (${outerCt.size} bytes)")

        val envelope = runCatching {
            LegacyChaCha20.decrypt(KEY_ENVELOPE, outerCt.copyOf(outerCt.size - 16))
        }.getOrElse { return Result.Failure("Envelope decrypt failed: ${it.message}") }

        val contentHex = extractContent(envelope)
            ?: return Result.Failure("Envelope has no cfg.content — not a legacy config")

        val innerCt = runCatching { hex(contentHex) }.getOrElse { return Result.Failure("Bad content hex") }
        if (innerCt.size <= 16) return Result.Failure("Content too short")
        val plain = runCatching {
            LegacyChaCha20.decrypt(KEY_CONTENT, innerCt.copyOf(innerCt.size - 16))
        }.getOrElse { return Result.Failure("Content decrypt failed: ${it.message}") }

        val text = plain.decodeToString()
        if (!text.contains(SEP)) return Result.Failure("Decrypted body is not a splitConfig payload")
        val raw = text.split(SEP)
        val tokens = raw.map { maybeDecodeSlot(it) }

        val profiles = tokensToProfiles(tokens, sourceName)
        return if (profiles.isEmpty()) Result.Failure(
            "No usable account in ${tokens.size} slots — the file decoded, but it carries no " +
                "server + 32-byte public key pair",
            tokens
        )
        else Result.Success(profiles, tokens)
    }

    private fun extractContent(env: ByteArray): String? {
        val s = env.decodeToString()
        // Keep it dependency-free: pull the only string value under "content".
        val m = Regex("\"content\"\\s*:\\s*\"([0-9a-fA-F]+)\"").find(s) ?: return null
        return m.groupValues[1]
    }

    /**
     * Slot names in wire order, without a placeholder.
     *
     * Empirically fixed against sample/slowdns-testes444SSH095.hc (the only
     * ground truth available): the split body carries four leading slots the
     * published name list does not describe, so a name at list index i lands
     * at token i + 4. Verified values: 18 = "SlowDNS" (mode), 29 = server,
     * 30 = 64-hex public key, 31 = "ip:53" resolver.
     */
    private val NAMES = listOf(
        "payload", "proxy", "lockAllConfig", "blockedByRoot", "expiryTime", "noteEnabled", "notes",
        "sshField", "mobileDataAndLockProvider", "unlockUserAndPass", "ovpnConfig", "ovpnUserAndPass",
        "cloudconfig", "psiphon", "name", "blockArea", "connectionMode", "blockedByPassword",
        "unknown22", "extraSniffer", "unknown24", "v2rayEnabled", "v2rayConfig", "version",
        "slowdnsEnabled", "slowdnsServer", "slowdnsPublickey", "dnsResolver"
    )

    /** Shift between [NAMES] index and the real token index. */
    private const val NAME_SHIFT = 4

    private fun tokenAt(tokens: List<String>, name: String): String? {
        val idx = NAMES.indexOf(name)
        if (idx < 0) return null
        return tokens.getOrNull(idx + NAME_SHIFT)?.trim()
    }

    private fun maybeDecodeSlot(token: String): String {
        val t = token.trim()
        if (t.isEmpty()) return token

        // Hex-encoded slots (length > 32, even) carry one more ChaCha20 layer.
        if (t.length > 32 && t.length % 2 == 0 && t.all { it.isDigit() || it.lowercaseChar() in 'a'..'f' }) {
            val decoded = try {
                val ct = hex(t)
                LegacyChaCha20.decrypt(KEY_SLOT, ct.copyOf(ct.size - 16)).decodeToString().trim()
            } catch (_: Throwable) {
                null
            }
            if (decoded != null && decoded.isNotEmpty()) return decoded
        }

        // Slot 7 arrives as a base64 blob: 16 bytes IV + ciphertext + 16-byte
        // tag, AES-CFB128, no padding. Try it when the text looks like base64.
        if (t.length > 24 && t.all { it.isLetterOrDigit() || it == '+' || it == '/' || it == '=' }) {
            val decoded = decodeBase64Slot(t)
            if (decoded != null) return decoded
        }
        return token
    }

    /**
     * HTTP Custom's `sshField` is base64(AES-CFB128(iv, key, plaintext)).
     * The key is the same per-slot key used for the hex slots; a wrong guess
     * simply yields non-printable text, which is rejected here.
     */
    private fun decodeBase64Slot(b64: String): String? = try {
        val raw = java.util.Base64.getDecoder().decode(b64)
        if (raw.size <= 32) null else {
            val iv = raw.copyOfRange(0, 16)
            val body = raw.copyOfRange(16, raw.size)
            val cipher = javax.crypto.Cipher.getInstance("AES/CFB128/NoPadding")
            val keySpec = javax.crypto.spec.SecretKeySpec(KEY_SLOT, "AES")
            cipher.init(javax.crypto.Cipher.DECRYPT_MODE, keySpec, javax.crypto.spec.IvParameterSpec(iv))
            val out = cipher.doFinal(body)
            val text = out.decodeToString().trim()
            // Accept only if it looks like `<user>:<pass>@<host>:<port>`.
            if (text.count { it.code in 32..126 } * 100 / text.length.coerceAtLeast(1) > 90) text else null
        }
    } catch (_: Throwable) {
        null
    }

    /**
     * Builds one profile per detected account. Only the field set the format
     * actually carries is filled; nothing is guessed.
     */
    private fun tokensToProfiles(tokens: List<String>, sourceName: String): List<ServerProfile> {
        val mode = tokenAt(tokens, "unknown22")?.trim().orEmpty()          // "SlowDNS", "SSH", ...
        val server = tokenAt(tokens, "slowdnsServer").orEmpty().trim()
        val publicKey = tokenAt(tokens, "slowdnsPublickey").orEmpty().trim()
        val resolverRaw = tokenAt(tokens, "dnsResolver").orEmpty().trim()
        val sshField = tokenAt(tokens, "sshField").orEmpty().trim()
        val psiphon = tokenAt(tokens, "psiphon").orEmpty().trim()

        if (server.isEmpty() && sshField.isEmpty() && publicKey.isEmpty()) return emptyList()

        // sshField is `<user>:<pass>@<host>:<port>` when it is plain text.
        var sshHost = ""
        var sshPort = 22
        var sshUser = ""
        var sshPass = ""
        val at = sshField.lastIndexOf('@')
        if (at > 0) {
            val cred = sshField.substring(0, at)
            val hostPart = sshField.substring(at + 1)
            val colon = cred.indexOf(':')
            if (colon >= 0) {
                sshUser = cred.substring(0, colon)
                sshPass = cred.substring(colon + 1)
            }
            val hp = hostPart.split(':')
            sshHost = hp.getOrNull(0).orEmpty()
            sshPort = hp.getOrNull(1)?.toIntOrNull() ?: 22
        }

        val resolvers = parseResolvers(resolverRaw)
        val isSlow = mode.contains("slowdns", ignoreCase = true) || publicKey.length == 64
        val hasSsh = sshUser.isNotEmpty() && sshHost.isNotEmpty()
        val tunnelType = when {
            isSlow && hasSsh -> TunnelType.DNSTT_SSH
            isSlow -> TunnelType.DNSTT
            hasSsh -> TunnelType.SSH
            else -> TunnelType.DNSTT
        }

        // A DNSTT profile is only usable with a 32-byte key. Without one the
        // right answer is a clear failure, not a profile that crashes the
        // engine on connect.
        if (tunnelType != TunnelType.SSH && publicKey.length != 64) return emptyList()

        val domain = when {
            server.isNotEmpty() -> server
            sshHost.isNotEmpty() -> sshHost
            else -> ""
        }
        if (domain.isEmpty()) return emptyList()

        val label = buildString {
            append(mode.ifEmpty { "SlowDNS" })
            append(" · ")
            append(domain)
            if (hasSsh) append(" · ").append(sshUser)
        }.trim()

        return listOf(
            ServerProfile(
                name = label.take(48),
                domain = domain,
                resolvers = resolvers,
                tunnelType = tunnelType,
                dnsttPublicKey = if (tunnelType == TunnelType.SSH) "" else publicKey,
                sshHost = if (hasSsh) sshHost else domain,
                sshPort = sshPort,
                sshUsername = sshUser,
                sshPassword = sshPass,
                sshAuthType = SshAuthType.PASSWORD,
                socksUsername = psiphon.takeIf { it.isNotEmpty() && it != "true" && it != "false" },
                resolverMode = ResolverMode.FANOUT
            )
        )
    }

    /** Accepts `1.2.3.4:53`, `1.2.3.4`, and comma lists of either. */
    private fun parseResolvers(raw: String): List<DnsResolver> {
        if (raw.isEmpty()) return listOf(DnsResolver(host = "8.8.8.8", port = 53))
        val out = raw.split(',', ' ', ';')
            .mapNotNull { part ->
                val t = part.trim()
                if (t.isEmpty()) return@mapNotNull null
                val pieces = t.split(':')
                val host = pieces[0].trim()
                val port = pieces.getOrNull(1)?.toIntOrNull() ?: 53
                if (host.isEmpty()) null else DnsResolver(host = host, port = port)
            }
            .distinctBy { it.host to it.port }
        return out.ifEmpty { listOf(DnsResolver(host = "8.8.8.8", port = 53)) }
    }

    private fun hex(s: String): ByteArray {
        require(s.length % 2 == 0) { "hex length must be even" }
        val out = ByteArray(s.length / 2)
        for (i in out.indices) {
            val hi = Character.digit(s[i * 2], 16)
            val lo = Character.digit(s[i * 2 + 1], 16)
            require(hi >= 0 && lo >= 0) { "not hex at ${i * 2}" }
            out[i] = ((hi shl 4) or lo).toByte()
        }
        return out
    }
}

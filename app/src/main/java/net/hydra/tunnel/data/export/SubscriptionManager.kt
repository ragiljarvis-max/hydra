package net.hydra.tunnel.data.export

import net.hydra.tunnel.domain.model.TunnelType
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URL
import android.util.Base64

/**
 * Fetches a subscription feed (a list of share URIs, plain or base64) and turns
 * it into one active account per supported protocol.
 *
 * The example feed is https://github.com/Au1rxx/free-vpn-subscriptions
 * (`output/v2ray-base64.txt`), which is refreshed hourly. Only protocols HYDRA
 * can actually run are kept: VLESS, VMess, Trojan. Shadowsocks and Hysteria2
 * entries are ignored.
 *
 * "Active" is decided by a TCP connect probe: of the candidates for a protocol
 * the first one whose server:port accepts a connection is chosen. Rotate
 * advances to the next candidate, so a dead node can be replaced without
 * waiting for the feed to update.
 */
object SubscriptionManager {

    const val EXAMPLE_URL =
        "https://github.com/Au1rxx/free-vpn-subscriptions/raw/main/output/v2ray-base64.txt"

    private const val PREFS = "hydra_subscriptions"
    private const val PROBE_TIMEOUT_MS = 1200
    private const val MAX_PROBES = 6

    const val KEY_VLESS = "vless"
    const val KEY_VMESS = "vmess"
    const val KEY_TROJAN = "trojan"

    data class Pool(
        val url: String = "",
        val vless: List<String> = emptyList(),
        val vmess: List<String> = emptyList(),
        val trojan: List<String> = emptyList(),
        val idxVless: Int = 0,
        val idxVmess: Int = 0,
        val idxTrojan: Int = 0
    ) {
        fun forType(key: String): List<String> = when (key) {
            KEY_VLESS -> vless
            KEY_VMESS -> vmess
            KEY_TROJAN -> trojan
            else -> emptyList()
        }

        fun indexFor(key: String): Int = when (key) {
            KEY_VLESS -> idxVless
            KEY_VMESS -> idxVmess
            KEY_TROJAN -> idxTrojan
            else -> 0
        }

        fun withIndex(key: String, value: Int): Pool = when (key) {
            KEY_VLESS -> copy(idxVless = value)
            KEY_VMESS -> copy(idxVmess = value)
            KEY_TROJAN -> copy(idxTrojan = value)
            else -> this
        }
    }

    /** Downloads the feed. Returns null on any network error (offline, 404, timeout). */
    fun fetch(url: String): String? = runCatching {
        val conn = (URL(url).openConnection() as HttpURLConnection).apply {
            connectTimeout = 8000
            readTimeout = 12000
            instanceFollowRedirects = true
            setRequestProperty("User-Agent", "HYDRA/subscription")
        }
        try {
            if (conn.responseCode !in 200..299) return null
            conn.inputStream.use { input ->
                val out = ByteArrayOutputStream()
                input.copyTo(out)
                out.toString("UTF-8")
            }
        } finally {
            conn.disconnect()
        }
    }.getOrNull()

    /** Feed may be plain URI lines or a base64 blob of URI lines. */
    fun decodeFeed(raw: String): List<String> {
        val trimmed = raw.trim()
        val body = if (!trimmed.contains("://")) {
            runCatching { String(Base64.decode(trimmed, Base64.DEFAULT), Charsets.UTF_8) }
                .getOrElse { trimmed }
        } else trimmed
        return body.lines().map { it.trim() }.filter { it.contains("://") }
    }

    /** Splits the feed into per-protocol candidate lists (order preserved). */
    fun buildPool(url: String, lines: List<String>): Pool {
        val vless = mutableListOf<String>()
        val vmess = mutableListOf<String>()
        val trojan = mutableListOf<String>()
        for (line in lines) {
            when {
                line.startsWith("vless://", ignoreCase = true) -> vless.add(line)
                line.startsWith("vmess://", ignoreCase = true) -> vmess.add(line)
                line.startsWith("trojan://", ignoreCase = true) -> trojan.add(line)
            }
        }
        return Pool(url, vless, vmess, trojan)
    }

    /** "host:port" of a share URI, or null when it cannot be determined. */
    fun hostPort(uri: String): Pair<String, Int>? {
        return runCatching {
            if (uri.startsWith("vmess://", ignoreCase = true)) {
                // vmess://<base64 json with add / port>
                val b64 = uri.removePrefix("vmess://").substringBefore('#')
                val json = JSONObject(String(Base64.decode(b64, Base64.DEFAULT), Charsets.UTF_8))
                val host = json.optString("add")
                val port = json.optInt("port", 443)
                if (host.isBlank()) null else host to port
            } else {
                // scheme://user@host:port?...#fragment
                val afterScheme = uri.substringAfter("://")
                val authority = afterScheme.substringBefore('?').substringBefore('#')
                val hostPort = authority.substringAfterLast('@', authority)
                val host: String
                val portStr: String
                if (hostPort.startsWith("[")) {
                    val close = hostPort.indexOf(']')
                    host = hostPort.substring(1, close)
                    portStr = hostPort.substring(close + 1).removePrefix(":")
                } else {
                    host = hostPort.substringBeforeLast(':')
                    portStr = hostPort.substringAfterLast(':', "443")
                }
                val port = portStr.toIntOrNull() ?: 443
                if (host.isBlank()) null else host to port
            }
        }.getOrNull()
    }

    private fun reachable(uri: String): Boolean {
        val hp = hostPort(uri) ?: return false
        return runCatching {
            Socket().use { s ->
                s.connect(InetSocketAddress(hp.first, hp.second), PROBE_TIMEOUT_MS)
            }
            true
        }.getOrDefault(false)
    }

    /**
     * Picks the candidate to use for one protocol: starts at [startIndex] and
     * probes up to [MAX_PROBES] entries, returning the first reachable one.
     * Falls back to the candidate at [startIndex] when none answers (the
     * tunnel itself may still work where a raw TCP probe failed).
     */
    fun pickActive(candidates: List<String>, startIndex: Int): Pair<String, Int>? {
        if (candidates.isEmpty()) return null
        val n = candidates.size
        var probed = 0
        var i = startIndex.mod(n)
        while (probed < minOf(MAX_PROBES, n)) {
            val uri = candidates[i]
            if (reachable(uri)) return uri to i
            i = (i + 1) % n
            probed++
        }
        return candidates[startIndex.mod(n)] to startIndex.mod(n)
    }

    // ── Persistence: candidate pools live in SharedPreferences ──────────

    fun savePool(context: android.content.Context, folderId: Long, pool: Pool) {
        val json = JSONObject().apply {
            put("url", pool.url)
            put("vless", JSONArray(pool.vless))
            put("vmess", JSONArray(pool.vmess))
            put("trojan", JSONArray(pool.trojan))
            put("idxVless", pool.idxVless)
            put("idxVmess", pool.idxVmess)
            put("idxTrojan", pool.idxTrojan)
        }
        context.getSharedPreferences(PREFS, android.content.Context.MODE_PRIVATE)
            .edit().putString(folderId.toString(), json.toString()).apply()
    }

    fun loadPool(context: android.content.Context, folderId: Long): Pool? {
        val raw = context.getSharedPreferences(PREFS, android.content.Context.MODE_PRIVATE)
            .getString(folderId.toString(), null) ?: return null
        return runCatching {
            val o = JSONObject(raw)
            fun arr(key: String): List<String> {
                val a = o.optJSONArray(key) ?: return emptyList()
                return (0 until a.length()).map { a.optString(it) }
            }
            Pool(
                url = o.optString("url", ""),
                vless = arr("vless"), vmess = arr("vmess"), trojan = arr("trojan"),
                idxVless = o.optInt("idxVless", 0),
                idxVmess = o.optInt("idxVmess", 0),
                idxTrojan = o.optInt("idxTrojan", 0)
            )
        }.getOrNull()
    }

    fun clearPool(context: android.content.Context, folderId: Long) {
        context.getSharedPreferences(PREFS, android.content.Context.MODE_PRIVATE)
            .edit().remove(folderId.toString()).apply()
    }

    /** Maps a pool key to the app's tunnel type, or null when unsupported. */
    fun tunnelTypeForKey(key: String): TunnelType? = when (key) {
        KEY_VLESS -> TunnelType.VLESS
        KEY_VMESS -> TunnelType.VMESS
        KEY_TROJAN -> TunnelType.TROJAN
        else -> null
    }
}

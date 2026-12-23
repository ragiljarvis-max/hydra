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
/** Sentinel folder id of the built-in "subs" tree; never a row in `folders`. */
const val SUBSCRIPTION_SUBS_FOLDER_ID = -1L

object SubscriptionManager {

    const val EXAMPLE_URL =
        "https://github.com/Au1rxx/free-vpn-subscriptions/raw/main/output/v2ray-base64.txt"


    /** Mirrors the built-in free subscription list from the Yuki project. */
    data class Builtin(val name: String, val url: String)

    val BUILTINS: List<Builtin> = listOf(
        Builtin("V2Ray Aggregator (all)", "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/sub_merge.txt"),
        Builtin("V2Ray Aggregator (SS)", "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/splitted/ss.txt"),
        Builtin("V2Ray Aggregator (Trojan)", "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/splitted/trojan.txt"),
        Builtin("V2Ray Aggregator (VMess)", "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/splitted/vmess.txt"),
        Builtin("Shadowsocks Aggregator (all)", "https://raw.githubusercontent.com/mahdibland/ShadowsocksAggregator/master/sub/sub_merge.txt"),
        Builtin("Shadowsocks Aggregator (Eternity)", "https://raw.githubusercontent.com/mahdibland/ShadowsocksAggregator/master/Eternity.txt"),
        Builtin("Free-Servers", "https://raw.githubusercontent.com/Pawdroid/Free-servers/main/sub"),
        Builtin("V2ray Subscription (RU)", "https://raw.githubusercontent.com/3inker/v2ray-subscription/main/subs/all_ru.txt"),
        Builtin("V2ray Subscription (INTL)", "https://raw.githubusercontent.com/3inker/v2ray-subscription/main/subs/all_not_ru.txt"),
        Builtin("Free VPN Subscriptions (base64)", "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/v2ray-base64.txt"),
        Builtin("freefq/free", "https://raw.githubusercontent.com/freefq/free/master/v2"),
        Builtin("PSG config", "https://raw.githubusercontent.com/itsyebekhe/PSG/main/config.txt"),
        Builtin("Port-based V2Ray (VMess)", "https://raw.githubusercontent.com/hamedcode/port-based-v2ray-configs/main/sub/vmess.txt"),
        Builtin("Port-based V2Ray (VLess)", "https://raw.githubusercontent.com/hamedcode/port-based-v2ray-configs/main/sub/vless.txt"),
        Builtin("Port-based V2Ray (SS)", "https://raw.githubusercontent.com/hamedcode/port-based-v2ray-configs/main/sub/ss.txt"),
        Builtin("Port-based V2Ray (Trojan)", "https://raw.githubusercontent.com/hamedcode/port-based-v2ray-configs/main/sub/trojan.txt"),
        Builtin("SS-Collector (all)", "https://raw.githubusercontent.com/lagzian/SS-Collector/main/configs/subscription-all.b64"),
        Builtin("MatinGhanbari V2ray (all)", "https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/v2ray/all_sub.txt"),
        Builtin("V2ray Nodes (v2raynnodes)", "https://raw.githubusercontent.com/v2raynnodes/v2rayfree/main/v2ray.txt"),
        Builtin("Ruk1ng001 freeSub", "https://raw.githubusercontent.com/Ruk1ng001/freeSub/main/v2ray"),
        Builtin("morpheusadam V2ray (best)", "https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/best.txt"),
        Builtin("mfuu FreeProxies", "https://raw.githubusercontent.com/mfuu/FreeProxies/master/sub"),
        Builtin("mfuu v2ray", "https://raw.githubusercontent.com/mfuu/v2ray/master/sub"),
        Builtin("ermaoz get_subscribe", "https://raw.githubusercontent.com/ermaozi/get_subscribe/main/subscribe/v2ray.txt"),
        Builtin("free18 v2ray", "https://raw.githubusercontent.com/free18/v2ray/main/v.txt"),
        Builtin("NiREvil SSTime", "https://raw.githubusercontent.com/NiREvil/vless/main/sub/SSTime"),
        Builtin("barry-far V2ray (all)", "https://raw.githubusercontent.com/barry-far/V2ray-config/main/All_Configs_Sub.txt"),
        Builtin("awesome-vpn (all)", "https://raw.githubusercontent.com/awesome-vpn/awesome-vpn/master/all"),
        Builtin("0xRadikal verified", "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/verified/configs_base64.txt"),
        Builtin("Telegram Collector (Reality)", "https://raw.githubusercontent.com/yaney01/telegram-collector/main/protocols/reality"),
        Builtin("Telegram Collector (VLess)", "https://raw.githubusercontent.com/yaney01/telegram-collector/main/protocols/vless"),
        Builtin("Telegram Collector (VMess)", "https://raw.githubusercontent.com/yaney01/telegram-collector/main/protocols/vmess"),
        Builtin("Telegram Collector (Trojan)", "https://raw.githubusercontent.com/yaney01/telegram-collector/main/protocols/trojan"),
        Builtin("Telegram Collector (SS)", "https://raw.githubusercontent.com/yaney01/telegram-collector/main/protocols/shadowsocks"),
        Builtin("Telegram Collector (Hysteria)", "https://raw.githubusercontent.com/yaney01/telegram-collector/main/protocols/hysteria"),
        Builtin("kobabi vless", "https://raw.githubusercontent.com/liketolivefree/kobabi/main/sub.txt"),
        Builtin("SoliSpirit v2ray", "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/all_configs.txt"),
        Builtin("WLget V2Ray (64)", "https://raw.githubusercontent.com/WLget/V2Ray_configs_64/master/ConfigSub_list.txt"),
        Builtin("free-nodes zhuhaiuk", "https://raw.githubusercontent.com/zhuhaiuk/free-nodes/main/nodes.txt"),
        Builtin("ermaoz clash", "https://raw.githubusercontent.com/ermaozi/get_subscribe/main/subscribe/clash.yml")
    )

    private const val PREFS = "hydra_subscriptions"
    private const val PROBE_TIMEOUT_MS = 1200
    private const val MAX_PROBES = 6

    const val KEY_VLESS = "vless"
    const val KEY_VMESS = "vmess"
    const val KEY_TROJAN = "trojan"
    const val KEY_SHADOWSOCKS = "shadowsocks"

    data class Pool(
        val url: String = "",
        val vless: List<String> = emptyList(),
        val vmess: List<String> = emptyList(),
        val trojan: List<String> = emptyList(),
        val shadowsocks: List<String> = emptyList(),
        val idxVless: Int = 0,
        val idxVmess: Int = 0,
        val idxTrojan: Int = 0,
        val idxShadowsocks: Int = 0
    ) {
        fun forType(key: String): List<String> = when (key) {
            KEY_VLESS -> vless
            KEY_VMESS -> vmess
            KEY_TROJAN -> trojan
            KEY_SHADOWSOCKS -> shadowsocks
            else -> emptyList()
        }

        fun indexFor(key: String): Int = when (key) {
            KEY_VLESS -> idxVless
            KEY_VMESS -> idxVmess
            KEY_TROJAN -> idxTrojan
            KEY_SHADOWSOCKS -> idxShadowsocks
            else -> 0
        }

        fun withIndex(key: String, value: Int): Pool = when (key) {
            KEY_VLESS -> copy(idxVless = value)
            KEY_VMESS -> copy(idxVmess = value)
            KEY_TROJAN -> copy(idxTrojan = value)
            KEY_SHADOWSOCKS -> copy(idxShadowsocks = value)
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
        val shadowsocks = mutableListOf<String>()
        for (line in lines) {
            when {
                line.startsWith("vless://", ignoreCase = true) -> vless.add(line)
                line.startsWith("vmess://", ignoreCase = true) -> vmess.add(line)
                line.startsWith("trojan://", ignoreCase = true) -> trojan.add(line)
                line.startsWith("ss://", ignoreCase = true) -> shadowsocks.add(line)
            }
        }
        return Pool(url, vless, vmess, trojan, shadowsocks)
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
            put("shadowsocks", JSONArray(pool.shadowsocks))
            put("idxVless", pool.idxVless)
            put("idxVmess", pool.idxVmess)
            put("idxTrojan", pool.idxTrojan)
            put("idxShadowsocks", pool.idxShadowsocks)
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
                shadowsocks = arr("shadowsocks"),
                idxVless = o.optInt("idxVless", 0),
                idxVmess = o.optInt("idxVmess", 0),
                idxTrojan = o.optInt("idxTrojan", 0),
                idxShadowsocks = o.optInt("idxShadowsocks", 0)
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
        KEY_SHADOWSOCKS -> TunnelType.SHADOWSOCKS
        else -> null
    }
}

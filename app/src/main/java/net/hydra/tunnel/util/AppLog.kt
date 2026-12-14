package net.hydra.tunnel.util

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

data class LogEntry(val id: Long, val raw: String, val level: Char)

/**
 * In-memory log buffer that wraps [android.util.Log].
 *
 * Every call forwards to the real Android logger AND appends to a ring buffer
 * that the debug-log UI can observe without spawning a `logcat` process
 * (which triggers Google Play Protect).
 *
 * Usage: replace `import android.util.Log` with
 *        `import net.hydra.tunnel.util.AppLog as Log`
 * — no other code changes needed.
 */
object AppLog {
    private const val MAX_LINES = 5000
    private val nextId = AtomicLong(0)
    private val buffer = ArrayDeque<LogEntry>()

    /** When true, sensitive config details are redacted from the in-app log buffer. */
    @Volatile var redactSensitive = false

    // Lazy snapshot — only rebuilt when the debug sheet is open (observerCount > 0).
    private val _lines = MutableStateFlow<List<LogEntry>>(emptyList())
    val lines: StateFlow<List<LogEntry>> = _lines.asStateFlow()

    // Track whether anyone is observing so we skip work when not needed.
    @Volatile var observerCount = 0
        private set

    // Dirty flag: set by append(), cleared by flush().
    // Avoids creating an ArrayList copy on every single log call — instead
    // the UI polls via flushIfDirty() on each collection (every frame).
    private val dirty = AtomicBoolean(false)

    private val dateFormat = object : ThreadLocal<SimpleDateFormat>() {
        override fun initialValue() = SimpleDateFormat("MM-dd HH:mm:ss.SSS", Locale.US)
    }

    private fun append(level: Char, tag: String, msg: String) {
        val id = nextId.getAndIncrement()
        // Always format the timestamp now: an unobserving buffer used to skip it,
        // which made the exported file useless for ordering events.
        val ts = dateFormat.get()!!.format(Date())
        val entry = LogEntry(id, "$ts $level/$tag: $msg", level)
        synchronized(buffer) {
            buffer.addLast(entry)
            while (buffer.size > MAX_LINES) buffer.removeFirst()
        }
        if (observerCount > 0) {
            dirty.set(true)
        }
        writeToFile(entry.raw)
    }

    /**
     * Copy the buffer to the StateFlow if anything changed since the last flush.
     * Called by the debug sheet on a periodic timer (~100ms) so we batch many
     * rapid log calls into a single ArrayList copy + recomposition.
     */
    fun flushIfDirty() {
        if (dirty.compareAndSet(true, false)) {
            synchronized(buffer) {
                _lines.value = ArrayList(buffer)
            }
        }
    }

    /** Call from debug sheet onStart/onStop to enable/disable snapshots. */
    fun addObserver() {
        observerCount++
        // Immediately snapshot current buffer for new observer
        synchronized(buffer) {
            _lines.value = ArrayList(buffer)
        }
    }

    fun removeObserver() {
        observerCount = (observerCount - 1).coerceAtLeast(0)
    }

    /** Tags whose messages contain sensitive config details (hosts, ports, credentials). */
    private val SENSITIVE_TAGS = setOf(
        "HevSocks5Tunnel",
        "SlipstreamSocksBridge",
        "DnsttSocksBridge",
        "SshTunnelBridge",
        "SlipNetVpnService",
        "NaiveSocksBridge",
        "TorSocksBridge",
        "SlipstreamBridge",
        "DnsttBridge",
        "NaiveBridge",
        "VpnRepositoryImpl",
        "VaydnsBridge",
        "SoarBridge",
        "DnsResolverProber",
        "DohBridge",
        "HttpProxyServer",
        "ProxyHttpConnect",
        "ProxyWebSocket",
        "TlsSocketFactory",
        "NaiveSocksProxy",
        "PayloadSocketFactory",
        "DomainRouter",
        "DnsDoHProxy"
    )

    /** Tag prefixes for dynamic tags (e.g. SshTunnel[default], Socks5Proxy[0]). */
    private val SENSITIVE_TAG_PREFIXES = arrayOf("SshTunnel[", "Socks5Proxy[")

    /**
     * Check if this log line should be redacted from the in-app buffer.
     * For locked profiles, all messages from sensitive tags are suppressed
     * (still forwarded to Android logcat which requires ADB access).
     */
    private fun shouldRedact(tag: String): Boolean {
        if (!redactSensitive) return false
        if (tag in SENSITIVE_TAGS) return true
        return SENSITIVE_TAG_PREFIXES.any { tag.startsWith(it) }
    }

    fun v(tag: String, msg: String): Int {
        if (!shouldRedact(tag)) append('V', tag, msg)
        return android.util.Log.v(tag, msg)
    }

    fun d(tag: String, msg: String): Int {
        if (!shouldRedact(tag)) append('D', tag, msg)
        return android.util.Log.d(tag, msg)
    }

    fun i(tag: String, msg: String): Int {
        if (!shouldRedact(tag)) append('I', tag, msg)
        return android.util.Log.i(tag, msg)
    }

    fun w(tag: String, msg: String): Int {
        if (!shouldRedact(tag)) append('W', tag, msg)
        return android.util.Log.w(tag, msg)
    }

    @JvmStatic
    fun w(tag: String, msg: String, tr: Throwable?): Int {
        if (!shouldRedact(tag)) append('W', tag, if (tr != null) "$msg\n${tr.stackTraceToString()}" else msg)
        return android.util.Log.w(tag, msg, tr)
    }

    fun e(tag: String, msg: String): Int {
        if (!shouldRedact(tag)) append('E', tag, msg)
        return android.util.Log.e(tag, msg)
    }

    @JvmStatic
    fun e(tag: String, msg: String, tr: Throwable?): Int {
        if (!shouldRedact(tag)) append('E', tag, if (tr != null) "$msg\n${tr.stackTraceToString()}" else msg)
        return android.util.Log.e(tag, msg, tr)
    }

    fun clear() {
        synchronized(buffer) {
            buffer.clear()
            _lines.value = emptyList()
        }
    }

    /**
     * A copy of the current buffer, for the crash handler.
     *
     * Unlike [lines] this never depends on an observer being registered: when
     * the process is dying there is no UI to subscribe, and those last lines are
     * exactly what the report needs.
     */
    fun snapshot(): List<LogEntry> = synchronized(buffer) { ArrayList(buffer) }

    // ---- Persistent file log -------------------------------------------------
    // The ring buffer dies with the process, so a native crash that aborts the
    // app leaves nothing behind. Every line is mirrored to a daily file, and the
    // crash report attaches the tail of it. Only enabled when the user turns on
    // debug logging, because writing every line costs battery.
    @Volatile private var fileLogging = false
    @Volatile private var logDir: java.io.File? = null
    private val fileLock = Any()
    private const val MAX_LOG_FILES = 7
    private const val MAX_LOG_BYTES = 4L * 1024 * 1024

    /** Enable file logging. [dir] is usually `filesDir/logs`. */
    fun enableFileLogging(dir: java.io.File) {
        fileLogging = true
        logDir = dir.apply { mkdirs() }
        pruneOldLogs()
    }

    fun disableFileLogging() {
        fileLogging = false
    }

    private fun writeToFile(line: String) {
        if (!fileLogging) return
        val dir = logDir ?: return
        // Writes happen on the logging thread, which is never the UI thread for
        // the tunnel code; failures are swallowed because a logging problem must
        // not become an app problem.
        runCatching {
            synchronized(fileLock) {
                val day = SimpleDateFormat("yyyyMMdd", Locale.US).format(Date())
                val f = java.io.File(dir, "hydra-$day.log")
                if (f.exists() && f.length() > MAX_LOG_BYTES) {
                    // Rotate: keep one previous file for the day.
                    val old = java.io.File(dir, "hydra-$day.1.log")
                    if (old.exists()) old.delete()
                    f.renameTo(old)
                }
                f.appendText(line + "\n")
            }
        }
    }

    private fun pruneOldLogs() {
        runCatching {
            val dir = logDir ?: return
            dir.listFiles { f -> f.name.startsWith("hydra-") && f.name.endsWith(".log") }
                ?.sortedByDescending { it.lastModified() }
                ?.drop(MAX_LOG_FILES)
                ?.forEach { it.delete() }
        }
    }

    /** Tail of the current day's log file, newest last. Empty when disabled. */
    fun fileTail(maxBytes: Int = 256 * 1024): String = runCatching {
        val dir = logDir ?: return ""
        val day = SimpleDateFormat("yyyyMMdd", Locale.US).format(Date())
        val f = java.io.File(dir, "hydra-$day.log").takeIf { it.exists() } ?: return ""
        val text = f.readText()
        if (text.length <= maxBytes) text else text.takeLast(maxBytes)
    }.getOrDefault("")

    /** First line written this session, used to prove the file log works. */
    fun logFilePath(): String? = runCatching {
        val dir = logDir ?: return null
        val day = SimpleDateFormat("yyyyMMdd", Locale.US).format(Date())
        java.io.File(dir, "hydra-$day.log").absolutePath
    }.getOrNull()
}

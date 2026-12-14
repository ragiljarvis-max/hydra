package net.hydra.tunnel.util

import android.content.ContentValues
import android.content.Context
import android.os.Build
import android.os.Environment
import android.provider.MediaStore
import android.util.Log
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Installs the native signal handler, so a SIGSEGV or SIGABRT in the Rust or Go
 * tunnel code leaves a file behind.
 *
 * A Java UncaughtExceptionHandler covers neither case: those signals kill the
 * process before the JVM gets a say, which is why a crash there produced no
 * report and an empty debug log.
 *
 * The library is optional. If it is missing (a build without the native module,
 * or a device whose ABI was not built) the app still runs, and this returns
 * false rather than throwing.
 */
object NativeCrashLogger {

    private const val TAG = "NativeCrashLogger"
    private const val LIB = "hydra-crash"

    /** Public Downloads folder, so a file manager finds the report without adb. */
    const val DOWNLOAD_DIR = "hydra-crash"

    private const val PREFS = "native_crash_publish"
    private const val KEY_LAST_PUBLISHED = "last_published"

    @Volatile private var loaded = false

    /** Writes to files/crash/native-crash.txt and the external crash dir. */
    fun install(context: Context): Boolean {
        if (loaded) return true
        val privatePath = File(File(context.filesDir, "crash"), "native-crash.txt")
            .apply { parentFile?.mkdirs() }
            .absolutePath
        val externalPath = runCatching {
            context.getExternalFilesDir(null)?.let { ext ->
                File(File(ext, "crash"), "native-crash.txt").apply { parentFile?.mkdirs() }.absolutePath
            }
        }.getOrNull() ?: ""

        loaded = runCatching {
            System.loadLibrary(LIB)
            install(privatePath, externalPath)
            Log.i(TAG, "Native crash handler installed")
            true
        }.getOrElse { t ->
            // Common causes, all of which used to be invisible: the class was
            // resolved from a dex that was not loaded yet, or the device ABI has
            // no libhydra-crash.so.
            Log.w(TAG, "Native crash handler unavailable: ${t.javaClass.name}: ${t.message}")
            false
        }
        return loaded
    }

    /**
     * Records whether the handler installed, where, and why not.
     *
     * "No crash file appeared" is ambiguous on its own: it can mean the process
     * died before reaching the handler, or that the handler was never installed.
     * This line is what separates the two, and it is the first thing the debug
     * log screen shows.
     */
    fun recordInstallStatus(context: Context, where: String, ok: Boolean, detail: String? = null) {
        runCatching {
            val f = File(File(context.filesDir, "crash"), "handler-status.txt")
            f.parentFile?.mkdirs()
            val stamp = SimpleDateFormat("yyyy-MM-dd HH:mm:ss.SSS", Locale.US).format(Date())
            val line = buildString {
                append("$stamp  $where  installed=$ok")
                append("  abi=${Build.SUPPORTED_ABIS.firstOrNull() ?: "?"}")
                append("  sdk=${Build.VERSION.SDK_INT}")
                if (detail != null) append("  detail=$detail")
                appendLine()
            }
            f.appendText(line)
        }
    }

    /** Last recorded install status, for the debug log screen. */
    fun readInstallStatus(context: Context): String? = runCatching {
        File(File(context.filesDir, "crash"), "handler-status.txt")
            .takeIf { it.exists() }?.readText()
    }.getOrNull()

    /** True when a native crash was recorded by a previous run. */
    fun hasReport(context: Context): Boolean = reportFile(context)?.exists() == true

    fun readReport(context: Context): String? =
        runCatching { reportFile(context)?.takeIf { it.exists() }?.readText() }.getOrNull()

    fun clearReport(context: Context) {
        runCatching { reportFile(context)?.delete() }
    }

    /**
     * Copies the native report from the private directory into
     * `Download/hydra-crash/` on the next launch.
     *
     * The handler itself cannot do this: it may only use async-signal-safe
     * calls, and MediaStore is not one of them. Without this step the handler
     * writes a file the user can never reach, which looks exactly like
     * "the crashlog never appeared".
     */
    fun publishPendingReport(context: Context) {
        val text = readAnyReport(context)?.takeIf { it.isNotBlank() } ?: return
        if (text == lastPublished(context)) return
        runCatching {
            val name = "hydra-native-crash-${stamp()}.txt"
            val body = buildString {
                appendLine(text)
                appendLine()
                appendLine("==== CONTEXT ====")
                appendLine("version : ${net.hydra.tunnel.BuildConfig.VERSION_NAME} (code ${net.hydra.tunnel.BuildConfig.VERSION_CODE})")
                appendLine("device  : ${Build.MANUFACTURER} ${Build.MODEL}")
                appendLine("android : ${Build.VERSION.RELEASE} (SDK ${Build.VERSION.SDK_INT})")
                appendLine("abi     : ${Build.SUPPORTED_ABIS.firstOrNull() ?: "?"}")
                appendLine()
                appendLine("==== SESSION DETAIL (credentials masked) ====")
                append(SessionDetails.describe(context))
                appendLine()
                appendLine("==== APP LOG ====")
                val lines = AppLog.snapshot()
                if (lines.isEmpty()) appendLine("(empty)") else lines.forEach { appendLine(it.raw) }
            }
            if (writeToDownloads(context, name, body)) {
                context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                    .edit().putString(KEY_LAST_PUBLISHED, text).apply()
                Log.i(TAG, "Native crash report published to Download/$DOWNLOAD_DIR/$name")
            }
        }.onFailure { Log.w(TAG, "Could not publish native report: ${it.message}") }
    }

    /**
     * Writes a session detail file on demand from the debug log screen: the
     * last connect attempt with credentials masked, plus the in-app log.
     */
    fun exportSessionDetails(context: Context): File? = runCatching {
        val name = "hydra-session-${stamp()}.txt"
        val body = buildString {
            appendLine("==== HYDRA SESSION DETAIL ====")
            appendLine("exported: ${stamp()}")
            appendLine("version : ${net.hydra.tunnel.BuildConfig.VERSION_NAME} (code ${net.hydra.tunnel.BuildConfig.VERSION_CODE})")
            appendLine("device  : ${Build.MANUFACTURER} ${Build.MODEL}")
            appendLine("android : ${Build.VERSION.RELEASE} (SDK ${Build.VERSION.SDK_INT})")
            appendLine("abi     : ${Build.SUPPORTED_ABIS.firstOrNull() ?: "?"}")
            appendLine("------------------------------")
            append(SessionDetails.describe(context))
            appendLine()
            appendLine("==== APP LOG ====")
            val lines = AppLog.snapshot()
            if (lines.isEmpty()) appendLine("(empty)") else lines.forEach { appendLine(it.raw) }
        }
        if (writeToDownloads(context, name, body)) {
            File(Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS), "$DOWNLOAD_DIR/$name")
        } else {
            val dir = File(context.getExternalFilesDir(null) ?: context.filesDir, DOWNLOAD_DIR).apply { mkdirs() }
            File(dir, name).apply { writeText(body) }
        }
    }.getOrNull()

    private fun writeToDownloads(context: Context, name: String, body: String): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return false
        val values = ContentValues().apply {
            put(MediaStore.MediaColumns.DISPLAY_NAME, name)
            put(MediaStore.MediaColumns.MIME_TYPE, "text/plain")
            put(MediaStore.MediaColumns.RELATIVE_PATH, "Download/$DOWNLOAD_DIR")
        }
        val resolver = context.contentResolver
        val uri = resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values) ?: return false
        return runCatching {
            resolver.openOutputStream(uri)?.use { it.write(body.toByteArray()) } != null
        }.getOrDefault(false)
    }

    private fun lastPublished(context: Context): String? =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString(KEY_LAST_PUBLISHED, null)

    private fun stamp(): String =
        SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US).format(Date())

    private fun reportFile(context: Context): File? = runCatching {
        File(File(context.filesDir, "crash"), "native-crash.txt")
    }.getOrNull()

    /** External copy, written by the same handler as a second target. */
    private fun externalReportFile(context: Context): File? = runCatching {
        context.getExternalFilesDir(null)?.let { File(File(it, "crash"), "native-crash.txt") }
    }.getOrNull()

    /**
     * Reads whichever report exists. The private file is preferred, but a
     * device that cleaned `filesDir` while the external copy survived should
     * still produce a report.
     */
    fun readAnyReport(context: Context): String? {
        val primary = readReport(context)?.takeIf { it.isNotBlank() }
        if (primary != null) return primary
        return runCatching {
            externalReportFile(context)?.takeIf { it.exists() }?.readText()?.takeIf { it.isNotBlank() }
        }.getOrNull()
    }

    private external fun install(privatePath: String, externalPath: String)
}

package net.hydra.tunnel.util

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Writes a crash report to disk when the process dies from an uncaught
 * exception.
 *
 * The point is that a user can report a force close without adb: the report
 * lands in a file they can reach from a file manager, and the next launch
 * offers it for copying.
 *
 * Three locations, because access differs by Android version: the app's private
 * `files/` (always works, not reachable without adb on some devices),
 * `Android/data/<pkg>/files/` (reachable on most devices via a file manager),
 * and, when MediaStore permits it, `Download/hydra-crash/` where any file
 * manager will find it.
 */
object CrashHandler {

    private const val TAG = "CrashHandler"
    private const val DIR_NAME = "crash"
    private const val LAST_CRASH = "last-crash.txt"

    /** Install this from Application.onCreate, before anything else runs. */
    fun install(context: Context) {
        val app = context.applicationContext
        val previous = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { thread, throwable ->
            // Never let the handler itself take the process down without the
            // original handler running: chain to it in a finally block.
            try {
                writeCrash(app, thread, throwable)
            } catch (t: Throwable) {
                android.util.Log.e(TAG, "Could not write crash report: ${t.message}")
            } finally {
                previous?.uncaughtException(thread, throwable)
            }
        }
    }

    private fun writeCrash(app: Context, thread: Thread, throwable: Throwable) {
        val report = buildReport(thread, throwable)

        // 1. Private files dir: the source of truth the app reads back.
        val privateDir = File(app.filesDir, DIR_NAME).apply { mkdirs() }
        File(privateDir, LAST_CRASH).writeText(report)

        // 2. External app dir: reachable from a file manager on most devices.
        runCatching {
            app.getExternalFilesDir(null)?.let { ext ->
                val dir = File(ext, DIR_NAME).apply { mkdirs() }
                File(dir, stampName()).writeText(report)
                File(dir, LAST_CRASH).writeText(report)
            }
        }

        // 3. Public Downloads, so the report shows up in any file browser.
        runCatching { writeToDownloads(app, stampName(), report) }

        android.util.Log.e(TAG, "Crash report written:\n$report")
    }

    private fun buildReport(thread: Thread, throwable: Throwable): String {
        val now = SimpleDateFormat("yyyy-MM-dd HH:mm:ss.SSS", Locale.US).format(Date())
        val header = buildString {
            appendLine("==== HYDRA CRASH REPORT ====")
            appendLine("when      : $now")
            appendLine("version   : ${net.hydra.tunnel.BuildConfig.VERSION_NAME} (code ${net.hydra.tunnel.BuildConfig.VERSION_CODE})")
            appendLine("device    : ${Build.MANUFACTURER} ${Build.MODEL}")
            appendLine("android   : ${Build.VERSION.RELEASE} (SDK ${Build.VERSION.SDK_INT})")
            appendLine("abi       : ${Build.SUPPORTED_ABIS.firstOrNull() ?: "?"}")
            appendLine("thread    : ${thread.name}")
            appendLine("------------------------------")
        }
        return header + throwable.stackTraceToString() + "\n\n" + recentLogs() + "\n"
    }

    /**
     * The tail of the in-app log buffer. Without this a stack trace alone does
     * not say what the app was doing, which for a VPN is usually the useful
     * half: which tunnel type, which stage.
     */
    private fun recentLogs(): String {
        val lines = AppLog.snapshot()
        if (lines.isEmpty()) return "==== APP LOG ====\n(empty)\n"
        return buildString {
            appendLine("==== APP LOG (last ${lines.size} lines) ====")
            lines.forEach { appendLine(it.raw) }
        }
    }

    private fun stampName(): String {
        val s = SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US).format(Date())
        return "hydra-crash-$s.txt"
    }

    private fun writeToDownloads(app: Context, name: String, text: String) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val ok = runCatching {
                val values = android.content.ContentValues().apply {
                    put(android.provider.MediaStore.MediaColumns.DISPLAY_NAME, name)
                    put(android.provider.MediaStore.MediaColumns.MIME_TYPE, "text/plain")
                    put(android.provider.MediaStore.MediaColumns.RELATIVE_PATH, "Download/$DIR_NAME")
                    put(android.provider.MediaStore.MediaColumns.IS_PENDING, 1)
                }
                val resolver = app.contentResolver
                val uri = resolver.insert(android.provider.MediaStore.Downloads.EXTERNAL_CONTENT_URI, values)
                    ?: return@runCatching false
                val written = runCatching {
                    resolver.openOutputStream(uri)?.use { it.write(text.toByteArray()) } != null
                }.getOrDefault(false)
                runCatching {
                    resolver.update(
                        uri,
                        android.content.ContentValues().apply { put(android.provider.MediaStore.MediaColumns.IS_PENDING, 0) },
                        null, null
                    )
                }
                written
            }.getOrDefault(false)
            if (ok) return
        }
        // Fallback for pre-Q and for a failed MediaStore insert.
        runCatching {
            @Suppress("DEPRECATION")
            val dir = File(
                android.os.Environment.getExternalStoragePublicDirectory(android.os.Environment.DIRECTORY_DOWNLOADS),
                DIR_NAME
            )
            if (!dir.exists() && !dir.mkdirs()) return@runCatching
            File(dir, name).writeText(text)
        }
    }

    /** True when a report from a previous run is waiting to be shown. */
    fun hasPendingReport(context: Context): Boolean =
        File(File(context.filesDir, DIR_NAME), LAST_CRASH).exists()

    fun readPendingReport(context: Context): String? =
        runCatching { File(File(context.filesDir, DIR_NAME), LAST_CRASH).readText() }.getOrNull()

    /** Copy the report so the user can paste it into a chat. */
    fun copyToClipboard(context: Context, text: String) {
        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        cm.setPrimaryClip(ClipData.newPlainText("HYDRA crash report", text))
    }

    /** Remove the report once the user has dealt with it. */
    fun clearPendingReport(context: Context) {
        runCatching { File(File(context.filesDir, DIR_NAME), LAST_CRASH).delete() }
    }
}

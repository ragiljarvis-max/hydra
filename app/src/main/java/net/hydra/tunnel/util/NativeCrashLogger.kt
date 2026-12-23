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
    private const val KEY_DEAD_RUN = "last_published_dead_run"
    private const val KEY_JAVA_CRASH = "last_published_java_crash"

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
        // 1. Native signal report (SIGSEGV/SIGABRT/SIGBUS/...)
        runCatching {
            val text = readAnyReport(context)?.takeIf { it.isNotBlank() } ?: return@runCatching
            if (text == lastPublished(context)) return@runCatching
            publish(context, "hydra-native-crash-${stamp()}.txt", KEY_LAST_PUBLISHED, text,
                "==== NATIVE CRASH (signal) ====") { sb -> sb.append(text) }
        }.onFailure { Log.w(TAG, "Could not publish native report: ${it.message}") }

        // 2. Unclean-exit journal (kills that never reached any handler)
        runCatching {
            val text = RunJournal.readPending(context)?.takeIf { it.isNotBlank() } ?: return@runCatching
            if (text == lastPublished(context, KEY_DEAD_RUN)) return@runCatching
            val ok = publish(context, "hydra-dead-run-${stamp()}.txt", KEY_DEAD_RUN, text,
                "==== UNCLEAN EXIT (no handler ran) ====") { sb -> sb.append(text) }
            // Published: drop the queue so the dialog does not keep showing an
            // old crash on every launch. The .txt in Download stays.
            if (ok) RunJournal.clearPending(context)
        }.onFailure { Log.w(TAG, "Could not publish dead-run report: ${it.message}") }

        // 3. Java uncaught exception report, in case the direct MediaStore write
        //    from the dying process failed
        runCatching {
            val text = CrashHandler.readPendingReport(context)?.takeIf { it.isNotBlank() } ?: return@runCatching
            if (text == lastPublished(context, KEY_JAVA_CRASH)) return@runCatching
            publish(context, "hydra-java-crash-${stamp()}.txt", KEY_JAVA_CRASH, text,
                "==== JAVA CRASH (uncaught exception) ====") { sb -> sb.append(text) }
        }.onFailure { Log.w(TAG, "Could not publish Java report: ${it.message}") }

        // 4. Proof-of-life status file on every launch.
        publishStatus(context)
    }

    private fun publish(
        context: Context,
        name: String,
        key: String,
        fingerprint: String,
        heading: String,
        appendReport: (StringBuilder) -> Unit
    ): Boolean {
        val body = buildString {
            appendLine(heading)
            appendReport(this)
            appendLine()
            appendLine("==== CONTEXT ====")
            appendLine("published: ${stamp()}")
            appendLine("version  : ${net.hydra.tunnel.BuildConfig.VERSION_NAME} (code ${net.hydra.tunnel.BuildConfig.VERSION_CODE})")
            appendLine("device   : ${Build.MANUFACTURER} ${Build.MODEL}")
            appendLine("android  : ${Build.VERSION.RELEASE} (SDK ${Build.VERSION.SDK_INT})")
            appendLine("abi      : ${Build.SUPPORTED_ABIS.firstOrNull() ?: "?"}")
            appendLine()
            appendLine("==== HANDLER STATUS ====")
            append(readInstallStatus(context)?.takeIf { it.isNotBlank() } ?: "(no install status recorded)\n")
            appendLine()
            appendLine("==== SESSION DETAIL (credentials masked) ====")
            append(SessionDetails.describe(context))
            appendLine()
            appendLine("==== APP LOG ====")
            val lines = AppLog.snapshot()
            if (lines.isEmpty()) appendLine("(buffer empty — process died, see journal above)")
            else lines.forEach { appendLine(it.raw) }
            val tail = runCatching { AppLog.fileTail() }.getOrDefault("")
            if (tail.isNotBlank()) {
                appendLine()
                appendLine("==== LOG FILE TAIL ====")
                appendLine(tail)
            }
        }
        if (writeToDownloads(context, name, body)) {
            context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .edit().putString(key, fingerprint).apply()
            Log.i(TAG, "Report published: Download/$DOWNLOAD_DIR/$name")
            return true
        }
        // Never lose it silently: keep a copy inside the app's external dir
        // so it can still be fetched from a file manager.
        runCatching {
            val dir = File(context.getExternalFilesDir(null) ?: context.filesDir, DOWNLOAD_DIR).apply { mkdirs() }
            File(dir, name).writeText(body)
            Log.w(TAG, "MediaStore publish failed; kept $name in $dir")
        }
        return false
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
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val ok = runCatching {
                val values = ContentValues().apply {
                    put(MediaStore.MediaColumns.DISPLAY_NAME, name)
                    put(MediaStore.MediaColumns.MIME_TYPE, "text/plain")
                    put(MediaStore.MediaColumns.RELATIVE_PATH, "Download/$DOWNLOAD_DIR")
                    // IS_PENDING=1: the entry stays invisible until the bytes are
                    // in place. Some OEM ROMs reject or drop a Download insert
                    // that is not pending first.
                    put(MediaStore.MediaColumns.IS_PENDING, 1)
                }
                val resolver = context.contentResolver
                val uri = resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values)
                    ?: return@runCatching false
                val written = runCatching {
                    resolver.openOutputStream(uri)?.use { it.write(body.toByteArray()) } != null
                }.getOrDefault(false)
                runCatching {
                    resolver.update(
                        uri,
                        ContentValues().apply { put(MediaStore.MediaColumns.IS_PENDING, 0) },
                        null, null
                    )
                }
                if (!written) runCatching { resolver.delete(uri, null, null) }
                written
            }.getOrDefault(false)
            if (ok) return true
        }
        // Fallback: write the file directly. Works on API < 29 when external
        // storage permission is held, and covers a MediaStore insert that failed
        // for any reason instead of dropping the report silently.
        return runCatching {
            @Suppress("DEPRECATION")
            val dir = File(
                Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS),
                DOWNLOAD_DIR
            )
            if (!dir.exists() && !dir.mkdirs()) return@runCatching false
            File(dir, name).writeText(body)
            true
        }.getOrDefault(false)
    }

    /** Replaces an existing file of the same name (used for the per-launch status). */
    private fun replaceInDownloads(context: Context, name: String, body: String): Boolean {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            runCatching {
                val resolver = context.contentResolver
                val sel = "${MediaStore.MediaColumns.DISPLAY_NAME} = ?"
                resolver.delete(MediaStore.Downloads.EXTERNAL_CONTENT_URI, sel, arrayOf(name))
            }
        } else {
            runCatching {
                @Suppress("DEPRECATION")
                val dir = File(
                    Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS),
                    DOWNLOAD_DIR
                )
                File(dir, name).delete()
            }
        }
        return writeToDownloads(context, name, body)
    }

    /**
     * Writes `Download/hydra-crash/hydra-status.txt` on every launch.
     *
     * The crash reports above only exist when something died. If a device's
     * MediaStore write is broken, or the app is killed so early that no handler
     * ran, that absence is indistinguishable from "nothing crashed". This file
     * is the proof of life for the whole pipeline: it carries the handler
     * install status, the journal of the run that is starting, and any unclean
     * exit that is still queued. If it exists after a launch, publishing works.
     */
    fun publishStatus(context: Context) {
        runCatching {
            val name = "hydra-status.txt"
            val body = buildString {
                appendLine("==== HYDRA STATUS (ditulis setiap aplikasi dibuka) ====")
                appendLine("when     : ${stamp()}")
                appendLine("version  : ${net.hydra.tunnel.BuildConfig.VERSION_NAME} (code ${net.hydra.tunnel.BuildConfig.VERSION_CODE})")
                appendLine("device   : ${Build.MANUFACTURER} ${Build.MODEL}")
                appendLine("android  : ${Build.VERSION.RELEASE} (SDK ${Build.VERSION.SDK_INT})")
                appendLine("abi      : ${Build.SUPPORTED_ABIS.firstOrNull() ?: "?"}")
                appendLine()
                appendLine("==== HANDLER STATUS ====")
                append(readInstallStatus(context)?.takeIf { it.isNotBlank() } ?: "(no install status recorded)\n")
                appendLine()
                appendLine("==== RUN JOURNAL (proses ini) ====")
                append(RunJournal.currentJournal(context) ?: "(journal missing — RunJournal.beginRun did not write)\n")
                appendLine()
                appendLine("==== QUEUED UNCLEAN EXIT ====")
                append(RunJournal.readPending(context) ?: "(none)")
                appendLine()
                appendLine("==== SESSION DETAIL (credentials masked) ====")
                append(SessionDetails.describe(context))
            }
            if (!replaceInDownloads(context, name, body)) {
                val dir = File(context.getExternalFilesDir(null) ?: context.filesDir, DOWNLOAD_DIR).apply { mkdirs() }
                File(dir, name).writeText(body)
                Log.w(TAG, "Status kept in $dir (MediaStore unavailable)")
            }
        }.onFailure { Log.w(TAG, "Could not publish status: ${it.message}") }
    }

    private fun lastPublished(context: Context, key: String = KEY_LAST_PUBLISHED): String? =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString(key, null)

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

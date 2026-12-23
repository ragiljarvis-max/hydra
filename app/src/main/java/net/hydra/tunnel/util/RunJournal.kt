package net.hydra.tunnel.util

import android.content.Context
import android.os.Build
import java.io.File
import java.io.FileOutputStream
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Synchronous, fsynced breadcrumb journal for the running process.
 *
 * Why this exists: a SIGKILL, an `exit()`/`exit_group()` from Go or Rust, a Go
 * runtime fatal, or a crash before a handler was installed leaves no report
 * behind at all — no exception handler runs, no signal handler runs, and the
 * process vanishes exactly like "force close, no crash txt". Nothing in
 * [CrashHandler] or [NativeCrashLogger] can cover those cases because they
 * never execute.
 *
 * The journal is written *before* the risky work and examined on the next
 * launch. A previous run that never reached a clean end while a connect was in
 * flight (or died before the UI ever became visible) is turned into
 * `files/crash/dead-run.txt`, which [NativeCrashLogger.publishPendingReport]
 * copies into `Download/hydra-crash/`.
 */
object RunJournal {

    private const val TAG = "RunJournal"
    private const val DIR = "crash"
    private const val RUN_FILE = "run.txt"
    private const val DEAD_FILE = "dead-run.txt"

    private val lock = Any()

    private fun runFile(context: Context) = File(File(context.filesDir, DIR), RUN_FILE)
    private fun deadFile(context: Context) = File(File(context.filesDir, DIR), DEAD_FILE)
    private fun externalRunFile(context: Context): File? =
        context.getExternalFilesDir(null)?.let { File(File(it, DIR), RUN_FILE) }

    private fun ts(): String = SimpleDateFormat("yyyy-MM-dd HH:mm:ss.SSS", Locale.US).format(Date())

    /**
     * First thing called in Application.attachBaseContext. Captures the previous
     * run, classifies it, and starts a fresh journal for this process.
     */
    fun beginRun(context: Context) {
        synchronized(lock) {
            runCatching {
                val f = runFile(context)
                f.parentFile?.mkdirs()
                val prev = if (f.exists()) runCatching { f.readText() }.getOrDefault("") else ""
                if (prev.isNotBlank()) analyzePrevious(context, prev)

                val header = buildString {
                    appendLine("==== RUN ${ts()} ====")
                    appendLine("version   : ${net.hydra.tunnel.BuildConfig.VERSION_NAME} (code ${net.hydra.tunnel.BuildConfig.VERSION_CODE})")
                    appendLine("device    : ${Build.MANUFACTURER} ${Build.MODEL}")
                    appendLine("android   : ${Build.VERSION.RELEASE} (SDK ${Build.VERSION.SDK_INT})")
                    appendLine("abi       : ${Build.SUPPORTED_ABIS.firstOrNull() ?: "?"}")
                    appendLine("STATE idle")
                }
                f.writeText(header)
                // Mirror the header to the external copy too, so a report is
                // readable from a file manager even before it is published.
                runCatching {
                    externalRunFile(context)?.let { ext ->
                        ext.parentFile?.mkdirs()
                        ext.writeText(header)
                    }
                }
            }.onFailure { android.util.Log.w(TAG, "beginRun failed: ${it.message}") }
        }
    }

    /**
     * A previous run is reported only when its journal proves it was cut short:
     * either a connect was in flight (`STATE connecting:*`), or the process died
     * before the UI was ever drawn (startup crash). A normal swipe-away or OS
     * kill in the background ends on `STATE connected` / `STATE idle` and stays
     * silent, otherwise every launch would show a false "stopped unexpectedly".
     */
    private fun analyzePrevious(context: Context, prev: String) {
        val lines = prev.lines().filter { it.isNotBlank() }
        val stateLines = lines.filter { it.contains("STATE ") }
        if (stateLines.isEmpty()) return
        if (lines.any { it.contains("RUN-END ") }) return

        val lastState = stateLines.last().substringAfter("STATE ").trim()
        val reachedUi = lines.any { it.contains("STATE ui-visible") }
        val diedDuringConnect = lastState.startsWith("connecting")
        val diedBeforeUi = !reachedUi
        if (!diedDuringConnect && !diedBeforeUi) return

        val report = buildString {
            appendLine("==== HYDRA UNCLEAN EXIT ====")
            appendLine("detected  : ${ts()} (at next app launch)")
            appendLine("last state: $lastState")
            if (diedDuringConnect) {
                appendLine("pattern   : process died while a connection attempt was in flight")
            }
            if (diedBeforeUi) {
                appendLine("pattern   : process died before the UI was shown (startup)")
            }
            appendLine("note      : no exception handler or signal report reached disk. Typical causes:")
            appendLine("            SIGKILL (OOM/low-memory killer), os.Exit()/exit_group() in native")
            appendLine("            code, a Go runtime fatal exit, or a handler that could not run.")
            appendLine()
            appendLine("---- PREVIOUS RUN JOURNAL ----")
            append(prev)
            appendLine()
            appendLine("---- HANDLER STATUS ----")
            append(NativeCrashLogger.readInstallStatus(context) ?: "(none recorded)")
        }
        deadFile(context).parentFile?.mkdirs()
        deadFile(context).writeText(report)
        android.util.Log.e(TAG, "Previous run ended uncleanly (state=$lastState); report queued")
    }

    /** Marks the state machine position; cheap and flushed immediately. */
    fun setState(context: Context, state: String) {
        append(context, "STATE $state")
    }

    /** Appends a free-form stage marker. */
    fun stage(context: Context, stage: String, detail: String = "") {
        val line = if (detail.isBlank()) "STAGE $stage" else "STAGE $stage — $detail"
        append(context, line)
    }

    /** Marks a clean end of this run so the next launch stays quiet. */
    fun endRun(context: Context, reason: String) {
        append(context, "STATE idle")
        append(context, "RUN-END $reason")
    }

    private fun append(context: Context, line: String) {
        synchronized(lock) {
            val stamped = "${ts()}  $line\n"
            runCatching {
                val f = runFile(context)
                f.parentFile?.mkdirs()
                FileOutputStream(f, true).use { out ->
                    out.write(stamped.toByteArray())
                    out.flush()
                    runCatching { out.fd.sync() }
                }
            }.onFailure { android.util.Log.w(TAG, "append failed: ${it.message}") }
            runCatching {
                externalRunFile(context)?.let { f ->
                    f.parentFile?.mkdirs()
                    FileOutputStream(f, true).use { out ->
                        out.write(stamped.toByteArray())
                        out.flush()
                    }
                }
            }
        }
    }

    /** Raw journal of the current run, for the per-launch status file. */
    fun currentJournal(context: Context): String? = runCatching {
        runFile(context).takeIf { it.exists() }?.readText()
    }.getOrNull()

    /** A dead-run report waiting to be published, if any. */
    fun readPending(context: Context): String? = runCatching {
        deadFile(context).takeIf { it.exists() && it.length() > 0 }?.readText()
    }.getOrNull()?.takeIf { it.isNotBlank() }

    fun clearPending(context: Context) {
        runCatching { deadFile(context).delete() }
    }
}

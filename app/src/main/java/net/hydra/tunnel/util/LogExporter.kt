package net.hydra.tunnel.util

import android.content.ContentValues
import android.content.Context
import android.os.Build
import android.os.Environment
import android.provider.MediaStore
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Saves the in-app log buffer as a .txt file.
 *
 * Two paths on purpose. MediaStore puts the file in `Download/hydra-log/`, where
 * any file manager or share sheet finds it, and needs no permission on Android
 * 10+. Below 10 MediaStore has no Downloads collection, so the copy goes to the
 * app's external files directory instead — still reachable from a file manager,
 * just not from Downloads.
 */
object LogExporter {

    private const val DIR_NAME = "hydra-log"

    /** Name of the file written, or null when the write failed. */
    fun saveToDownloads(context: Context, text: String): File? {
        val body = withHeader(text)
        val name = fileName()

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val written = runCatching { writeViaMediaStore(context, name, body) }.getOrDefault(false)
            if (written) {
                return File(Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS), "$DIR_NAME/$name")
            }
        }

        return runCatching {
            val dir = File(context.getExternalFilesDir(null) ?: context.filesDir, DIR_NAME)
                .apply { mkdirs() }
            File(dir, name).apply { writeText(body) }
        }.getOrNull()
    }

    private fun writeViaMediaStore(context: Context, name: String, body: String): Boolean {
        val values = ContentValues().apply {
            put(MediaStore.MediaColumns.DISPLAY_NAME, name)
            put(MediaStore.MediaColumns.MIME_TYPE, "text/plain")
            put(MediaStore.MediaColumns.RELATIVE_PATH, "Download/$DIR_NAME")
        }
        val resolver = context.contentResolver
        val uri = resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values) ?: return false
        resolver.openOutputStream(uri)?.use { it.write(body.toByteArray()) } ?: return false
        return true
    }

    private fun withHeader(text: String): String = buildString {
        appendLine("==== HYDRA LOG ====")
        appendLine("exported : ${SimpleDateFormat("yyyy-MM-dd HH:mm:ss.SSS", Locale.US).format(Date())}")
        appendLine("version  : ${net.hydra.tunnel.BuildConfig.VERSION_NAME} (code ${net.hydra.tunnel.BuildConfig.VERSION_CODE})")
        appendLine("device   : ${Build.MANUFACTURER} ${Build.MODEL}")
        appendLine("android  : ${Build.VERSION.RELEASE} (SDK ${Build.VERSION.SDK_INT})")
        appendLine("------------------------------")
        append(text)
        if (!text.endsWith("\n")) appendLine()
    }

    private fun fileName(): String {
        val s = SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US).format(Date())
        return "hydra-log-$s.txt"
    }
}

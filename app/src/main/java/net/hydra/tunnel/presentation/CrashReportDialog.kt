package net.hydra.tunnel.presentation

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import net.hydra.tunnel.util.AppLog
import net.hydra.tunnel.util.CrashHandler
import net.hydra.tunnel.util.NativeCrashLogger
import net.hydra.tunnel.util.SessionDetails

/**
 * Collects everything a force close leaves behind, in one string.
 *
 * Four independent sources, because each one can be the only survivor:
 *  - the Java crash report (uncaught exception)
 *  - the native signal report (SIGSEGV/SIGABRT in Go or Rust)
 *  - the session detail written before the native call
 *  - the tail of the daily log file (survives the process dying)
 * plus the handler install status, which says whether the native handler was
 * ever active — without it "no report" and "handler missing" look identical.
 */
object CrashBundle {

    fun build(context: android.content.Context): String? {
        val javaCrash = runCatching { CrashHandler.readPendingReport(context) }.getOrNull()?.takeIf { it.isNotBlank() }
        val native = runCatching { NativeCrashLogger.readAnyReport(context) }.getOrNull()?.takeIf { it.isNotBlank() }
        val unclean = runCatching { net.hydra.tunnel.util.RunJournal.readPending(context) }.getOrNull()?.takeIf { it.isNotBlank() }
        val hasAny = javaCrash != null || native != null || unclean != null
        if (!hasAny) return null

        return buildString {
            appendLine("==== HYDRA DIAGNOSTIC BUNDLE ====")
            appendLine(
                "generated : " + java.text.SimpleDateFormat(
                    "yyyy-MM-dd HH:mm:ss.SSS", java.util.Locale.US
                ).format(java.util.Date())
            )
            appendLine("version   : ${net.hydra.tunnel.BuildConfig.VERSION_NAME} (code ${net.hydra.tunnel.BuildConfig.VERSION_CODE})")
            appendLine("device    : ${android.os.Build.MANUFACTURER} ${android.os.Build.MODEL}")
            appendLine("android   : ${android.os.Build.VERSION.RELEASE} (SDK ${android.os.Build.VERSION.SDK_INT})")
            appendLine("abi       : ${android.os.Build.SUPPORTED_ABIS.firstOrNull() ?: "?"}")
            appendLine()

            appendLine("---- 1. HANDLER STATUS ----")
            appendLine(
                runCatching { NativeCrashLogger.readInstallStatus(context) }.getOrNull()?.takeIf { it.isNotBlank() }
                    ?: "(no native handler status recorded — handler never installed)"
            )
            appendLine()

            // The journal of the run that is alive right now. Without this the
            // dialog only ever shows the crash that queued a report, and there is
            // no way to see whether the app has since connected fine.
            appendLine("---- 1b. CURRENT RUN JOURNAL ----")
            appendLine(
                runCatching { net.hydra.tunnel.util.RunJournal.currentJournal(context) }.getOrNull()
                    ?.takeIf { it.isNotBlank() } ?: "(no journal for this process)"
            )
            appendLine()

            if (native != null) {
                appendLine("---- 2. NATIVE CRASH (signal) ----")
                appendLine(native)
                appendLine()
            }

            if (javaCrash != null) {
                appendLine("---- 3. JAVA CRASH (exception) ----")
                appendLine(javaCrash)
                appendLine()
            }

            if (unclean != null) {
                appendLine("---- 3b. UNCLEAN EXIT (handler never ran) ----")
                appendLine(unclean)
                appendLine()
            }

            appendLine("---- 4. SESSION DETAIL (credentials masked) ----")
            appendLine(runCatching { SessionDetails.describe(context) }.getOrDefault("(unavailable)"))
            appendLine()

            appendLine("---- 5. APP LOG ----")
            val mem = runCatching { AppLog.snapshot() }.getOrDefault(emptyList())
            if (mem.isEmpty()) appendLine("(buffer empty)") else mem.forEach { appendLine(it.raw) }
            appendLine()

            val tail = runCatching { AppLog.fileTail() }.getOrDefault("")
            if (tail.isNotBlank()) {
                appendLine("---- 6. LOG FILE TAIL ----")
                appendLine(tail)
            }
        }
    }
}

/**
 * Shows what the previous run left behind, with one tap to copy all of it.
 *
 * Copy is the primary action: the usual reason a user opens this dialog is to
 * send the text somewhere. The whole text block is also a click target, because
 * "tap the log to copy" is what people try first, and the file-name fallback
 * tells them where the plain file sits when the clipboard is not an option.
 */
@Composable
fun CrashReportDialog(onDismiss: () -> Unit) {
    val context = LocalContext.current
    var bundle by remember { mutableStateOf(CrashBundle.build(context)) }
    var copied by remember { mutableStateOf(false) }
    var expanded by remember { mutableStateOf(false) }

    val text = bundle ?: return

    fun copyAll(share: Boolean) {
        CrashHandler.copyToClipboard(context, text)
        copied = true
        if (share) runCatching {
            val intent = android.content.Intent(android.content.Intent.ACTION_SEND).apply {
                type = "text/plain"
                putExtra(android.content.Intent.EXTRA_SUBJECT, "HYDRA crash report")
                putExtra(android.content.Intent.EXTRA_TEXT, text)
            }
            context.startActivity(
                android.content.Intent.createChooser(intent, "Share crash report")
                    .addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK)
            )
        }
    }

    AlertDialog(
        onDismissRequest = {
            // Dismissing keeps the files on disk: the user may still want them.
            onDismiss()
        },
        title = { Text("HYDRA stopped unexpectedly") },
        text = {
            Column {
                Text(
                    "Tap the box to copy everything. Paste it in the chat.",
                    fontSize = 11.sp,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Spacer(Modifier.height(8.dp))

                // Tap-to-copy surface: the primary interaction.
                Column(
                    Modifier
                        .fillMaxWidth()
                        .heightIn(max = if (expanded) 420.dp else 180.dp)
                        .background(
                            MaterialTheme.colorScheme.surfaceVariant,
                            RoundedCornerShape(8.dp)
                        )
                        .clickable { copyAll(share = false) }
                        .padding(8.dp)
                ) {
                    SelectionContainer {
                        Text(
                            text = text,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 9.sp,
                            modifier = Modifier
                                .fillMaxWidth()
                                .verticalScroll(rememberScrollState())
                        )
                    }
                }

                Spacer(Modifier.height(6.dp))
                Row(
                    Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        if (copied) "Copied to clipboard" else "Tap box to copy all",
                        fontSize = 10.sp,
                        fontWeight = if (copied) FontWeight.Bold else FontWeight.Normal,
                        color = if (copied) MaterialTheme.colorScheme.primary else Color.Unspecified
                    )
                    Text(
                        if (expanded) "Collapse" else "Expand",
                        fontSize = 10.sp,
                        color = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.clickable { expanded = !expanded }
                    )
                }

                Spacer(Modifier.height(4.dp))
                Text(
                    "File: Download/hydra-crash/",
                    fontSize = 9.sp,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.clickable {
                        // Re-open the published file if the user cleared the dialog.
                        bundle = CrashBundle.build(context) ?: bundle
                    }
                )
            }
        },
        confirmButton = {
            TextButton(onClick = { copyAll(share = false) }) {
                Text(if (copied) "Copied" else "Copy all")
            }
        },
        dismissButton = {
            Row {
                TextButton(onClick = { copyAll(share = true) }) { Text("Share") }
                TextButton(onClick = { onDismiss() }) { Text("Close") }
            }
        }
    )
}

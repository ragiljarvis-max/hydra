package net.hydra.tunnel.presentation

import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.sp
import net.hydra.tunnel.util.CrashHandler

/**
 * Shows the crash report left by the previous run.
 *
 * The report is written by [CrashHandler] when the process dies, and read back
 * here on the next launch. Both actions the user needs are on the dialog:
 * copy it (to paste into a chat) and dismiss it for good.
 */
@Composable
fun CrashReportDialog(onDismiss: () -> Unit) {
    val context = LocalContext.current
    var report by remember {
        mutableStateOf(
            if (CrashHandler.hasPendingReport(context)) CrashHandler.readPendingReport(context) else null
        )
    }
    var copied by remember { mutableStateOf(false) }

    val text = report ?: return

    AlertDialog(
        onDismissRequest = {
            CrashHandler.clearPendingReport(context)
            onDismiss()
        },
        title = { Text("HYDRA stopped unexpectedly") },
        text = {
            SelectionContainer {
                Text(
                    text = text,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 10.sp,
                    modifier = Modifier.verticalScroll(rememberScrollState())
                )
            }
        },
        confirmButton = {
            TextButton(onClick = {
                CrashHandler.copyToClipboard(context, text)
                copied = true
            }) {
                Text(if (copied) "Copied" else "Copy")
            }
        },
        dismissButton = {
            TextButton(onClick = {
                CrashHandler.clearPendingReport(context)
                onDismiss()
            }) {
                Text("Dismiss")
            }
        }
    )
}

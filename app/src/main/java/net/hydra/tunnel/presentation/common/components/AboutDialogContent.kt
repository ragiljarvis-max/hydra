package net.hydra.tunnel.presentation.common.components

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.size
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Verified
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import android.widget.Toast
import net.hydra.tunnel.BuildConfig

@Composable
fun AboutDialogContent() {
    val uriHandler = LocalUriHandler.current
    val clipboardManager = LocalClipboardManager.current
    val context = androidx.compose.ui.platform.LocalContext.current
    val versionText = "v${BuildConfig.VERSION_NAME} (code ${BuildConfig.VERSION_CODE})"

    fun copyVersion() {
        clipboardManager.setText(AnnotatedString(versionText))
        Toast.makeText(context, "Version copied: $versionText", Toast.LENGTH_SHORT).show()
    }

    Column(
        modifier = Modifier.fillMaxWidth(),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // Version row: tap anywhere on it to copy. The badge next to the version
        // proves the running APK really is this build — if the badge is missing
        // after an update, the device is still running an old APK.
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .clickable { copyVersion() },
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = "HYDRA VPN $versionText",
                style = MaterialTheme.typography.titleMedium,
                modifier = Modifier.weight(1f, fill = false)
            )
            IconButton(
                onClick = { copyVersion() },
                modifier = Modifier.size(32.dp)
            ) {
                Icon(
                    Icons.Default.ContentCopy,
                    contentDescription = "Copy version",
                    modifier = Modifier.size(16.dp)
                )
            }
        }
        // Build identity: proves which APK is running. Shown as a verified badge
        // row so "am I really on the new version?" is answerable in one glance.
        Row(verticalAlignment = Alignment.CenterVertically) {
            Icon(
                Icons.Default.Verified,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.primary,
                modifier = Modifier.size(14.dp)
            )
            Text(
                text = " Running build ${BuildConfig.VERSION_NAME} — if you just updated and still crash with no log in Download/hydra-crash/, tap the version above to confirm and send it with your report.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
        Text(
            text = "A free, source-available anti-censorship VPN tool designed to bypass internet restrictions. HYDRA tunnels your traffic through DNS, SSH, Tor, and other protocols to keep you connected when access is blocked.",
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )

        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.5f))

        // GitHub
        Text(
            text = "GitHub",
            style = MaterialTheme.typography.labelLarge,
            color = MaterialTheme.colorScheme.primary
        )
        Text(
            text = "github.com/ragiljarvis-max/hydra",
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.primary,
            modifier = Modifier.clickable {
                uriHandler.openUri("https://github.com/ragiljarvis-max/hydra")
            }
        )



    }
}

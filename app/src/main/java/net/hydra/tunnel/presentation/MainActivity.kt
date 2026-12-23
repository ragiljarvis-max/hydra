package net.hydra.tunnel.presentation

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.core.content.ContextCompat
import androidx.navigation.compose.rememberNavController
import net.hydra.tunnel.data.local.datastore.DarkMode
import net.hydra.tunnel.data.local.datastore.PreferencesDataStore
import net.hydra.tunnel.presentation.navigation.NavGraph
import net.hydra.tunnel.presentation.theme.SlipstreamTheme
import net.hydra.tunnel.service.VpnConnectionManager
import dagger.hilt.android.AndroidEntryPoint
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import javax.inject.Inject

@AndroidEntryPoint
class MainActivity : ComponentActivity() {

    @Inject
    lateinit var preferencesDataStore: PreferencesDataStore

    @Inject
    lateinit var connectionManager: VpnConnectionManager

    private val _deepLinkUri = MutableStateFlow<String?>(null)
    val deepLinkUri: StateFlow<String?> = _deepLinkUri.asStateFlow()

    fun consumeDeepLink() {
        _deepLinkUri.value = null
    }

    private var pendingVpnAction: (() -> Unit)? = null

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == RESULT_OK) {
            pendingVpnAction?.invoke()
        }
        pendingVpnAction = null
    }

    private val notificationPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { isGranted ->
        // Notification permission result - continue regardless
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)
        // Reaching the UI proves this run is not a startup crash, and gives the
        // publisher a second chance in case the attachBaseContext attempt could
        // not reach MediaStore yet.
        runCatching {
            net.hydra.tunnel.util.RunJournal.setState(this, "ui-visible")
            net.hydra.tunnel.util.RunJournal.stage(this, "main-oncreate")
        }
        runCatching { net.hydra.tunnel.util.NativeCrashLogger.publishPendingReport(this) }

        handleDeepLink(intent)
        requestNotificationPermissionIfNeeded()

        setContent {
            val darkMode by preferencesDataStore.darkMode.collectAsState(initial = DarkMode.SYSTEM)

            SlipstreamTheme(darkMode = darkMode) {
                Surface(
                    modifier = Modifier.fillMaxSize(),
                    color = MaterialTheme.colorScheme.background
                ) {
                    val navController = rememberNavController()
                    NavGraph(navController = navController)
                }
                // A report from a previous run, shown once. Without it the file
                // sits in a directory most users cannot reach, and a force close
                // goes unreported.
                CrashReportDialog {
                    // Close only marks the dialog as seen. Reports already copied
                    // into Download/hydra-crash/ stay there; the private "pending"
                    // markers are cleared so the old crash is not shown again on
                    // the next launch.
                    val prefs = getSharedPreferences("crash_dialog", MODE_PRIVATE)
                    prefs.edit().putBoolean("seen", true).apply()
                    runCatching { net.hydra.tunnel.util.RunJournal.clearPending(this) }
                    runCatching { net.hydra.tunnel.util.CrashHandler.clearPendingReport(this) }
                    runCatching { net.hydra.tunnel.util.NativeCrashLogger.clearReport(this) }
                }
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleDeepLink(intent)
    }

    private fun handleDeepLink(intent: Intent?) {
        val uri = intent?.data?.toString()
        if (uri != null && (uri.startsWith("hydra://") || uri.startsWith("hydra-enc://") || uri.startsWith("vless://"))) {
            _deepLinkUri.value = uri
        }
    }

    private fun requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            if (ContextCompat.checkSelfPermission(
                    this,
                    Manifest.permission.POST_NOTIFICATIONS
                ) != PackageManager.PERMISSION_GRANTED
            ) {
                notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }
    }

    fun requestVpnPermissionAndConnect(onPermissionGranted: () -> Unit) {
        val vpnIntent = VpnService.prepare(this)
        if (vpnIntent != null) {
            pendingVpnAction = onPermissionGranted
            vpnPermissionLauncher.launch(vpnIntent)
        } else {
            onPermissionGranted()
        }
    }

    fun hasVpnPermission(): Boolean {
        return VpnService.prepare(this) == null
    }
}

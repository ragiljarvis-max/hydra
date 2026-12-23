package net.hydra.tunnel

import android.app.Application
import android.app.NotificationChannel
import android.app.NotificationManager
import android.os.Build
import net.hydra.tunnel.data.local.ExampleProfileSeeder
import net.hydra.tunnel.data.local.datastore.PreferencesDataStore
import dagger.hilt.android.HiltAndroidApp
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.flow.first
import javax.inject.Inject

@HiltAndroidApp
class SlipNetApp : Application() {

    @Inject lateinit var preferencesDataStore: PreferencesDataStore
    @Inject lateinit var exampleProfileSeeder: ExampleProfileSeeder

    private val appScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    /**
     * The crash handler goes here rather than in onCreate: a subclass that
     * fails before onCreate would otherwise die silently, and that is exactly
     * the case a crash report is needed for.
     */
    override fun attachBaseContext(base: android.content.Context) {
        super.attachBaseContext(base)
        // Journal first: a process that dies before or while a crash handler is
        // installed (native exit(), SIGKILL, Go runtime fatal) leaves nothing for
        // those handlers to write, so the only evidence is a breadcrumb written
        // here and checked on the next launch.
        net.hydra.tunnel.util.RunJournal.beginRun(this)
        try {
            net.hydra.tunnel.util.CrashHandler.install(this)
        } catch (t: Throwable) {
            android.util.Log.e("SlipNetApp", "CrashHandler install failed: ${t.message}")
        }
        // A SIGSEGV/SIGABRT in the Go (libgojni) or Rust (libslipstream) tunnel
        // code kills the process before the Java handler above can run.
        //
        // The class lives in a secondary dex (both this Application and
        // NativeCrashLogger were in different dex files), and attachBaseContext
        // runs early enough that resolving it can fail with
        // NoClassDefFoundError. That error used to be swallowed by
        // catch (Throwable), so the signal handler silently never installed —
        // which is exactly "force close, no crash file, empty log". Retry in
        // onCreate, where every dex is guaranteed to be loaded.
        installNativeCrashLogger("attachBaseContext")
    }

    override fun onCreate() {
        super.onCreate()
        // Second attempt: all dex files are loaded here, so a failure now is
        // real (bad ABI, missing library) and gets recorded as such.
        installNativeCrashLogger("onCreate")
        createNotificationChannels()
        // Asset-decoded examples are read through the app context; Hilt already
        // built the seeder by now, so hand it the context instead of injecting
        // Context into it (which would create a singleton holding a Context).
        exampleProfileSeeder.attach(this)
        appScope.launch { preferencesDataStore.ensureProxyPortInitialized() }
        appScope.launch { exampleProfileSeeder.seedIfMissing() }
        // Mirror every log line to a daily file when the user has debug logging
        // on. The in-memory buffer dies with the process, so without this a
        // native abort leaves nothing to read after the app restarts.
        appScope.launch {
            runCatching {
                if (preferencesDataStore.debugLogging.first()) {
                    net.hydra.tunnel.util.AppLog.enableFileLogging(java.io.File(filesDir, "logs"))
                }
            }
        }
    }

    /**
     * Installs the native signal handler and records whether it worked.
     *
     * Idempotent on the native side (re-registering sigaction is harmless), and
     * the outcome is written to files/crash/handler-status.txt so the debug log
     * can show "handler active" instead of leaving it to guesswork. Without
     * that line, "no crash file" cannot be told apart from "handler missing".
     */
    private fun installNativeCrashLogger(where: String) {
        val result = try {
            net.hydra.tunnel.util.NativeCrashLogger.install(this)
        } catch (t: Throwable) {
            android.util.Log.e("SlipNetApp", "NativeCrashLogger($where) threw ${t.javaClass.name}: ${t.message}")
            false
        } finally {
            // Publish a report left by a previous run regardless of the install
            // result, so a crash recorded before this build still surfaces.
            runCatching { net.hydra.tunnel.util.NativeCrashLogger.publishPendingReport(this) }
        }
        net.hydra.tunnel.util.NativeCrashLogger.recordInstallStatus(this, where, result)
        android.util.Log.i("SlipNetApp", "NativeCrashLogger install($where) = $result")
    }

    private fun createNotificationChannels() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val notificationManager = getSystemService(NotificationManager::class.java)

            // VPN Status Channel
            val vpnChannel = NotificationChannel(
                CHANNEL_VPN_STATUS,
                "VPN Status",
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = "Shows current VPN connection status"
                setShowBadge(false)
            }
            notificationManager.createNotificationChannel(vpnChannel)

            // Connection Events Channel
            val eventsChannel = NotificationChannel(
                CHANNEL_CONNECTION_EVENTS,
                "Connection Events",
                NotificationManager.IMPORTANCE_DEFAULT
            ).apply {
                description = "Notifications for VPN connection events"
            }
            notificationManager.createNotificationChannel(eventsChannel)

            // DNS Scan Status Channel
            val scanChannel = NotificationChannel(
                CHANNEL_SCAN_STATUS,
                "DNS Scan",
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = "Shows DNS resolver scan progress"
                setShowBadge(false)
            }
            notificationManager.createNotificationChannel(scanChannel)
        }
    }

    companion object {
        const val CHANNEL_VPN_STATUS = "vpn_status"
        const val CHANNEL_CONNECTION_EVENTS = "connection_events"
        const val CHANNEL_SCAN_STATUS = "scan_status"
    }
}

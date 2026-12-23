package net.hydra.tunnel.util

import android.content.Context
import java.io.File

/**
 * The "what was it doing" half of a crash report.
 *
 * A register dump or a stack trace says where the process died, not which
 * account and which tunnel stage it died on. Without that, a DNSTT force close
 * is indistinguishable from a crash on any other profile.
 *
 * Credentials are always masked: the account name keeps its first and last
 * character, the password becomes asterisks, and the public key keeps a short
 * prefix plus its length. Enough to tell two accounts apart, not enough to be
 * a leak if the file is pasted into a chat.
 */
object SessionDetails {

    /** `TrialSSH784` -> `T********4`; short values reveal nothing. */
    fun maskAccount(value: String?): String {
        val v = value?.trim().orEmpty()
        return when {
            v.isEmpty() -> "(none)"
            v.length <= 2 -> "**"
            v.length <= 4 -> v.first() + "*".repeat(v.length - 1)
            else -> v.first() + "*".repeat(v.length - 2) + v.last()
        }
    }

    /** Always the same length, so the real password length does not leak. */
    fun maskSecret(value: String?): String {
        val v = value?.trim().orEmpty()
        return if (v.isEmpty()) "(none)" else "*".repeat(12)
    }

    /** `55ffb936eb...` -> `55ffb936…(64 hex)`; long keys keep a usable prefix. */
    fun maskKey(value: String?): String {
        val v = value?.trim().orEmpty()
        return when {
            v.isEmpty() -> "(none)"
            v.length <= 12 -> v.first() + "*".repeat(v.length - 1)
            else -> v.take(12) + "…(" + v.length + " chars)"
        }
    }

    fun maskHost(value: String?): String {
        val v = value?.trim().orEmpty()
        if (v.isEmpty()) return "(none)"
        // Keep the host readable: it is a server name, not a credential.
        return v
    }

    /**
     * Snapshot of the last connection attempt, written by the VPN service.
     * Kept in a small file because a native crash destroys all in-memory state.
     */
    data class Snapshot(
        val tunnelType: String = "",
        val profileName: String = "",
        val domain: String = "",
        val resolvers: String = "",
        val publicKey: String = "",
        val stage: String = "",
        val sshHost: String = "",
        val sshPort: Int = 0,
        val sshUsername: String = "",
        val sshPassword: String = "",
        val socksUsername: String = "",
        val socksPassword: String = "",
        val resolverMode: String = "",
        val dnsttPort: Int = 0,
        val bridgePort: Int = 0
    )

    private const val FILE_NAME = "session-detail.txt"

    /** Called before every connect attempt; cheap, and survives a native abort. */
    fun record(context: Context, snapshot: Snapshot) {
        RunJournal.stage(context, "session-${snapshot.stage}", "tunnel=${snapshot.tunnelType} profile=${snapshot.profileName}")
        runCatching {
            val f = File(File(context.filesDir, "crash"), FILE_NAME)
            f.parentFile?.mkdirs()
            f.writeText(render(snapshot, includeTimestamp = true))
        }
    }

    fun updateStage(context: Context, stage: String) {
        // Mirror into the journal: the session file is rewritten in place, the
        // journal is append-only so the exact order of stages survives a kill.
        RunJournal.stage(context, stage)
        runCatching {
            val f = File(File(context.filesDir, "crash"), FILE_NAME)
            if (!f.exists()) return@runCatching
            val text = f.readText()
            val replaced = if (text.contains("stage     :")) {
                text.lines().joinToString("\n") { line ->
                    if (line.startsWith("stage     :")) "stage     : $stage" else line
                }
            } else {
                text + "\nstage     : $stage"
            }
            f.writeText(replaced)
        }
    }

    /** Reads the last recorded attempt, already masked. */
    fun describe(context: Context): String {
        val f = File(File(context.filesDir, "crash"), FILE_NAME)
        val text = runCatching { if (f.exists()) f.readText() else "" }.getOrDefault("")
        if (text.isNotBlank()) return text
        return buildString {
            appendLine("(no session recorded — the crash happened before a connect attempt)")
            appendLine("tunnel    : ${NetState.lastTunnelType ?: "(none)"}")
            appendLine("stage     : ${NetState.lastStage ?: "(none)"}")
        }
    }

    private fun render(s: Snapshot, includeTimestamp: Boolean): String = buildString {
        if (includeTimestamp) {
            appendLine("when      : " + java.text.SimpleDateFormat("yyyy-MM-dd HH:mm:ss.SSS", java.util.Locale.US)
                .format(java.util.Date()))
        }
        appendLine("tunnel    : ${s.tunnelType.ifEmpty { "(none)" }}")
        appendLine("profile   : ${s.profileName.ifEmpty { "(none)" }}")
        appendLine("domain    : ${maskHost(s.domain)}")
        appendLine("resolvers : ${maskHost(s.resolvers)}")
        appendLine("publicKey : ${maskKey(s.publicKey)}")
        appendLine("resolverMd: ${s.resolverMode.ifEmpty { "(default)" }}")
        appendLine("stage     : ${s.stage.ifEmpty { "(none)" }}")
        appendLine("dnsttPort : ${s.dnsttPort}")
        appendLine("bridgePort: ${s.bridgePort}")
        appendLine("socksUser : ${maskAccount(s.socksUsername)}")
        appendLine("socksPass : ${maskSecret(s.socksPassword)}")
        appendLine("sshHost   : ${maskHost(s.sshHost)}")
        appendLine("sshPort   : ${s.sshPort}")
        appendLine("sshUser   : ${maskAccount(s.sshUsername)}")
        appendLine("sshPass   : ${maskSecret(s.sshPassword)}")
    }
}

/**
 * In-memory breadcrumbs for the case where the process dies before
 * [SessionDetails.record] could write anything (crash inside the Go bridge on
 * the very first call). Plain fields, no allocation on read.
 */
object NetState {
    @Volatile var lastTunnelType: String? = null
    @Volatile var lastStage: String? = null
}

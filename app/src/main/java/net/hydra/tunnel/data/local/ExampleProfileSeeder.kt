package net.hydra.tunnel.data.local

import android.content.Context
import android.util.Log
import net.hydra.tunnel.domain.model.DnsResolver
import net.hydra.tunnel.domain.model.ResolverMode
import net.hydra.tunnel.domain.model.ServerProfile
import net.hydra.tunnel.domain.model.SshAuthType
import net.hydra.tunnel.domain.model.TunnelType
import net.hydra.tunnel.domain.repository.ProfileRepository
import net.hydra.tunnel.util.HcDecoder
import javax.inject.Inject
import kotlinx.coroutines.flow.first
import javax.inject.Singleton

/**
 * The example profiles that ship with the app.
 *
 * They exist so a fresh install has something that actually connects, rather
 * than an empty list and a guess at what the fields mean. Because of that they
 * cannot be deleted or edited: [net.hydra.tunnel.domain.usecase.DeleteProfileUseCase]
 * refuses, and the UI hides the actions.
 *
 * Two sources:
 *  - [EXAMPLES]: profiles written out in code
 *  - `assets/examples/` .hc files: real config files, decoded with [HcDecoder]
 *
 * Seeding is idempotent and adds only what is missing by name, so an install
 * from an older build receives a newly added example while the ones the user
 * already has keep their ids. A fixed `SEED_VERSION = 1` marker would leave
 * every existing install without the second example forever — that is the bug
 * this shape avoids.
 */
@Singleton
class ExampleProfileSeeder @Inject constructor(
    private val profileRepository: ProfileRepository
) {

    private var appContext: Context? = null

    /** Set once from the Application so asset examples can be read. */
    fun attach(context: Context) {
        appContext = context.applicationContext
    }

    suspend fun seedIfMissing() {
        val existing = profileRepository.getAllProfiles().first()
        val existingExamples = existing.filter { it.isExample }
        val presentNames = existingExamples.map { it.name }.toMutableSet()

        val candidates = EXAMPLES + decodeAssetExamples()
        var seeded = 0

        for (profile in candidates) {
            if (profile.name in presentNames) continue
            runCatching { profileRepository.saveProfile(profile) }
                .onSuccess { id ->
                    profileRepository.updateProfile(profile.copy(id = id, isExample = true))
                    presentNames += profile.name
                    seeded++
                    Log.i(TAG, "Seeded example '${profile.name}' (id=$id)")
                }
                .onFailure { Log.w(TAG, "Could not seed '${profile.name}': ${it.message}") }
        }

        if (seeded == 0) {
            Log.d(TAG, "All ${existingExamples.size} example profiles already present")
        } else {
            Log.i(TAG, "Seeded $seeded example profile(s), version $SEED_VERSION")
        }
    }

    /**
     * Reads every .hc file in `assets/examples/`, decodes each, and returns the profiles.
     * A failure is logged and skipped: a broken sample must not stop the app
     * from starting or block the other examples.
     */
    private fun decodeAssetExamples(): List<ServerProfile> {
        val ctx = appContext ?: return emptyList()
        val out = mutableListOf<ServerProfile>()
        val names = runCatching {
            ctx.assets.list(ASSET_DIR)?.filter { it.endsWith(".hc", ignoreCase = true) }.orEmpty()
        }.getOrDefault(emptyList())

        for (file in names) {
            val bytes = runCatching {
                ctx.assets.open("$ASSET_DIR/$file").use { it.readBytes() }
            }.getOrElse {
                Log.w(TAG, "Cannot read asset $file: ${it.message}")
                continue
            }
            when (val result = HcDecoder.decode(bytes, file)) {
                is HcDecoder.Result.Success -> {
                    result.profiles.forEach { out += it.copy(isExample = true) }
                    Log.i(TAG, "$file decoded into ${result.profiles.size} profile(s)")
                }
                is HcDecoder.Result.Failure -> Log.w(TAG, "$file not imported: ${result.message}")
            }
        }
        return out
    }

    companion object {
        private const val TAG = "ExampleProfileSeeder"
        private const val ASSET_DIR = "examples"

        /**
         * Bump when [EXAMPLES] or `assets/examples/` changes, so the log says
         * which generation of examples an install carries.
         */
        const val SEED_VERSION = 2

        /**
         * A DNS tunnel to SlowDNS, then SSH inside it.
         *
         * `tnder.sfhd.biz.id` is the SSH host and also the DNSTT tunnel domain;
         * the resolver is the same box, which is normal for these servers.
         * The public key is the server's Noise key for the DNS tunnel.
         */
        val EXAMPLE = ServerProfile(
            name = "SlowDNS + SSH (example)",
            domain = "tnder.sfhd.biz.id",
            resolvers = listOf(DnsResolver(host = "103.93.135.161", port = 53)),
            tunnelType = TunnelType.DNSTT_SSH,
            dnsttPublicKey = "55ffb936eb795aa7e14beda88ee90c112229411222894defc0d8d12021103e5a",
            sshHost = "tnder.sfhd.biz.id",
            sshPort = 22,
            sshUsername = "TrialSSH784",
            sshPassword = "trialssh",
            sshAuthType = SshAuthType.PASSWORD,
            resolverMode = ResolverMode.FANOUT,
            isExample = true
        )

        /** In-code examples. Asset-decoded ones are appended at seed time. */
        val EXAMPLES: List<ServerProfile> = listOf(EXAMPLE)
    }
}

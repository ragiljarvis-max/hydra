package net.hydra.tunnel.data.local

import android.util.Log
import net.hydra.tunnel.domain.model.DnsResolver
import net.hydra.tunnel.domain.model.ResolverMode
import net.hydra.tunnel.domain.model.ServerProfile
import net.hydra.tunnel.domain.model.SshAuthType
import net.hydra.tunnel.domain.model.TunnelType
import net.hydra.tunnel.domain.repository.ProfileRepository
import javax.inject.Inject
import kotlinx.coroutines.flow.first
import javax.inject.Singleton

/**
 * The example profile that ships with the app.
 *
 * It exists so a fresh install has something that actually connects, rather
 * than an empty list and a guess at what the fields mean. Because of that it
 * cannot be deleted: [net.hydra.tunnel.domain.usecase.DeleteProfileUseCase]
 * refuses, and the UI hides the action.
 *
 * The seed is idempotent — it looks for a profile marked `isExample` and only
 * inserts when there is none, so a user who edits the example's fields keeps
 * their edit instead of being overwritten on the next launch.
 */
@Singleton
class ExampleProfileSeeder @Inject constructor(
    private val profileRepository: ProfileRepository
) {

    suspend fun seedIfMissing() {
        val existing = profileRepository.getAllProfiles().first()
        if (existing.any { it.isExample }) {
            Log.d(TAG, "Example profile already present, not reseeding")
            return
        }

        val result = runCatching { profileRepository.saveProfile(EXAMPLE) }
        result
            .onSuccess { id ->
                profileRepository.updateProfile(EXAMPLE.copy(id = id, isExample = true))
                Log.i(TAG, "Seeded example profile (id=$id)")
            }
            .onFailure { Log.w(TAG, "Could not seed example profile: ${it.message}") }
    }

    companion object {
        private const val TAG = "ExampleProfileSeeder"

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
    }
}

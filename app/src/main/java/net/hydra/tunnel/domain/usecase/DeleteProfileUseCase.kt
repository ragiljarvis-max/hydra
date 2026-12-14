package net.hydra.tunnel.domain.usecase

import net.hydra.tunnel.domain.repository.ProfileRepository
import net.hydra.tunnel.domain.repository.VpnRepository
import javax.inject.Inject

class DeleteProfileUseCase @Inject constructor(
    private val profileRepository: ProfileRepository,
    private val vpnRepository: VpnRepository
) {
    suspend operator fun invoke(id: Long): Result<Unit> {
        // Built-in example profiles ship with the app: deleting one would leave
        // a new install with no working configuration to look at, so the UI
        // offers no way to do it and this refuses it anyway.
        val target = profileRepository.getProfileById(id)
        if (target?.isExample == true) {
            return Result.failure(
                IllegalStateException("${target.name} is a built-in example and cannot be deleted")
            )
        }

        // Check if this profile is currently connected
        val connectedProfile = vpnRepository.getConnectedProfile()
        if (connectedProfile?.id == id) {
            return Result.failure(IllegalStateException("Cannot delete profile while connected"))
        }

        profileRepository.deleteProfile(id)
        return Result.success(Unit)
    }
}

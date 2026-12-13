package net.hydra.tunnel.domain.usecase

import net.hydra.tunnel.domain.model.ServerProfile
import net.hydra.tunnel.domain.repository.ProfileRepository
import kotlinx.coroutines.flow.Flow
import javax.inject.Inject

class GetProfilesUseCase @Inject constructor(
    private val profileRepository: ProfileRepository
) {
    operator fun invoke(): Flow<List<ServerProfile>> {
        return profileRepository.getAllProfiles()
    }
}

package net.hydra.tunnel.domain.usecase

import net.hydra.tunnel.domain.model.ServerProfile
import net.hydra.tunnel.domain.repository.ProfileRepository
import javax.inject.Inject

class GetProfileByIdUseCase @Inject constructor(
    private val profileRepository: ProfileRepository
) {
    suspend operator fun invoke(id: Long): ServerProfile? {
        return profileRepository.getProfileById(id)
    }
}

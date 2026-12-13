package net.hydra.tunnel.domain.usecase

import net.hydra.tunnel.domain.model.ServerProfile
import net.hydra.tunnel.domain.repository.ProfileRepository
import kotlinx.coroutines.flow.Flow
import javax.inject.Inject

class GetActiveProfileUseCase @Inject constructor(
    private val profileRepository: ProfileRepository
) {
    operator fun invoke(): Flow<ServerProfile?> {
        return profileRepository.getActiveProfile()
    }
}

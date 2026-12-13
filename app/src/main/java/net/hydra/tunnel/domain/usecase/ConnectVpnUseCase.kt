package net.hydra.tunnel.domain.usecase

import net.hydra.tunnel.domain.model.ServerProfile
import net.hydra.tunnel.domain.repository.VpnRepository
import javax.inject.Inject

class ConnectVpnUseCase @Inject constructor(
    private val vpnRepository: VpnRepository
) {
    suspend operator fun invoke(profile: ServerProfile): Result<Unit> {
        return vpnRepository.connect(profile)
    }
}

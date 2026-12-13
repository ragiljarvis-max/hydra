package net.hydra.tunnel.domain.repository

import net.hydra.tunnel.domain.model.ConnectionState
import net.hydra.tunnel.domain.model.ServerProfile
import net.hydra.tunnel.domain.model.TrafficStats
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.StateFlow

interface VpnRepository {
    val connectionState: StateFlow<ConnectionState>
    val trafficStats: StateFlow<TrafficStats>

    suspend fun connect(profile: ServerProfile): Result<Unit>
    suspend fun disconnect(): Result<Unit>
    fun isConnected(): Boolean
    fun getConnectedProfile(): ServerProfile?
}

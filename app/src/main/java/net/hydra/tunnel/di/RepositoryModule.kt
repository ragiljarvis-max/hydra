package net.hydra.tunnel.di

import net.hydra.tunnel.data.repository.ChainRepositoryImpl
import net.hydra.tunnel.data.repository.ProfileRepositoryImpl
import net.hydra.tunnel.data.repository.ResolverScannerRepositoryImpl
import net.hydra.tunnel.data.repository.VpnRepositoryImpl
import net.hydra.tunnel.domain.repository.ChainRepository
import net.hydra.tunnel.domain.repository.ProfileRepository
import net.hydra.tunnel.domain.repository.ResolverScannerRepository
import net.hydra.tunnel.domain.repository.VpnRepository
import dagger.Binds
import dagger.Module
import dagger.hilt.InstallIn
import dagger.hilt.components.SingletonComponent
import javax.inject.Singleton

@Module
@InstallIn(SingletonComponent::class)
abstract class RepositoryModule {

    @Binds
    @Singleton
    abstract fun bindProfileRepository(
        profileRepositoryImpl: ProfileRepositoryImpl
    ): ProfileRepository

    @Binds
    @Singleton
    abstract fun bindVpnRepository(
        vpnRepositoryImpl: VpnRepositoryImpl
    ): VpnRepository

    @Binds
    @Singleton
    abstract fun bindResolverScannerRepository(
        resolverScannerRepositoryImpl: ResolverScannerRepositoryImpl
    ): ResolverScannerRepository

    @Binds
    @Singleton
    abstract fun bindChainRepository(
        chainRepositoryImpl: ChainRepositoryImpl
    ): ChainRepository
}

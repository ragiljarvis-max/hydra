package net.hydra.tunnel.presentation.main

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import net.hydra.tunnel.data.export.ConfigExporter
import net.hydra.tunnel.data.export.ConfigImporter
import net.hydra.tunnel.data.export.ImportResult
import net.hydra.tunnel.data.export.TreeBundle
import net.hydra.tunnel.data.export.SubscriptionManager
import net.hydra.tunnel.data.export.SUBSCRIPTION_SUBS_FOLDER_ID
import net.hydra.tunnel.data.local.database.FolderDao
import net.hydra.tunnel.data.local.database.FolderEntity
import net.hydra.tunnel.domain.model.Folder
import net.hydra.tunnel.data.local.datastore.PreferencesDataStore
import net.hydra.tunnel.domain.model.ChainValidation
import net.hydra.tunnel.domain.model.ConnectionState
import net.hydra.tunnel.domain.model.DnsResolver
import net.hydra.tunnel.domain.model.PingResult
import net.hydra.tunnel.domain.model.ProfileChain
import net.hydra.tunnel.domain.model.ServerProfile
import net.hydra.tunnel.domain.model.TrafficStats
import net.hydra.tunnel.domain.model.TunnelType
import net.hydra.tunnel.domain.model.E2eTestResult
import net.hydra.tunnel.domain.repository.ChainRepository
import net.hydra.tunnel.domain.repository.ProfileRepository
import net.hydra.tunnel.domain.repository.ResolverScannerRepository
import net.hydra.tunnel.domain.usecase.ConnectVpnUseCase
import net.hydra.tunnel.domain.usecase.DeleteProfileUseCase
import net.hydra.tunnel.domain.usecase.DisconnectVpnUseCase
import net.hydra.tunnel.domain.usecase.GetActiveProfileUseCase
import net.hydra.tunnel.domain.usecase.GetProfilesUseCase
import net.hydra.tunnel.domain.usecase.SaveProfileUseCase
import net.hydra.tunnel.domain.usecase.SetActiveProfileUseCase
import net.hydra.tunnel.service.VpnConnectionManager
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.net.InetSocketAddress
import java.net.Socket
import javax.inject.Inject

data class ImportPreview(
    val profiles: List<ServerProfile>,
    val warnings: List<String>
)

data class QrCodeData(
    val profileName: String,
    val configUri: String
)

data class MainUiState(
    // Connection state
    val connectionState: ConnectionState = ConnectionState.Disconnected,
    val activeProfile: ServerProfile? = null,
    val activeChain: ProfileChain? = null,
    val proxyOnlyMode: Boolean = false,
    val debugLogging: Boolean = false,
    // Profile list state
    val profiles: List<ServerProfile> = emptyList(),
    val folders: List<Folder> = emptyList(),
    val chains: List<ProfileChain> = emptyList(),
    val connectedProfileId: Long? = null,
    val connectedChainId: Long? = null,
    val isLoading: Boolean = false,
    val error: String? = null,
    val exportedJson: String? = null,
    val importPreview: ImportPreview? = null,
    /** Input awaiting a password to decrypt (user pasted a hydra-bundle-enc:// URI). */
    val pendingEncryptedImport: String? = null,
    val qrCodeData: QrCodeData? = null,
    val showFirstLaunchAbout: Boolean = false,
    val trafficStats: TrafficStats = TrafficStats.EMPTY,
    val uploadSpeed: Long = 0,
    val downloadSpeed: Long = 0,
    // Session totals shown after disconnect
    val sessionTotalUpload: Long = 0,
    val sessionTotalDownload: Long = 0,
    // Ping results per profile ID
    val pingResults: Map<Long, PingResult> = emptyMap(),
    val isPingRunning: Boolean = false,
    /**
     * Resolvers used by the *current* on-screen ping results when the Global
     * DNS override was active. Set when a ping starts; cleared by
     * [MainViewModel.clearPingResults]. Empty otherwise — the indicator only
     * appears alongside actual ping activity, not whenever Global DNS is on.
     */
    val pingingViaGlobalDns: List<DnsResolver> = emptyList(),
    val sleepTimerRemainingSeconds: Int = 0,
    // Update checker
    val availableUpdate: net.hydra.tunnel.util.AppUpdate? = null,
    // DNS warning
    val dnsWarning: String? = null,
    // DNS pool scan progress (per-profile pool feature)
    val dnsPoolScan: net.hydra.tunnel.tunnel.DnsPoolScanState = net.hydra.tunnel.tunnel.DnsPoolScanState()
)

@HiltViewModel
class MainViewModel @Inject constructor(
    private val connectionManager: VpnConnectionManager,
    private val getProfilesUseCase: GetProfilesUseCase,
    private val getActiveProfileUseCase: GetActiveProfileUseCase,
    private val connectVpnUseCase: ConnectVpnUseCase,
    private val disconnectVpnUseCase: DisconnectVpnUseCase,
    private val setActiveProfileUseCase: SetActiveProfileUseCase,
    private val deleteProfileUseCase: DeleteProfileUseCase,
    private val saveProfileUseCase: SaveProfileUseCase,
    private val profileRepository: ProfileRepository,
    private val chainRepository: ChainRepository,
    private val resolverScannerRepository: ResolverScannerRepository,
    private val configExporter: ConfigExporter,
    private val configImporter: ConfigImporter,
    private val preferencesDataStore: PreferencesDataStore,
    private val folderDao: FolderDao,
    @dagger.hilt.android.qualifiers.ApplicationContext private val appContext: android.content.Context
) : ViewModel() {

    private val _uiState = MutableStateFlow(MainUiState())
    val uiState: StateFlow<MainUiState> = _uiState.asStateFlow()

    private var bootstrapPollingJob: Job? = null
    private var trafficPollingJob: Job? = null
    private var sleepTimerJob: Job? = null
    private var pingJob: Job? = null

    init {
        observeConnectionState()
        observeDnsWarning()
        observeDnsPoolScan()
        observeProfiles()
        observeChains()
        observeFolders()
        observeProxyOnlyMode()
        observeDebugLogging()
        checkFirstLaunch()
    }

    // ── Connection ──────────────────────────────────────────────────────

    private fun observeConnectionState() {
        viewModelScope.launch {
            connectionManager.connectionState.collect { state ->
                val connectedId = when (state) {
                    is ConnectionState.Connected -> state.profile.id
                    else -> null
                }
                val chainId = when (state) {
                    is ConnectionState.Connected -> if (state.chainId > 0) state.chainId else null
                    else -> null
                }
                _uiState.value = _uiState.value.copy(
                    connectionState = state,
                    connectedProfileId = if (chainId != null) null else connectedId,
                    connectedChainId = chainId,
                    error = if (state is ConnectionState.Error) state.message else _uiState.value.error
                )
                if (state is ConnectionState.Connecting) {
                } else {
                    stopBootstrapPolling()
                }
                if (state is ConnectionState.Connected) {
                    startTrafficPolling()
                    startSleepTimer()
                } else {
                    stopTrafficPolling()
                    cancelSleepTimer()
                }
            }
        }
    }

    private fun observeDnsWarning() {
        viewModelScope.launch {
            connectionManager.dnsWarning.collect { warning ->
                _uiState.value = _uiState.value.copy(dnsWarning = warning)
            }
        }
    }

    private fun observeDnsPoolScan() {
        viewModelScope.launch {
            connectionManager.dnsPoolScanState.collect { state ->
                _uiState.value = _uiState.value.copy(dnsPoolScan = state)
            }
        }
    }

    private fun stopBootstrapPolling() {
        bootstrapPollingJob?.cancel()
        bootstrapPollingJob = null
    }

    private fun startTrafficPolling() {
        trafficPollingJob?.cancel()
        // Clear previous session totals when a new connection starts
        _uiState.value = _uiState.value.copy(sessionTotalUpload = 0, sessionTotalDownload = 0)
        trafficPollingJob = viewModelScope.launch {
            // Observe the stats that the VPN service's notification poller already
            // refreshes — no need to call refreshTrafficStats() a second time.
            connectionManager.trafficStats.collect { current ->
                _uiState.value = _uiState.value.copy(
                    trafficStats = current,
                    uploadSpeed = current.uploadSpeed,
                    downloadSpeed = current.downloadSpeed
                )
            }
        }
    }

    private fun stopTrafficPolling() {
        trafficPollingJob?.cancel()
        trafficPollingJob = null
        // Save session totals before clearing, but only if there are actual stats.
        // State transitions Connected→Disconnecting→Disconnected call this twice;
        // the second call must not overwrite saved totals with zeros.
        val lastStats = _uiState.value.trafficStats
        val hasStats = lastStats.bytesSent > 0 || lastStats.bytesReceived > 0
        _uiState.value = _uiState.value.copy(
            trafficStats = TrafficStats.EMPTY,
            uploadSpeed = 0,
            downloadSpeed = 0,
            sessionTotalUpload = if (hasStats) lastStats.bytesSent else _uiState.value.sessionTotalUpload,
            sessionTotalDownload = if (hasStats) lastStats.bytesReceived else _uiState.value.sessionTotalDownload
        )
    }

    private fun startSleepTimer() {
        sleepTimerJob?.cancel()
        sleepTimerJob = viewModelScope.launch {
            val minutes = preferencesDataStore.sleepTimerMinutes.first()
            if (minutes <= 0) return@launch
            var remaining = minutes * 60
            _uiState.value = _uiState.value.copy(sleepTimerRemainingSeconds = remaining)
            while (remaining > 0) {
                delay(1000)
                remaining--
                _uiState.value = _uiState.value.copy(sleepTimerRemainingSeconds = remaining)
            }
            disconnect()
        }
    }

    private fun cancelSleepTimer() {
        sleepTimerJob?.cancel()
        sleepTimerJob = null
        _uiState.value = _uiState.value.copy(sleepTimerRemainingSeconds = 0)
    }

    fun userCancelSleepTimer() {
        cancelSleepTimer()
    }

    private fun observeProxyOnlyMode() {
        viewModelScope.launch {
            preferencesDataStore.proxyOnlyMode.collect { enabled ->
                _uiState.value = _uiState.value.copy(proxyOnlyMode = enabled)
            }
        }
    }

    private fun observeDebugLogging() {
        viewModelScope.launch {
            preferencesDataStore.debugLogging.collect { enabled ->
                _uiState.value = _uiState.value.copy(debugLogging = enabled)
            }
        }
    }


    private fun checkFirstLaunch() {
        viewModelScope.launch {
            val done = preferencesDataStore.firstLaunchDone.first()
            if (!done) {
                _uiState.value = _uiState.value.copy(showFirstLaunchAbout = true)
            }
        }
    }

    fun dismissFirstLaunchAbout() {
        _uiState.value = _uiState.value.copy(showFirstLaunchAbout = false)
        viewModelScope.launch {
            preferencesDataStore.setFirstLaunchDone()
        }
    }

    // ── Update Checker (removed: no check-for-update in HYDRA) ─────────

    fun dismissUpdate() {
        _uiState.value = _uiState.value.copy(availableUpdate = null)
    }

    fun skipUpdate() {
        val version = _uiState.value.availableUpdate?.versionName ?: return
        _uiState.value = _uiState.value.copy(availableUpdate = null)
        viewModelScope.launch {
            preferencesDataStore.setSkippedUpdateVersion(version)
        }
    }

    private fun observeProfiles() {
        viewModelScope.launch {
            _uiState.value = _uiState.value.copy(isLoading = true)
            combine(
                getProfilesUseCase(),
                getActiveProfileUseCase()
            ) { profiles, activeProfile ->
                Pair(profiles, activeProfile)
            }.collect { (profiles, activeProfile) ->
                _uiState.value = _uiState.value.copy(
                    profiles = profiles,
                    activeProfile = activeProfile,
                    isLoading = false
                )
            }
        }
    }

    fun connect(profile: ServerProfile? = null) {
        val targetProfile = profile ?: _uiState.value.activeProfile ?: _uiState.value.profiles.firstOrNull()
        if (targetProfile == null) {
            _uiState.value = _uiState.value.copy(error = "No profile available to connect")
            return
        }
        if (targetProfile.isExpired) {
            _uiState.value = _uiState.value.copy(error = "This profile has expired")
            return
        }
        connectionManager.connect(targetProfile)
    }

    fun disconnect() {
        connectionManager.disconnect()
    }

    fun toggleConnection() {
        when (_uiState.value.connectionState) {
            is ConnectionState.Connected,
            is ConnectionState.Connecting,
            is ConnectionState.Error -> disconnect()
            is ConnectionState.Disconnecting -> { /* ignore — already disconnecting */ }
            else -> connect()
        }
    }

    private fun observeChains() {
        viewModelScope.launch {
            combine(
                chainRepository.getAllChains(),
                chainRepository.getActiveChain()
            ) { chains, activeChain ->
                Pair(chains, activeChain)
            }.collect { (chains, activeChain) ->
                _uiState.value = _uiState.value.copy(
                    chains = chains,
                    activeChain = activeChain
                )
            }
        }
    }

    fun setActiveChain(chain: ProfileChain) {
        viewModelScope.launch {
            chainRepository.setActiveChain(chain.id)
        }
    }

    fun connectChain(chain: ProfileChain) {
        viewModelScope.launch {
            val profiles = chain.profileIds.mapNotNull { profileRepository.getProfileById(it) }
            if (profiles.size != chain.profileIds.size) {
                _uiState.value = _uiState.value.copy(error = "Some profiles in chain were deleted")
                return@launch
            }
            val validationError = ChainValidation.validate(profiles)
            if (validationError != null) {
                _uiState.value = _uiState.value.copy(error = validationError)
                return@launch
            }
            connectionManager.connectChain(chain, profiles.first())
        }
    }

    fun moveChain(fromIndex: Int, toIndex: Int) {
        val currentList = _uiState.value.chains.toMutableList()
        if (fromIndex < 0 || fromIndex >= currentList.size ||
            toIndex < 0 || toIndex >= currentList.size) return

        val item = currentList.removeAt(fromIndex)
        currentList.add(toIndex, item)
        _uiState.value = _uiState.value.copy(chains = currentList)

        viewModelScope.launch {
            chainRepository.updateChainOrder(currentList.map { it.id })
        }
    }

    fun deleteChain(chain: ProfileChain) {
        viewModelScope.launch {
            chainRepository.deleteChain(chain.id)
        }
    }

    fun setActiveProfile(profile: ServerProfile) {
        val state = _uiState.value.connectionState
        val isConnectedOrConnecting = state is ConnectionState.Connected ||
                state is ConnectionState.Connecting

        viewModelScope.launch {
            setActiveProfileUseCase(profile.id)
        }

        if (isConnectedOrConnecting && _uiState.value.connectedProfileId != profile.id) {
            connectionManager.reconnect(profile)
        }
    }

    fun clearError() {
        _uiState.value = _uiState.value.copy(error = null)
    }

    // ── Profile Management ──────────────────────────────────────────────

    fun moveProfile(fromIndex: Int, toIndex: Int) {
        val currentList = _uiState.value.profiles.toMutableList()
        if (fromIndex < 0 || fromIndex >= currentList.size ||
            toIndex < 0 || toIndex >= currentList.size) return

        val item = currentList.removeAt(fromIndex)
        currentList.add(toIndex, item)
        _uiState.value = _uiState.value.copy(profiles = currentList)

        viewModelScope.launch {
            profileRepository.updateProfileOrder(currentList.map { it.id })
        }
    }

    fun togglePinProfile(profile: ServerProfile) {
        viewModelScope.launch {
            profileRepository.togglePinned(profile.id)
        }
    }

    fun deleteProfile(profile: ServerProfile) {
        viewModelScope.launch {
            val result = deleteProfileUseCase(profile.id)
            if (result.isFailure) {
                _uiState.value = _uiState.value.copy(
                    error = result.exceptionOrNull()?.message ?: "Failed to delete profile"
                )
            }
        }
    }

    fun deleteDuplicateProfiles() {
        viewModelScope.launch {
            val profiles = _uiState.value.profiles
            val connectedId = (_uiState.value.connectionState as? ConnectionState.Connected)
                ?.profile?.id

            // Group by connection-relevant fields; keep the first (oldest by sortOrder) in each group
            val seen = mutableSetOf<String>()
            val duplicateIds = mutableListOf<Long>()
            for (profile in profiles) {
                val key = profile.duplicateKey()
                if (!seen.add(key)) {
                    // Skip the currently connected profile
                    if (profile.id != connectedId) {
                        duplicateIds.add(profile.id)
                    }
                }
            }
            for (id in duplicateIds) {
                deleteProfileUseCase(id)
            }
        }
    }

    private fun ServerProfile.duplicateKey(): String = listOf(
        tunnelType.value, domain, dnsttPublicKey, dohUrl,
        sshHost, sshPort, sshUsername, sshPassword, sshAuthType.name, sshPrivateKey,
        resolvers.map { "${it.host}:${it.port}" }.sorted().joinToString(","),
        naivePort, naiveUsername, naivePassword,
        socksUsername.orEmpty(), socksPassword.orEmpty(),
        torBridgeLines
    ).joinToString("|")

    fun deleteAllProfiles() {
        viewModelScope.launch {
            // Disconnect first so no profile is protected from deletion
            if (_uiState.value.connectionState is ConnectionState.Connected ||
                _uiState.value.connectionState is ConnectionState.Connecting) {
                connectionManager.disconnect()
                // Give VPN service time to clean up so connectedProfile is cleared
                kotlinx.coroutines.delay(500)
            }
            for (profile in _uiState.value.profiles) {
                deleteProfileUseCase(profile.id)
            }
        }
    }

    // ── Import / Export ─────────────────────────────────────────────────

    fun exportProfile(profile: ServerProfile, hideResolvers: Boolean = false) {
        if (profile.isLocked) {
            _uiState.value = _uiState.value.copy(error = "Cannot export a locked profile")
            return
        }
        val json = configExporter.exportSingleProfile(profile, hideResolvers)
        _uiState.value = _uiState.value.copy(exportedJson = json)
    }

    fun exportProfileLocked(
        profile: ServerProfile,
        password: String,
        expirationDate: Long = 0,
        allowSharing: Boolean = false,
        boundDeviceId: String = "",
        hideResolvers: Boolean = false
    ) {
        val json = configExporter.exportSingleProfileLocked(
            profile, password, expirationDate, allowSharing, boundDeviceId, hideResolvers
        )
        _uiState.value = _uiState.value.copy(exportedJson = json)
    }

    fun exportAllProfiles() {
        val profiles = _uiState.value.profiles.filter { !it.isLocked }
        if (profiles.isEmpty()) {
            _uiState.value = _uiState.value.copy(error = "No exportable profiles")
            return
        }
        val json = configExporter.exportAllProfiles(profiles)
        _uiState.value = _uiState.value.copy(exportedJson = json)
    }

    fun exportAllProfilesEncrypted(
        bundlePassword: String,
        profilePassword: String = "",
        expirationDate: Long = 0,
        allowSharing: Boolean = false,
        boundDeviceId: String = "",
        hideResolvers: Boolean = false
    ) {
        val profiles = _uiState.value.profiles.filter { !it.isLocked }
        if (profiles.isEmpty()) {
            _uiState.value = _uiState.value.copy(error = "No exportable profiles")
            return
        }
        try {
            val encrypted = configExporter.exportAllProfilesEncrypted(
                profiles,
                bundlePassword,
                profilePassword,
                expirationDate,
                allowSharing,
                boundDeviceId,
                hideResolvers
            )
            _uiState.value = _uiState.value.copy(exportedJson = encrypted)
        } catch (e: Exception) {
            _uiState.value = _uiState.value.copy(error = "Failed to encrypt: ${e.message}")
        }
    }

    fun clearExportedJson() {
        _uiState.value = _uiState.value.copy(exportedJson = null)
    }

    fun parseImportConfig(json: String, bundlePassword: String? = null) {
        // A tree bundle (folders + profiles) is handled here so normal config
        // imports keep their existing preview flow.
        val tree = TreeBundle.parse(json)
        if (tree != null) {
            importTree(tree, targetFolderId = 0L)
            return
        }
        val result = configImporter.parseAndImport(
            json, connectionManager.getDeviceId(), bundlePassword
        )
        when (result) {
            is ImportResult.Success -> {
                _uiState.value = _uiState.value.copy(
                    importPreview = ImportPreview(result.profiles, result.warnings),
                    pendingEncryptedImport = null
                )
            }
            is ImportResult.Error -> {
                _uiState.value = _uiState.value.copy(error = result.message)
            }
            ImportResult.NeedsPassword -> {
                _uiState.value = _uiState.value.copy(pendingEncryptedImport = json)
            }
        }
    }

    fun cancelEncryptedImport() {
        _uiState.value = _uiState.value.copy(pendingEncryptedImport = null)
    }

    fun confirmImport() {
        val preview = _uiState.value.importPreview ?: return
        viewModelScope.launch {
            try {
                for (profile in preview.profiles.reversed()) {
                    saveProfileUseCase(profile)
                }
                _uiState.value = _uiState.value.copy(
                    importPreview = null,
                    error = null
                )
            } catch (e: Exception) {
                _uiState.value = _uiState.value.copy(
                    error = "Failed to import profiles: ${e.message}",
                    importPreview = null
                )
            }
        }
    }

    fun cancelImport() {
        _uiState.value = _uiState.value.copy(importPreview = null)
    }

    // ── Subscriptions ───────────────────────────────────────────────────

    private val SUB_KEYS = listOf(
        SubscriptionManager.KEY_VLESS,
        SubscriptionManager.KEY_VMESS,
        SubscriptionManager.KEY_TROJAN,
        SubscriptionManager.KEY_SHADOWSOCKS
    )

    /** Sets the feed for the built-in "subs" tree and fills one account per protocol. */
    fun addSubscription(name: String, url: String) {
        val trimmedUrl = url.trim()
        if (trimmedUrl.isEmpty()) {
            _uiState.value = _uiState.value.copy(error = "Subscription URL is empty")
            return
        }
        appContext.getSharedPreferences("hydra_subscriptions", android.content.Context.MODE_PRIVATE)
            .edit().putString(SUBS_SOURCE_KEY, trimmedUrl).apply()
        viewModelScope.launch {
            withContext(Dispatchers.IO) { SubscriptionManager.clearPool(appContext, SUBSCRIPTION_SUBS_FOLDER_ID) }
            refreshSubscription(SUBSCRIPTION_SUBS_FOLDER_ID, trimmedUrl, rotate = false)
        }
    }

    /** Rotates the single account of [profile]'s protocol inside the "subs" tree. */
    fun rotateSubsProtocol(profile: ServerProfile) {
        val key = when (profile.tunnelType) {
            TunnelType.VLESS -> SubscriptionManager.KEY_VLESS
            TunnelType.VMESS -> SubscriptionManager.KEY_VMESS
            TunnelType.TROJAN -> SubscriptionManager.KEY_TROJAN
            TunnelType.SHADOWSOCKS -> SubscriptionManager.KEY_SHADOWSOCKS
            else -> return
        }
        viewModelScope.launch {
            withContext(Dispatchers.IO) {
                var pool: SubscriptionManager.Pool? = SubscriptionManager.loadPool(appContext, SUBSCRIPTION_SUBS_FOLDER_ID)
                if (pool == null || pool.forType(key).isEmpty()) {
                    val url = appContext.getSharedPreferences("hydra_subscriptions", android.content.Context.MODE_PRIVATE)
                        .getString(SUBS_SOURCE_KEY, null) ?: SubscriptionManager.EXAMPLE_URL
                    val raw = SubscriptionManager.fetch(url) ?: return@withContext
                    val fresh = SubscriptionManager.buildPool(url, SubscriptionManager.decodeFeed(raw))
                    pool = if (pool != null) fresh.copy(
                        idxVless = pool.idxVless, idxVmess = pool.idxVmess,
                        idxTrojan = pool.idxTrojan, idxShadowsocks = pool.idxShadowsocks
                    ) else fresh
                }
                val p = pool ?: return@withContext
                val list = p.forType(key)
                val pick = SubscriptionManager.pickActive(list, p.indexFor(key) + 1) ?: return@withContext
                writeSubscriptionProfile(SUBSCRIPTION_SUBS_FOLDER_ID, key, pick.first)
                SubscriptionManager.savePool(appContext, SUBSCRIPTION_SUBS_FOLDER_ID, p.withIndex(key, pick.second))
            }
        }
    }

    private val SUBS_SOURCE_KEY = "subs_source"


    fun updateSubscription(folder: Folder) {
        viewModelScope.launch { refreshSubscription(folder.id, folder.subscriptionUrl, rotate = false) }
    }

    fun rotateSubscription(folder: Folder) {
        viewModelScope.launch {
            withContext(Dispatchers.IO) {
                // No cached candidates: fetch once, then rotate from the new pool.
                var pool: SubscriptionManager.Pool =
                    SubscriptionManager.loadPool(appContext, folder.id) ?: run {
                        val raw = SubscriptionManager.fetch(folder.subscriptionUrl) ?: return@withContext
                        SubscriptionManager.buildPool(folder.subscriptionUrl, SubscriptionManager.decodeFeed(raw))
                    }
                for (key in SUB_KEYS) {
                    val list = pool.forType(key)
                    if (list.isEmpty()) continue
                    val pick = SubscriptionManager.pickActive(list, pool.indexFor(key) + 1) ?: continue
                    writeSubscriptionProfile(folder.id, key, pick.first)
                    pool = pool.withIndex(key, pick.second)
                }
                SubscriptionManager.savePool(appContext, folder.id, pool)
            }
        }
    }


    /** Rotate using a specifically chosen subscription source (built-in list or custom URL). */
    fun rotateSubscriptionFrom(folder: Folder, url: String) {
        val trimmed = url.trim()
        if (trimmed.isEmpty()) { rotateSubscription(folder); return }
        if (trimmed == folder.subscriptionUrl) { rotateSubscription(folder); return }
        viewModelScope.launch {
            // Remember the chosen source on the folder, drop the old pool so the
            // first pick comes from the new feed.
            folderDao.updateFolder(
                FolderEntity(
                    id = folder.id, name = folder.name, parentId = folder.parentId,
                    sortOrder = folder.sortOrder, subscriptionUrl = trimmed,
                    createdAt = folder.createdAt, updatedAt = System.currentTimeMillis()
                )
            )
            SubscriptionManager.clearPool(appContext, folder.id)
            refreshSubscription(folder.id, trimmed, rotate = false)
        }
    }

    private suspend fun refreshSubscription(folderId: Long, url: String, rotate: Boolean) {
        withContext(Dispatchers.IO) {
            val raw = SubscriptionManager.fetch(url)
            if (raw == null) {
                _uiState.value = _uiState.value.copy(error = "Subscription fetch failed: no network or URL invalid")
                return@withContext
            }
            val lines = SubscriptionManager.decodeFeed(raw)
            if (lines.isEmpty()) {
                _uiState.value = _uiState.value.copy(error = "Subscription feed contained no URIs")
                return@withContext
            }
            val prev = SubscriptionManager.loadPool(appContext, folderId)
            var pool = SubscriptionManager.buildPool(url, lines).let { fresh ->
                if (prev != null) fresh.copy(
                    idxVless = prev.idxVless, idxVmess = prev.idxVmess,
                    idxTrojan = prev.idxTrojan, idxShadowsocks = prev.idxShadowsocks
                ) else fresh
            }
            SubscriptionManager.savePool(appContext, folderId, pool)
            var created = 0
            for (key in SUB_KEYS) {
                val list = pool.forType(key)
                if (list.isEmpty()) continue
                val start = if (rotate) pool.indexFor(key) + 1 else pool.indexFor(key)
                val pick = SubscriptionManager.pickActive(list, start) ?: continue
                if (writeSubscriptionProfile(folderId, key, pick.first)) created++
                pool = pool.withIndex(key, pick.second)
            }
            SubscriptionManager.savePool(appContext, folderId, pool)
            _uiState.value = _uiState.value.copy(
                error = if (created == 0) "No usable VLESS/VMess/Trojan node in subscription" else null
            )
        }
    }

    /** Parses [uri] and stores it as the single profile of its protocol in [folderId]. */
    private suspend fun writeSubscriptionProfile(folderId: Long, key: String, uri: String): Boolean {
        val type = SubscriptionManager.tunnelTypeForKey(key) ?: return false
        val result = configImporter.parseAndImport(uri, connectionManager.getDeviceId())
        if (result !is ImportResult.Success || result.profiles.isEmpty()) return false
        val existing = _uiState.value.profiles.filter { it.folderId == folderId && it.tunnelType == type }
        val incoming = result.profiles.first().copy(
            name = "SUB ${type.displayName}", folderId = folderId, isExample = false, isActive = false
        )
        val old = existing.firstOrNull()
        if (old != null) {
            profileRepository.updateProfile(incoming.copy(id = old.id, sortOrder = old.sortOrder))
            existing.drop(1).forEach { profileRepository.deleteProfile(it.id) }
        } else {
            saveProfileUseCase(incoming)
        }
        return true
    }

    // ── Folder tree ─────────────────────────────────────────────────────

    private fun observeFolders() {
        viewModelScope.launch {
            folderDao.getAllFolders().collect { entities ->
                _uiState.value = _uiState.value.copy(folders = entities.map { it.toFolder() })
            }
        }
    }

    private fun FolderEntity.toFolder() = Folder(
        id = id, name = name, parentId = parentId, sortOrder = sortOrder,
        subscriptionUrl = subscriptionUrl, createdAt = createdAt, updatedAt = updatedAt
    )

    fun addFolder(name: String, parentId: Long = 0L) {
        val trimmed = name.trim().ifEmpty { "New folder" }
        viewModelScope.launch {
            val max = folderDao.getMaxSortOrder(parentId) ?: -1
            val now = System.currentTimeMillis()
            folderDao.insertFolder(
                FolderEntity(name = trimmed, parentId = parentId, sortOrder = max + 1, createdAt = now, updatedAt = now)
            )
        }
    }

    fun renameFolder(folder: Folder, newName: String) {
        val trimmed = newName.trim()
        if (trimmed.isEmpty()) return
        viewModelScope.launch {
            folderDao.updateFolder(
                FolderEntity(
                    id = folder.id, name = trimmed, parentId = folder.parentId,
                    sortOrder = folder.sortOrder, subscriptionUrl = folder.subscriptionUrl,
                    createdAt = folder.createdAt, updatedAt = System.currentTimeMillis()
                )
            )
        }
    }

    fun deleteFolder(folder: Folder) {
        viewModelScope.launch {
            // Children (folders and profiles) move up one level instead of being
            // deleted: deleting a folder must never destroy profiles by surprise.
            folderDao.reparentChildren(folder.id, folder.parentId)
            for (p in _uiState.value.profiles) {
                if (p.folderId == folder.id) {
                    profileRepository.updateProfile(p.copy(folderId = folder.parentId))
                }
            }
            folderDao.deleteFolder(folder.id)
        }
    }

    /** Moves [folder] under [newParentId], refusing cycles (into itself/descendant). */
    fun moveFolder(folder: Folder, newParentId: Long) {
        if (folder.id == newParentId) return
        val folders = _uiState.value.folders
        var cursor = newParentId
        var guard = 0
        while (cursor != 0L && guard++ < 1000) {
            if (cursor == folder.id) return
            cursor = folders.firstOrNull { it.id == cursor }?.parentId ?: 0L
        }
        viewModelScope.launch {
            folderDao.updateFolder(
                FolderEntity(
                    id = folder.id, name = folder.name, parentId = newParentId,
                    sortOrder = folder.sortOrder, subscriptionUrl = folder.subscriptionUrl,
                    createdAt = folder.createdAt, updatedAt = System.currentTimeMillis()
                )
            )
        }
    }

    fun moveProfileToFolder(profile: ServerProfile, folderId: Long) {
        viewModelScope.launch {
            profileRepository.updateProfile(profile.copy(folderId = folderId))
        }
    }

    /** Copy of a profile (works for examples too); the copy is a normal profile. */
    fun duplicateProfile(profile: ServerProfile) {
        viewModelScope.launch {
            val existing = _uiState.value.profiles.map { it.name }.toSet()
            var name = "${profile.name} (copy)"
            var n = 2
            while (name in existing) { name = "${profile.name} (copy ${n++})" }
            val now = System.currentTimeMillis()
            saveProfileUseCase(
                profile.copy(
                    id = 0, name = name, isActive = false, isExample = false,
                    lastConnectedAt = 0, createdAt = now, updatedAt = now
                )
            )
        }
    }

    /** Exports the whole tree (rootFolderId == null) or one folder subtree. */
    fun exportTreeJson(rootFolderId: Long?) {
        viewModelScope.launch(Dispatchers.Default) {
            val json = TreeBundle.export(
                _uiState.value.folders, _uiState.value.profiles, rootFolderId, configExporter
            )
            if (json.isBlank()) {
                _uiState.value = _uiState.value.copy(error = "Nothing to export in this folder")
            } else {
                _uiState.value = _uiState.value.copy(exportedJson = json)
            }
        }
    }

    private fun importTree(parsed: TreeBundle.Parsed, targetFolderId: Long) {
        viewModelScope.launch {
            try {
                val now = System.currentTimeMillis()
                val keyToNew = mutableMapOf<Long, Long>()
                val pending = parsed.folders.toMutableList()
                var guard = 0
                while (pending.isNotEmpty() && guard++ < 10000) {
                    val it = pending.iterator()
                    var progressed = false
                    while (it.hasNext()) {
                        val f = it.next()
                        val parentNew = when {
                            f.parentKey == 0L -> targetFolderId
                            keyToNew.containsKey(f.parentKey) -> keyToNew[f.parentKey]
                            else -> null
                        }
                        if (parentNew != null) {
                            val id = folderDao.insertFolder(
                                FolderEntity(
                                    name = f.name, parentId = parentNew, sortOrder = f.sortOrder,
                                    subscriptionUrl = f.subscriptionUrl, createdAt = now, updatedAt = now
                                )
                            )
                            keyToNew[f.key] = id
                            it.remove()
                            progressed = true
                        }
                    }
                    if (!progressed) break
                }

                var failed = 0
                var imported = 0
                for (ip in parsed.profiles) {
                    val result = configImporter.parseAndImport(ip.config, connectionManager.getDeviceId())
                    if (result is ImportResult.Success) {
                        val folderId = keyToNew[ip.folderKey] ?: targetFolderId
                        for (p in result.profiles.reversed()) {
                            saveProfileUseCase(p.copy(folderId = folderId))
                            imported++
                        }
                    } else {
                        failed++
                    }
                }
                _uiState.value = _uiState.value.copy(
                    importPreview = null,
                    error = if (failed > 0) "$failed profile(s) in the tree bundle could not be read" else null
                )
                if (imported == 0 && failed == 0) {
                    _uiState.value = _uiState.value.copy(error = "Tree bundle contained no profiles")
                }
            } catch (e: Exception) {
                _uiState.value = _uiState.value.copy(error = "Failed to import tree: ${e.message}")
            }
        }
    }

    fun showQrCode(profile: ServerProfile, hideResolvers: Boolean = false) {
        if (profile.isLocked) {
            _uiState.value = _uiState.value.copy(error = "Cannot export a locked profile")
            return
        }
        val configUri = configExporter.exportSingleProfile(profile, hideResolvers)
        _uiState.value = _uiState.value.copy(
            qrCodeData = QrCodeData(profile.name, configUri)
        )
    }

    fun clearQrCode() {
        _uiState.value = _uiState.value.copy(qrCodeData = null)
    }

    fun showQrCodeLocked(
        profile: ServerProfile,
        password: String,
        expirationDate: Long = 0,
        allowSharing: Boolean = false,
        boundDeviceId: String = "",
        hideResolvers: Boolean = false
    ) {
        val configUri = configExporter.exportSingleProfileLocked(
            profile, password, expirationDate, allowSharing, boundDeviceId, hideResolvers
        )
        _uiState.value = _uiState.value.copy(
            qrCodeData = QrCodeData(profile.name, configUri)
        )
    }

    fun reExportLockedProfile(profile: ServerProfile) {
        try {
            val json = configExporter.reExportLockedProfile(profile)
            _uiState.value = _uiState.value.copy(exportedJson = json)
        } catch (e: Exception) {
            _uiState.value = _uiState.value.copy(error = e.message ?: "Re-export failed")
        }
    }

    fun showQrCodeLockedReExport(profile: ServerProfile) {
        try {
            val configUri = configExporter.reExportLockedProfile(profile)
            _uiState.value = _uiState.value.copy(
                qrCodeData = QrCodeData(profile.name, configUri)
            )
        } catch (e: Exception) {
            _uiState.value = _uiState.value.copy(error = e.message ?: "Re-export failed")
        }
    }

    fun getDeviceId(): String = connectionManager.getDeviceId()

    // ── Real Ping (full E2E tunnel handshake) ───────────────────────────

    companion object {
        /** Tunnel types that use DNS tunneling and support E2E testing */
        private val E2E_TUNNEL_TYPES = setOf(
            TunnelType.DNSTT, TunnelType.DNSTT_SSH,
            TunnelType.NOIZDNS, TunnelType.NOIZDNS_SSH
        )
        /** Tunnel types ping can't test: no server reachable over plain TCP. */
        private val PING_UNSUPPORTED_TYPES = emptySet<TunnelType>()
        private const val E2E_TEST_URL = "http://www.gstatic.com/generate_204"
        /** Per-resolver E2E test timeout. With HTTP verification removed and
         *  the warmup SOCKS5 CONNECT dropped, the only significant cost is
         *  the Noise/QUIC handshake (~2–5s typical). 8s leaves ~3s headroom
         *  for cold/loaded resolvers without dragging on dead ones. */
        private const val E2E_TIMEOUT_MS = 8000L
        /** Total budget across all resolvers for a single profile. A profile
         *  with many dead resolvers won't block the whole ping job — after
         *  this budget, remaining resolvers are skipped and the last error
         *  is surfaced. */
        private const val E2E_TOTAL_BUDGET_MS = 15000L
    }

    fun pingAllProfiles() {
        if (_uiState.value.isPingRunning) {
            cancelPing()
            return
        }

        val profiles = _uiState.value.profiles
        if (profiles.isEmpty()) return

        val skipped = PING_UNSUPPORTED_TYPES
        val initial = profiles.associate { profile ->
            profile.id to if (profile.tunnelType in skipped) {
                PingResult.Skipped
            } else {
                PingResult.Pending
            }
        }
        _uiState.value = _uiState.value.copy(pingResults = initial, isPingRunning = true)

        pingJob = viewModelScope.launch {
            _uiState.value = _uiState.value.copy(
                pingingViaGlobalDns = preferencesDataStore.parsedGlobalResolvers()
            )
            try {
                val tcpProfiles = profiles.filter {
                    it.tunnelType !in skipped && it.tunnelType !in E2E_TUNNEL_TYPES
                }
                val e2eProfiles = profiles.filter {
                    it.tunnelType in E2E_TUNNEL_TYPES
                }

                // Launch all TCP pings in parallel
                val tcpJobs = tcpProfiles.map { profile ->
                    launch {
                        val result = pingProfileTcp(profile)
                        _uiState.value = _uiState.value.copy(
                            pingResults = _uiState.value.pingResults + (profile.id to result)
                        )
                    }
                }

                // E2E tests run sequentially: Slipstream still uses the singleton
                // native lib; DNSTT/NoizDNS/Vaydns now use the isolated variant
                // and *could* run in parallel, but a mixed list is simplest to
                // schedule one-at-a-time.
                val e2eJob = launch {
                    for (profile in e2eProfiles) {
                        val result = testProfileE2e(profile)
                        _uiState.value = _uiState.value.copy(
                            pingResults = _uiState.value.pingResults + (profile.id to result)
                        )
                    }
                }

                tcpJobs.forEach { it.join() }
                e2eJob.join()
            } finally {
                _uiState.value = _uiState.value.copy(isPingRunning = false)
            }
        }
    }

    fun pingAllProfilesSimple() {
        if (_uiState.value.isPingRunning) {
            cancelPing()
            return
        }

        val profiles = _uiState.value.profiles
        if (profiles.isEmpty()) return

        val skipped = PING_UNSUPPORTED_TYPES
        val initial = profiles.associate { profile ->
            profile.id to if (profile.tunnelType in skipped) {
                PingResult.Skipped
            } else {
                PingResult.Pending
            }
        }
        _uiState.value = _uiState.value.copy(pingResults = initial, isPingRunning = true)

        pingJob = viewModelScope.launch {
            _uiState.value = _uiState.value.copy(
                pingingViaGlobalDns = preferencesDataStore.parsedGlobalResolvers()
            )
            try {
                val jobs = profiles.filter { it.tunnelType !in skipped }.map { profile ->
                    launch {
                        val target = getSimplePingTarget(profile)
                        val result = if (target != null) {
                            pingTcp(target.first, target.second)
                        } else {
                            PingResult.Error("No target")
                        }
                        _uiState.value = _uiState.value.copy(
                            pingResults = _uiState.value.pingResults + (profile.id to result)
                        )
                    }
                }
                jobs.forEach { it.join() }
            } finally {
                _uiState.value = _uiState.value.copy(isPingRunning = false)
            }
        }
    }

    private suspend fun getSimplePingTarget(profile: ServerProfile): Pair<String, Int>? {
        // Try direct TCP target first
        getTcpTarget(profile)?.let { return it }
        // For DNS-tunneled profiles, ping the first resolver — honoring the
        // global DNS override so the test mirrors what Connect actually uses.
        val resolver = effectiveResolvers(profile).firstOrNull() ?: return null
        return resolver.host to resolver.port
    }

    /**
     * Resolvers that Connect would actually use for [profile]: the user's
     * Global DNS override list when enabled and non-empty, otherwise the
     * profile's own resolvers.
     */
    private suspend fun effectiveResolvers(profile: ServerProfile): List<DnsResolver> {
        return preferencesDataStore.parsedGlobalResolvers().ifEmpty { profile.resolvers }
    }

    private suspend fun pingTcp(host: String, port: Int): PingResult {
        return withContext(Dispatchers.IO) {
            try {
                val socket = Socket()
                val start = System.nanoTime()
                socket.connect(InetSocketAddress(host, port), 5000)
                val elapsed = (System.nanoTime() - start) / 1_000_000
                socket.close()
                PingResult.Success(elapsed)
            } catch (e: Exception) {
                val msg = when (e) {
                    is java.net.SocketTimeoutException -> "Timeout"
                    is java.net.ConnectException -> "Refused"
                    is java.net.UnknownHostException -> "DNS failed"
                    else -> e.message?.take(20) ?: "Failed"
                }
                PingResult.Error(msg)
            }
        }
    }

    fun pingSingleProfile(profile: ServerProfile) {
        if (profile.tunnelType in PING_UNSUPPORTED_TYPES) return

        _uiState.value = _uiState.value.copy(
            pingResults = _uiState.value.pingResults + (profile.id to PingResult.Pending)
        )

        viewModelScope.launch {
            _uiState.value = _uiState.value.copy(
                pingingViaGlobalDns = preferencesDataStore.parsedGlobalResolvers()
            )
            val result = if (profile.tunnelType in E2E_TUNNEL_TYPES) {
                testProfileE2e(profile)
            } else {
                pingProfileTcp(profile)
            }
            _uiState.value = _uiState.value.copy(
                pingResults = _uiState.value.pingResults + (profile.id to result)
            )
        }
    }

    fun cancelPing() {
        pingJob?.cancel()
        pingJob = null
        _uiState.value = _uiState.value.copy(isPingRunning = false)
    }

    fun clearPingResults() {
        _uiState.value = _uiState.value.copy(pingResults = emptyMap(), pingingViaGlobalDns = emptyList())
    }

    /**
     * Persistently reorder the profile list ascending by last-measured ping
     * latency. Profiles without a successful ping keep their relative order
     * and sit at the bottom. Mirrors [moveProfile] by updating both in-memory
     * state and DB so the new order survives restarts.
     */
    fun sortProfilesByPing() {
        val current = _uiState.value.profiles
        val pings = _uiState.value.pingResults
        val sorted = current.sortedBy { profile ->
            (pings[profile.id] as? PingResult.Success)?.latencyMs ?: Long.MAX_VALUE
        }
        if (sorted == current) return
        _uiState.value = _uiState.value.copy(profiles = sorted)
        viewModelScope.launch {
            profileRepository.updateProfileOrder(sorted.map { it.id })
        }
    }

    /**
     * E2E test for DNS-tunneled profiles: starts a real tunnel with the first resolver,
     * performs a handshake and HTTP/SSH verification, then reports total latency.
     */
    private suspend fun testProfileE2e(profile: ServerProfile): PingResult {
        // Honor Global DNS override so the test mirrors what Connect uses.
        val resolvers = effectiveResolvers(profile)
        if (resolvers.isEmpty()) return PingResult.Error("No resolver")

        // Try resolvers in order — if the first is geo-blocked / rate-limited
        // right now, the profile can still work through a later one, so we
        // shouldn't mark the whole profile as failed on the first resolver's
        // error. Stop at the first success; otherwise surface the last error.
        // Hard-bound total time via E2E_TOTAL_BUDGET_MS so a profile with many
        // dead resolvers doesn't stall the ping job: remaining resolvers are
        // skipped once the budget is exhausted.
        val budgetStart = System.currentTimeMillis()
        var lastError = "Failed"
        for ((index, resolver) in resolvers.withIndex()) {
            val elapsed = System.currentTimeMillis() - budgetStart
            val remainingBudget = E2E_TOTAL_BUDGET_MS - elapsed
            if (remainingBudget <= 1000L) {
                lastError = "Timeout (${index} of ${resolvers.size} resolvers tried)"
                break
            }
            val perResolverTimeout = minOf(E2E_TIMEOUT_MS, remainingBudget)
            try {
                // Use the *isolated* variant: spins up an ephemeral DNSTT/NoizDNS/
                // Vaydns client on a unique port instead of reusing the singleton
                // DnsttBridge / DnsttSocksBridge that the live VPN session owns.
                // Fixes the flaky "Bridge start failed" / port-collision errors
                // seen when testing multiple DNS-tunnel profiles sequentially.
                val result: E2eTestResult = resolverScannerRepository.testResolverE2eIsolated(
                    resolverHost = resolver.host,
                    resolverPort = resolver.port,
                    profile = profile,
                    testUrl = E2E_TEST_URL,
                    timeoutMs = perResolverTimeout,
                    // fullVerification=false: stop after the tunnel warmup
                    // handshake (Noise + KCP + smux + remote Dante SOCKS5
                    // CONNECT for non-SSH, SSH banner read for SSH variants).
                    // That already requires bidirectional data flow through
                    // the entire tunnel stack — strong enough proof of
                    // "reachability" without the false negatives caused by
                    // fetching gstatic.com over a 12s budget.
                    fullVerification = false
                ) { phase ->
                    val prefix = if (resolvers.size > 1) "[${index + 1}/${resolvers.size}] " else ""
                    _uiState.value = _uiState.value.copy(
                        pingResults = _uiState.value.pingResults + (profile.id to PingResult.Testing(prefix + phase))
                    )
                }

                if (result.success) {
                    return PingResult.Success(result.totalMs)
                }
                lastError = result.errorMessage?.take(25) ?: "Failed"
            } catch (e: Exception) {
                lastError = e.message?.take(25) ?: "Failed"
            }
        }
        return PingResult.Error(lastError)
    }

    /**
     * Simple TCP ping for non-tunnel profiles (SSH, Naive, DOH).
     */
    private suspend fun pingProfileTcp(profile: ServerProfile): PingResult {
        val target = getTcpTarget(profile) ?: return PingResult.Error("No target")

        return withContext(Dispatchers.IO) {
            try {
                val socket = Socket()
                val start = System.nanoTime()
                socket.connect(InetSocketAddress(target.first, target.second), 5000)
                val elapsed = (System.nanoTime() - start) / 1_000_000
                socket.close()
                PingResult.Success(elapsed)
            } catch (e: Exception) {
                val msg = when (e) {
                    is java.net.SocketTimeoutException -> "Timeout"
                    is java.net.ConnectException -> "Refused"
                    is java.net.UnknownHostException -> "DNS failed"
                    else -> e.message?.take(20) ?: "Failed"
                }
                PingResult.Error(msg)
            }
        }
    }

    private fun getTcpTarget(profile: ServerProfile): Pair<String, Int>? {
        return when (profile.tunnelType) {
            TunnelType.SSH -> profile.domain to profile.sshPort
            TunnelType.DOH -> {
                val host = try {
                    java.net.URL(profile.dohUrl).host
                } catch (_: Exception) { return null }
                host to 443
            }
            TunnelType.SOCKS5 -> profile.domain to profile.socks5ServerPort
            TunnelType.VLESS -> {
                // Test reachability to the CDN edge — that's what the TLS/WS
                // handshake will hit. Fall back to the configured domain on
                // 443 if the user didn't pin a specific CDN IP.
                val host = profile.cdnIp.takeIf { it.isNotBlank() } ?: profile.domain
                val port = if (profile.cdnPort > 0) profile.cdnPort else 443
                if (host.isBlank()) null else host to port
            }
            TunnelType.VMESS, TunnelType.TROJAN -> {
                // Both dial the configured host directly (with optional TLS).
                val host = profile.domain
                val port = if (profile.cdnPort > 0) profile.cdnPort else 443
                if (host.isBlank()) null else host to port
            }
            else -> null
        }
    }
}

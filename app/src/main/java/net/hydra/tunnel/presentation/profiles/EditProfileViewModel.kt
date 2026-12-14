package net.hydra.tunnel.presentation.profiles

import android.content.Context
import android.net.ConnectivityManager
import androidx.lifecycle.SavedStateHandle
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import net.hydra.tunnel.domain.model.CongestionControl
import net.hydra.tunnel.domain.model.DnsResolver
import net.hydra.tunnel.domain.model.ResolverMode
import net.hydra.tunnel.domain.model.DnsTransport
import net.hydra.tunnel.domain.model.ServerProfile
import net.hydra.tunnel.domain.model.SshAuthType
import net.hydra.tunnel.domain.model.ConnectionState
import net.hydra.tunnel.domain.model.TunnelType
import net.hydra.tunnel.domain.usecase.GetProfileByIdUseCase
import net.hydra.tunnel.domain.usecase.SaveProfileUseCase
import net.hydra.tunnel.domain.usecase.SetActiveProfileUseCase
import net.hydra.tunnel.util.LockPasswordUtil
import net.hydra.tunnel.service.VpnConnectionManager
import net.hydra.tunnel.tunnel.DOH_SERVERS
import net.hydra.tunnel.tunnel.DohBridge
import net.hydra.tunnel.tunnel.DohServer
import dagger.hilt.android.lifecycle.HiltViewModel
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.joinAll
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.net.ConnectException
import java.net.SocketTimeoutException
import java.net.UnknownHostException
import javax.inject.Inject
import javax.net.ssl.SSLException
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONObject

data class DohTestResult(
    val name: String,
    val url: String,
    val latencyMs: Long? = null,
    val error: String? = null
) {
    val isSuccess: Boolean get() = latencyMs != null && error == null
}

/** Which DoH servers to include in a scan. */
enum class DohTestScope { ALL, PRESETS, CUSTOM }

/** SSH transport mode — mutually exclusive. Only shown for SSH-only tunnel type. */
enum class SshTransport(val displayName: String) {
    DIRECT("Direct"),
    HTTP_PROXY("HTTP Proxy"),
    WEBSOCKET("WebSocket");
}

data class EditProfileUiState(
    val profileId: Long? = null,
    val name: String = "",
    val domain: String = "",
    val resolvers: String = "", // Format: "host:port,host:port" — auto-filled from system DNS
    val authoritativeMode: Boolean = false,
    val keepAliveInterval: String = "5000",
    val congestionControl: CongestionControl = CongestionControl.BBR,
    val gsoEnabled: Boolean = false,
    val socksUsername: String = "",
    val socksPassword: String = "",
    // Tunnel type selection (DNSTT is recommended)
    val tunnelType: TunnelType = TunnelType.DNSTT,
    // DNSTT-specific fields
    val dnsttPublicKey: String = "",
    val dnsttPublicKeyError: String? = null,
    // SSH tunnel fields (SSH-only tunnel type)
    val sshUsername: String = "",
    val sshPassword: String = "",
    val sshPort: String = "22",
    val sshUsernameError: String? = null,
    val sshPasswordError: String? = null,
    val sshPortError: String? = null,
    val isLoading: Boolean = false,
    val isSaving: Boolean = false,
    val isAutoDetecting: Boolean = false,
    val saveSuccess: Boolean = false,
    val showRestartVpnMessage: Boolean = false,
    val savedProfileIdForScanner: Long? = null,
    val error: String? = null,
    val nameError: String? = null,
    val domainError: String? = null,
    val resolversError: String? = null,
    // DoH fields
    val dohUrl: String = "",
    val dohUrlError: String? = null,
    val isTestingDoh: Boolean = false,
    val showDohTestDialog: Boolean = false,
    val dohTestResults: List<DohTestResult> = emptyList(),
    // DNS transport for DNSTT tunnel types
    val dnsTransport: DnsTransport = DnsTransport.UDP,
    // Custom DoH URLs for testing (one per line, raw text)
    val customDohUrls: String = "",
    // SSH auth type (password or key)
    val sshAuthType: SshAuthType = SshAuthType.PASSWORD,
    val sshPrivateKey: String = "",
    val sshKeyPassphrase: String = "",
    val sshPrivateKeyError: String? = null,
    // DNSTT authoritative mode (aggressive query rate for own servers)
    val dnsttAuthoritative: Boolean = false,
    // Preserved sort order for updates (not editable)
    val sortOrder: Int = 0,
    // Preserved pin state for updates (not editable)
    val isPinned: Boolean = false,
    // Locked profile state
    val isLocked: Boolean = false,
    val lockPasswordHash: String = "",
    // Locked profile enhancements
    val expirationDate: Long = 0,
    val allowSharing: Boolean = false,
    val boundDeviceId: String = "",
    // NoizDNS stealth mode
    val noizdnsStealth: Boolean = false,
    // When true, DNS query length is probed at connect time instead of read
    // from dnsPayloadSize. Applies to DNSTT/NoizDNS.
    val dnsAutoTune: Boolean = false,
    // DNS query payload size (default 100, 0 = full capacity)
    val dnsPayloadSize: Int = 100,
    // Hidden resolvers (imported profile had resolvers hidden by exporter)
    val resolversHidden: Boolean = false,
    // Original default resolvers from import (preserved when user overrides with custom ones)
    val defaultResolversList: List<DnsResolver> = emptyList(),
    // When true, user chose to use their own resolver instead of the hidden default
    val useCustomResolver: Boolean = false,
    // SOCKS5 proxy fields
    val socks5ServerPort: String = "1080",
    val socks5ServerPortError: String? = null,
    // SSH transport mode (mutually exclusive)
    val sshTransport: SshTransport = SshTransport.DIRECT,
    // Shared TLS SNI (used by Direct+TLS, HTTP Proxy+TLS, and WebSocket wss://)
    val sshTlsSni: String = "",
    // Direct mode options
    val sshTlsEnabled: Boolean = false,
    val sshPayload: String = "",
    // HTTP CONNECT proxy options
    val sshHttpProxyHost: String = "",
    val sshHttpProxyPort: String = "8080",
    val sshHttpProxyPortError: String? = null,
    val sshHttpProxyCustomHost: String = "",
    // WebSocket options
    val sshWsPath: String = "/",
    val sshWsUseTls: Boolean = true,
    val sshWsCustomHost: String = "",
    // Multi-resolver mode
    val resolverMode: ResolverMode = ResolverMode.ROUND_ROBIN,
    // Round-robin spread count (how many resolvers to send to in fast mode)
    val rrSpreadCount: Int = 3,
    // VLESS fields
    val vlessUuid: String = "",
    val vlessUuidError: String? = null,
    val vlessSecurity: String = "tls",
    val vlessTransport: String = "ws",
    val vlessWsPath: String = "/",
    val cdnIp: String = "",
    val cdnIpError: String? = null,
    val cdnPort: String = "443",
    val cdnPortError: String? = null,
    val sniFragmentEnabled: Boolean = true,
    val sniFragmentStrategy: String = "micro",
    val sniFragmentDelayMs: String = "300",
    val sniSpoofTtl: String = "8",
    val fakeDecoyHost: String = "",
    val tcpMaxSeg: String = "0",
    val vlessSni: String = "",
    val chPaddingEnabled: Boolean = false,
    val wsHeaderObfuscation: Boolean = true,
    val wsPaddingEnabled: Boolean = false,
    // VLESS Reality parameters (stored for round-trip; Reality is rejected at connect)
    val vlessRealityPublicKey: String = "",
    val vlessRealityShortId: String = "",
    val vlessRealitySpiderX: String = "/",
    val vlessRealityFingerprint: String = "chrome",
    // VMess fields
    val vmessUuid: String = "",
    val vmessUuidError: String? = null,
    val vmessSecurity: String = "none",
    val vmessTransport: String = "tcp",
    val vmessWsPath: String = "/",
    val vmessWsHost: String = "",
    // Trojan fields
    val trojanPassword: String = "",
    val trojanPasswordError: String? = null,
    val trojanTransport: String = "tcp",
    val trojanWsPath: String = "/",
    val trojanSni: String = "",
    val trojanAllowInsecure: Boolean = true,

    // Fields of the removed tunnel types. They stay because the editor's shared
    // state carries them through copy() calls; nothing reads them for logic.
    val soarCountry: String = "",
    val soarDiscoveryList: String = "soar",
    val soarDiscoveryCustomHidden: Boolean = false,
    val soarTcpMode: String = "auto",
    val isAskingTor: Boolean = false,
    val isRequestingBridges: Boolean = false,
    val naivePassword: String = "",
    val naivePasswordError: String? = null,
    val naivePort: String = "443",
    val naivePortError: String? = null,
    val naiveUsername: String = "",
    val naiveUsernameError: String? = null,
    val soarDiscovery: Boolean = false,
    val soarDiscoveryCustom: String = "",
    val soarDiscoveryCustomError: String? = null,
    val soarDiscoveryError: String? = null,
    val vaydnsAdvancedExpanded: Boolean = false,
    val vaydnsClientIdSize: Int = 4,
    val vaydnsDnsttCompat: Boolean = false,
    val vaydnsIdleTimeout: Int = 30,
    val vaydnsKeepalive: Int = 5,
    val vaydnsMaxNumLabels: Int = 3,
    val vaydnsMaxQnameLen: Int = 255,
    val vaydnsRecordType: String = "txt",
    val vaydnsRps: Int = 10,
    val vaydnsUdpTimeout: Int = 30,
) {
    val useSsh: Boolean
        get() = tunnelType == TunnelType.SSH || tunnelType == TunnelType.DNSTT_SSH || tunnelType == TunnelType.NOIZDNS_SSH

    val isDnsttBased: Boolean
        get() = tunnelType == TunnelType.DNSTT || tunnelType == TunnelType.DNSTT_SSH

    val isNoizdnsBased: Boolean
        get() = tunnelType == TunnelType.NOIZDNS || tunnelType == TunnelType.NOIZDNS_SSH

    val isDnsttOrNoizBased: Boolean
        get() = isDnsttBased || isNoizdnsBased

    val isSshOnly: Boolean
        get() = tunnelType == TunnelType.SSH

    val isDoh: Boolean
        get() = tunnelType == TunnelType.DOH

    val isSocks5: Boolean
        get() = tunnelType == TunnelType.SOCKS5

    val isVless: Boolean
        get() = tunnelType == TunnelType.VLESS

    val isVmess: Boolean
        get() = tunnelType == TunnelType.VMESS

    val isTrojan: Boolean
        get() = tunnelType == TunnelType.TROJAN

    /** Any of the SOCKS5-fronted proxy protocols (no DNS resolvers needed). */
    val isProxyBased: Boolean
        get() = isVless || isVmess || isTrojan

    val showConnectionMethod: Boolean
        get() = !isSshOnly && !isDoh && !isSocks5 && !isProxyBased

    // The protocols below were removed from the app. Their flags stay so the
    // editor's shared layout code keeps compiling, and are permanently false.
    val isSlipstreamBased: Boolean get() = false
    val isVaydnsBased: Boolean get() = false
    val isNaiveBased: Boolean get() = false
    val isSoarBased: Boolean get() = false
    val isSnowflake: Boolean get() = false
    val isDnsttOrNoizOrVaydnsBased: Boolean get() = isDnsttOrNoizBased
}

@HiltViewModel
class EditProfileViewModel @Inject constructor(
    @ApplicationContext private val context: Context,
    savedStateHandle: SavedStateHandle,
    private val getProfileByIdUseCase: GetProfileByIdUseCase,
    private val saveProfileUseCase: SaveProfileUseCase,
    private val setActiveProfileUseCase: SetActiveProfileUseCase,
    private val connectionManager: VpnConnectionManager,
    private val preferencesDataStore: net.hydra.tunnel.data.local.datastore.PreferencesDataStore
) : ViewModel() {

    private val profileId: Long? = savedStateHandle.get<Long>("profileId")
    private val initialTunnelType: TunnelType = savedStateHandle.get<String>("tunnelType")
        ?.let { TunnelType.fromValue(it) } ?: TunnelType.DNSTT

    private val _uiState = MutableStateFlow(
        EditProfileUiState(profileId = profileId, tunnelType = initialTunnelType)
    )
    val uiState: StateFlow<EditProfileUiState> = _uiState.asStateFlow()

    private val _globalResolverEnabled = MutableStateFlow(false)
    val globalResolverEnabled: StateFlow<Boolean> = _globalResolverEnabled.asStateFlow()

    init {
        if (profileId != null && profileId != 0L) {
            loadProfile(profileId)
        } else {
            // New profile: pre-fill local DNS resolver for tunnel types that need one
            prefillLocalResolver()
        }
        viewModelScope.launch {
            preferencesDataStore.globalResolverEnabled.collect { _globalResolverEnabled.value = it }
        }
    }

    private fun prefillLocalResolver() {
        val needsResolver = initialTunnelType in setOf(
            TunnelType.DNSTT, TunnelType.DNSTT_SSH,
            TunnelType.NOIZDNS, TunnelType.NOIZDNS_SSH,
        )
        if (!needsResolver) return
        viewModelScope.launch {
            val ip = withContext(Dispatchers.IO) { getSystemDnsServer() }
            if (ip != null && _uiState.value.resolvers.isBlank()) {
                _uiState.value = _uiState.value.copy(resolvers = "$ip:53")
            }
        }
    }

    private fun loadProfile(id: Long) {
        viewModelScope.launch {
            _uiState.value = _uiState.value.copy(isLoading = true)

            val profile = getProfileByIdUseCase(id)
            if (profile != null) {
                _uiState.value = _uiState.value.copy(
                    profileId = profile.id,
                    name = profile.name,
                    domain = profile.domain,
                    resolvers = run {
                        val defaults = profile.defaultResolvers.ifEmpty {
                            if (profile.resolversHidden) profile.resolvers else emptyList()
                        }
                        val defaultKeys = defaults.map { formatResolver(it) }.toSet()
                        val currentKeys = profile.resolvers.map { formatResolver(it) }.toSet()
                        val hasCustom = profile.resolversHidden && defaults.isNotEmpty() && currentKeys != defaultKeys
                        if (hasCustom) {
                            profile.resolvers.joinToString(",") { formatResolver(it) }
                        } else if (profile.resolversHidden) {
                            ""
                        } else {
                            profile.resolvers.joinToString(",") { formatResolver(it) }
                        }
                    },
                    defaultResolversList = profile.defaultResolvers.ifEmpty {
                        if (profile.resolversHidden) profile.resolvers else emptyList()
                    },
                    useCustomResolver = run {
                        val defaults = profile.defaultResolvers.ifEmpty {
                            if (profile.resolversHidden) profile.resolvers else emptyList()
                        }
                        val defaultKeys = defaults.map { formatResolver(it) }.toSet()
                        val currentKeys = profile.resolvers.map { formatResolver(it) }.toSet()
                        profile.resolversHidden && defaults.isNotEmpty() && currentKeys != defaultKeys
                    },
                    authoritativeMode = profile.authoritativeMode,
                    keepAliveInterval = profile.keepAliveInterval.toString(),
                    congestionControl = profile.congestionControl,
                    gsoEnabled = profile.gsoEnabled,
                    socksUsername = profile.socksUsername ?: "",
                    socksPassword = profile.socksPassword ?: "",
                    tunnelType = profile.tunnelType,
                    dnsttPublicKey = profile.dnsttPublicKey,
                    sshUsername = profile.sshUsername,
                    sshPassword = profile.sshPassword,
                    sshPort = profile.sshPort.toString(),
                    dohUrl = profile.dohUrl,
                    dnsTransport = profile.dnsTransport,
                    sshAuthType = profile.sshAuthType,
                    sshPrivateKey = profile.sshPrivateKey,
                    sshKeyPassphrase = profile.sshKeyPassphrase,
                    dnsttAuthoritative = profile.dnsttAuthoritative,
                    noizdnsStealth = profile.noizdnsStealth,
                    dnsAutoTune = profile.dnsAutoTune,
                    dnsPayloadSize = profile.dnsPayloadSize,
                    sortOrder = profile.sortOrder,
                    isPinned = profile.isPinned,
                    isLocked = profile.isLocked,
                    lockPasswordHash = profile.lockPasswordHash,
                    expirationDate = profile.expirationDate,
                    allowSharing = profile.allowSharing,
                    boundDeviceId = profile.boundDeviceId,
                    resolversHidden = profile.resolversHidden,
                    socks5ServerPort = profile.socks5ServerPort.toString(),
                    sshTransport = when {
                        profile.sshWsEnabled -> SshTransport.WEBSOCKET
                        profile.sshHttpProxyHost.isNotBlank() -> SshTransport.HTTP_PROXY
                        else -> SshTransport.DIRECT
                    },
                    sshTlsEnabled = profile.sshTlsEnabled,
                    sshTlsSni = profile.sshTlsSni,
                    sshHttpProxyHost = profile.sshHttpProxyHost,
                    sshHttpProxyPort = profile.sshHttpProxyPort.toString(),
                    sshHttpProxyCustomHost = profile.sshHttpProxyCustomHost,
                    sshWsPath = profile.sshWsPath,
                    sshWsUseTls = profile.sshWsUseTls,
                    sshWsCustomHost = profile.sshWsCustomHost,
                    sshPayload = profile.sshPayload,
                    resolverMode = profile.resolverMode,
                    rrSpreadCount = profile.rrSpreadCount,
                    vlessUuid = profile.vlessUuid,
                    vlessSecurity = profile.vlessSecurity,
                    vlessTransport = profile.vlessTransport,
                    vlessWsPath = profile.vlessWsPath,
                    cdnIp = profile.cdnIp,
                    cdnPort = profile.cdnPort.toString(),
                    sniFragmentEnabled = profile.sniFragmentEnabled,
                    sniFragmentStrategy = profile.sniFragmentStrategy,
                    sniFragmentDelayMs = profile.sniFragmentDelayMs.toString(),
                    sniSpoofTtl = profile.sniSpoofTtl.toString(),
                    fakeDecoyHost = profile.fakeDecoyHost,
                    tcpMaxSeg = profile.tcpMaxSeg.toString(),
                    vlessSni = profile.vlessSni,
                    chPaddingEnabled = profile.chPaddingEnabled,
                    wsHeaderObfuscation = profile.wsHeaderObfuscation,
                    wsPaddingEnabled = profile.wsPaddingEnabled,
                    vlessRealityPublicKey = profile.vlessRealityPublicKey,
                    vlessRealityShortId = profile.vlessRealityShortId,
                    vlessRealitySpiderX = profile.vlessRealitySpiderX,
                    vlessRealityFingerprint = profile.vlessRealityFingerprint,
                    vmessUuid = profile.vmessUuid,
                    vmessSecurity = profile.vmessSecurity,
                    vmessTransport = profile.vmessTransport,
                    vmessWsPath = profile.vmessWsPath,
                    vmessWsHost = profile.vmessWsHost,
                    trojanPassword = profile.trojanPassword,
                    trojanTransport = profile.trojanTransport,
                    trojanWsPath = profile.trojanWsPath,
                    trojanSni = profile.trojanSni,
                    trojanAllowInsecure = profile.trojanAllowInsecure,
                    isLoading = false
                )
            } else {
                _uiState.value = _uiState.value.copy(
                    isLoading = false,
                    error = "Profile not found"
                )
            }
        }
    }

    fun updateName(name: String) {
        _uiState.value = _uiState.value.copy(name = name, nameError = null)
    }

    fun updateDomain(domain: String) {
        val error = if (domain.isNotBlank()) {
            validateDomain(domain.trim(), _uiState.value.tunnelType)
        } else {
            null
        }
        _uiState.value = _uiState.value.copy(domain = domain, domainError = error)
    }

    fun updateResolvers(resolvers: String) {
        // Normalize newlines to commas so pasted multi-line lists display correctly
        val normalized = resolvers.replace("\n", ",")
        // Validate in real-time but only show error if user has typed something
        val error = if (normalized.isNotBlank()) {
            validateResolvers(normalized)
        } else {
            null
        }
        _uiState.value = _uiState.value.copy(resolvers = normalized, resolversError = error)
    }

    fun updateUseCustomResolver(enabled: Boolean) {
        _uiState.value = _uiState.value.copy(
            useCustomResolver = enabled,
            resolvers = if (!enabled) "" else _uiState.value.resolvers,
            resolversError = null
        )
    }

    fun updateAuthoritativeMode(enabled: Boolean) {
        _uiState.value = _uiState.value.copy(authoritativeMode = enabled)
    }

    fun updateNoizdnsStealth(enabled: Boolean) {
        _uiState.value = _uiState.value.copy(noizdnsStealth = enabled)
    }

    fun updateDnsPayloadSize(size: Int) {
        _uiState.value = _uiState.value.copy(dnsPayloadSize = size)
    }

    fun toggleVaydnsAdvanced() {
        _uiState.value = _uiState.value.copy(vaydnsAdvancedExpanded = !_uiState.value.vaydnsAdvancedExpanded)
    }

    fun updateKeepAliveInterval(interval: String) {
        _uiState.value = _uiState.value.copy(keepAliveInterval = interval)
    }

    fun updateCongestionControl(cc: CongestionControl) {
        _uiState.value = _uiState.value.copy(congestionControl = cc)
    }

    fun updateGsoEnabled(enabled: Boolean) {
        _uiState.value = _uiState.value.copy(gsoEnabled = enabled)
    }

    fun updateSocksUsername(username: String) {
        _uiState.value = _uiState.value.copy(socksUsername = username)
    }

    fun updateSocksPassword(password: String) {
        _uiState.value = _uiState.value.copy(socksPassword = password)
    }

    fun setUseSsh(useSsh: Boolean) {
        val currentType = _uiState.value.tunnelType
        val newType = when {
            useSsh && (currentType == TunnelType.DNSTT || currentType == TunnelType.DNSTT_SSH) -> TunnelType.DNSTT_SSH
            useSsh && (currentType == TunnelType.NOIZDNS || currentType == TunnelType.NOIZDNS_SSH) -> TunnelType.NOIZDNS_SSH
            !useSsh && (currentType == TunnelType.DNSTT || currentType == TunnelType.DNSTT_SSH) -> TunnelType.DNSTT
            !useSsh && (currentType == TunnelType.NOIZDNS || currentType == TunnelType.NOIZDNS_SSH) -> TunnelType.NOIZDNS
            else -> currentType
        }
        _uiState.value = _uiState.value.copy(
            tunnelType = newType,
            sshUsernameError = null,
            sshPasswordError = null,
            sshPortError = null
        )
    }

    fun updateDnsttPublicKey(publicKey: String) {
        // Validate in real-time but only show error if user has typed something
        val error = if (publicKey.isNotBlank()) {
            validateDnsttPublicKey(publicKey)
        } else {
            null
        }
        _uiState.value = _uiState.value.copy(dnsttPublicKey = publicKey, dnsttPublicKeyError = error)
    }

    fun updateSshUsername(username: String) {
        _uiState.value = _uiState.value.copy(sshUsername = username, sshUsernameError = null)
    }

    fun updateSshPassword(password: String) {
        _uiState.value = _uiState.value.copy(sshPassword = password, sshPasswordError = null)
    }

    fun updateSshPort(port: String) {
        _uiState.value = _uiState.value.copy(sshPort = port, sshPortError = null)
    }

    fun updateDnsTransport(transport: DnsTransport) {
        _uiState.value = _uiState.value.copy(dnsTransport = transport)
    }

    /**
     * Apply a transport hint from a BOTH-mode scan. Only overrides when the profile's
     * current transport is UDP or TCP — leaves DoT/DoH selections untouched since the
     * scan didn't test them.
     */
    fun applyScanTransportHint(hint: String) {
        val target = when (hint) {
            "UDP" -> DnsTransport.UDP
            "TCP" -> DnsTransport.TCP
            else -> return
        }
        val current = _uiState.value.dnsTransport
        if (current != DnsTransport.UDP && current != DnsTransport.TCP) return
        if (current == target) return
        _uiState.value = _uiState.value.copy(dnsTransport = target)
    }

    fun updateDnsttAuthoritative(enabled: Boolean) {
        _uiState.value = _uiState.value.copy(dnsttAuthoritative = enabled)
    }

    fun updateDnsAutoTune(enabled: Boolean) {
        _uiState.value = _uiState.value.copy(dnsAutoTune = enabled)
    }

    fun updateSoarDiscovery(enabled: Boolean) {
        _uiState.value = _uiState.value.copy(soarDiscovery = enabled, resolversError = null, soarDiscoveryError = null)
    }

    fun updateSoarCountry(country: String) {
    }

    fun updateSoarDiscoveryList(list: String) {
        _uiState.value = _uiState.value.copy(
        )
    }

    fun updateSoarDiscoveryCustom(text: String) {
        _uiState.value = _uiState.value.copy(soarDiscoveryCustom = text, soarDiscoveryCustomError = null)
    }

    fun updateSoarTcpMode(mode: String) {
    }

    fun updateNaivePort(port: String) {
        _uiState.value = _uiState.value.copy(naivePort = port, naivePortError = null)
    }

    fun updateNaiveUsername(username: String) {
        _uiState.value = _uiState.value.copy(naiveUsername = username, naiveUsernameError = null)
    }

    fun updateNaivePassword(password: String) {
        _uiState.value = _uiState.value.copy(naivePassword = password, naivePasswordError = null)
    }

    fun updateSocks5ServerPort(port: String) {
        _uiState.value = _uiState.value.copy(socks5ServerPort = port, socks5ServerPortError = null)
    }

    // VLESS update functions
    fun updateVlessUuid(uuid: String) {
        _uiState.value = _uiState.value.copy(vlessUuid = uuid, vlessUuidError = null)
    }
    fun updateVlessSecurity(security: String) {
        _uiState.value = _uiState.value.copy(vlessSecurity = security)
    }
    fun updateVlessTransport(transport: String) {
        _uiState.value = _uiState.value.copy(vlessTransport = transport)
    }
    fun updateVlessWsPath(path: String) {
        _uiState.value = _uiState.value.copy(vlessWsPath = path)
    }
    fun updateCdnIp(ip: String) {
        _uiState.value = _uiState.value.copy(cdnIp = ip, cdnIpError = null)
    }
    fun updateCdnPort(port: String) {
        _uiState.value = _uiState.value.copy(cdnPort = port, cdnPortError = null)
    }
    fun updateSniFragmentEnabled(enabled: Boolean) {
        _uiState.value = _uiState.value.copy(sniFragmentEnabled = enabled)
    }
    fun updateSniFragmentStrategy(strategy: String) {
        _uiState.value = _uiState.value.copy(sniFragmentStrategy = strategy)
    }
    fun updateSniFragmentDelayMs(delay: String) {
        _uiState.value = _uiState.value.copy(sniFragmentDelayMs = delay)
    }

    fun updateSniSpoofTtl(ttl: String) {
        _uiState.value = _uiState.value.copy(sniSpoofTtl = ttl)
    }
    fun updateFakeDecoyHost(host: String) {
        _uiState.value = _uiState.value.copy(fakeDecoyHost = host)
    }
    fun updateTcpMaxSeg(mss: String) {
        _uiState.value = _uiState.value.copy(tcpMaxSeg = mss)
    }
    fun updateVlessSni(sni: String) {
        _uiState.value = _uiState.value.copy(vlessSni = sni)
    }
    fun updateVlessRealityPublicKey(key: String) {
        _uiState.value = _uiState.value.copy(vlessRealityPublicKey = key)
    }
    fun updateVlessRealityShortId(sid: String) {
        _uiState.value = _uiState.value.copy(vlessRealityShortId = sid)
    }

    // VMess update functions
    fun updateVmessUuid(uuid: String) {
        _uiState.value = _uiState.value.copy(vmessUuid = uuid, vmessUuidError = null)
    }
    fun updateVmessSecurity(security: String) {
        _uiState.value = _uiState.value.copy(vmessSecurity = security)
    }
    fun updateVmessTransport(transport: String) {
        _uiState.value = _uiState.value.copy(vmessTransport = transport)
    }
    fun updateVmessWsPath(path: String) {
        _uiState.value = _uiState.value.copy(vmessWsPath = path)
    }
    fun updateVmessWsHost(host: String) {
        _uiState.value = _uiState.value.copy(vmessWsHost = host)
    }

    // Trojan update functions
    fun updateTrojanPassword(password: String) {
        _uiState.value = _uiState.value.copy(trojanPassword = password, trojanPasswordError = null)
    }
    fun updateTrojanTransport(transport: String) {
        _uiState.value = _uiState.value.copy(trojanTransport = transport)
    }
    fun updateTrojanWsPath(path: String) {
        _uiState.value = _uiState.value.copy(trojanWsPath = path)
    }
    fun updateTrojanSni(sni: String) {
        _uiState.value = _uiState.value.copy(trojanSni = sni)
    }
    fun updateTrojanAllowInsecure(allow: Boolean) {
        _uiState.value = _uiState.value.copy(trojanAllowInsecure = allow)
    }
    fun updateChPaddingEnabled(enabled: Boolean) {
        _uiState.value = _uiState.value.copy(chPaddingEnabled = enabled)
    }
    fun updateWsHeaderObfuscation(enabled: Boolean) {
        _uiState.value = _uiState.value.copy(wsHeaderObfuscation = enabled)
    }
    fun updateWsPaddingEnabled(enabled: Boolean) {
        _uiState.value = _uiState.value.copy(wsPaddingEnabled = enabled)
    }

    fun updateDohUrl(url: String) {
        _uiState.value = _uiState.value.copy(dohUrl = url, dohUrlError = null)
    }

    fun updateCustomDohUrls(text: String) {
        _uiState.value = _uiState.value.copy(customDohUrls = text)
    }

    fun updateSshAuthType(type: SshAuthType) {
        _uiState.value = _uiState.value.copy(
            sshAuthType = type,
            sshPasswordError = null,
            sshPrivateKeyError = null
        )
    }

    fun updateSshPrivateKey(key: String) {
        _uiState.value = _uiState.value.copy(sshPrivateKey = key, sshPrivateKeyError = null)
    }

    fun updateSshKeyPassphrase(passphrase: String) {
        _uiState.value = _uiState.value.copy(sshKeyPassphrase = passphrase)
    }

    fun updateSshTransport(transport: SshTransport) {
        _uiState.value = _uiState.value.copy(sshTransport = transport)
    }

    fun updateSshTlsEnabled(enabled: Boolean) {
        _uiState.value = _uiState.value.copy(sshTlsEnabled = enabled)
    }

    fun updateSshTlsSni(sni: String) {
        _uiState.value = _uiState.value.copy(sshTlsSni = sni)
    }

    fun updateSshHttpProxyHost(host: String) {
        _uiState.value = _uiState.value.copy(sshHttpProxyHost = host)
    }

    fun updateSshHttpProxyPort(port: String) {
        _uiState.value = _uiState.value.copy(sshHttpProxyPort = port, sshHttpProxyPortError = null)
    }

    fun updateSshHttpProxyCustomHost(host: String) {
        _uiState.value = _uiState.value.copy(sshHttpProxyCustomHost = host)
    }

    fun updateSshWsPath(path: String) {
        _uiState.value = _uiState.value.copy(sshWsPath = path)
    }

    fun updateSshWsUseTls(useTls: Boolean) {
        _uiState.value = _uiState.value.copy(sshWsUseTls = useTls)
    }

    fun updateSshWsCustomHost(host: String) {
        _uiState.value = _uiState.value.copy(sshWsCustomHost = host)
    }

    fun updateSshPayload(payload: String) {
        _uiState.value = _uiState.value.copy(sshPayload = payload)
    }


    // No-ops for the removed types. The editor still renders their sections from
    // shared layout code, and the flags that gate them are permanently false.
    fun updateVaydnsRecordType(type: String) {}
    fun updateVaydnsMaxQnameLen(len: Int) {}
    fun updateVaydnsRps(value: String) {}
    fun updateVaydnsIdleTimeout(value: String) {}
    fun updateVaydnsKeepalive(value: String) {}
    fun updateVaydnsUdpTimeout(value: String) {}
    fun updateVaydnsMaxNumLabels(value: String) {}
    fun updateVaydnsClientIdSize(value: String) {}
    fun updateVaydnsDnsttCompat(enabled: Boolean) {}

    fun updateResolverMode(mode: ResolverMode) {
        _uiState.value = _uiState.value.copy(resolverMode = mode)
    }

    fun updateRrSpreadCount(count: Int) {
        _uiState.value = _uiState.value.copy(rrSpreadCount = count.coerceIn(1, 5))
    }

    /**
     * Parse /circumvention/builtin response.
     * Format: {"obfs4": ["obfs4 ...", ...], "snowflake": ["snowflake ...", ...], "webtunnel": [...]}
     * Takes up to 2 bridges from each type, priority: webtunnel > obfs4 > meek
     * (snowflake excluded — uses Go library PT, not lyrebird; already available as built-in type)
     */

    fun selectDohPreset(preset: DohServer) {
        _uiState.value = _uiState.value.copy(
            dohUrl = preset.url,
            dohUrlError = null
        )
    }

    private fun parseCustomDohUrls(): List<DohServer> {
        val state = _uiState.value

        // Collect URLs from both the single custom URL field and the batch field
        val singleCustom = state.dohUrl.trim()
        val allLines = buildList {
            if (singleCustom.startsWith("https://")) {
                add(singleCustom)
            }
            addAll(state.customDohUrls.lines().map { it.trim() })
        }

        return allLines
            .filter { it.startsWith("https://") }
            .distinct()
            .map { url ->
                val host = try {
                    java.net.URL(url).host
                } catch (_: Exception) {
                    url
                }
                DohServer(name = host, url = url)
            }
    }

    fun testDohServers(scope: DohTestScope = DohTestScope.ALL) {
        viewModelScope.launch {
            val customServers = parseCustomDohUrls()
            val presetUrls = DOH_SERVERS.map { it.url }.toSet()
            val allServers = when (scope) {
                DohTestScope.ALL -> DOH_SERVERS + customServers.filter { it.url !in presetUrls }
                DohTestScope.PRESETS -> DOH_SERVERS
                DohTestScope.CUSTOM -> customServers
            }
            if (allServers.isEmpty()) return@launch

            _uiState.value = _uiState.value.copy(
                isTestingDoh = true,
                showDohTestDialog = true,
                dohTestResults = allServers.map { DohTestResult(it.name, it.url) }
            )

            val client = DohBridge.createHttpClient()
            val completed = java.util.concurrent.ConcurrentHashMap<String, DohTestResult>()

            // Launch all tests in parallel — results stream in as each completes
            val jobs = allServers.map { preset ->
                launch(Dispatchers.IO) {
                    val result = testSingleDohServer(preset, client)
                    completed[result.url] = result

                    // Update UI immediately with this result
                    val snapshot = completed.values.toList()
                    val pending = allServers
                        .filter { p -> !completed.containsKey(p.url) }
                        .map { DohTestResult(it.name, it.url) }
                    _uiState.value = _uiState.value.copy(
                        dohTestResults = sortTestResults(snapshot + pending)
                    )
                }
            }

            jobs.joinAll()

            // Clean up OkHttp on IO thread to avoid NetworkOnMainThreadException
            withContext(Dispatchers.IO) {
                client.connectionPool.evictAll()
            }

            _uiState.value = _uiState.value.copy(
                isTestingDoh = false,
                dohTestResults = sortTestResults(completed.values.toList())
            )
        }
    }

    private fun sortTestResults(results: List<DohTestResult>): List<DohTestResult> {
        return results.sortedWith(
            compareBy<DohTestResult> {
                when {
                    it.isSuccess -> 0   // Successful first
                    it.error != null -> 1 // Failed second
                    else -> 2            // Pending last
                }
            }.thenBy { it.latencyMs ?: Long.MAX_VALUE }
        )
    }

    fun dismissDohTestDialog() {
        _uiState.value = _uiState.value.copy(showDohTestDialog = false)
    }

    fun selectDohTestResult(result: DohTestResult) {
        _uiState.value = _uiState.value.copy(
            dohUrl = result.url,
            dohUrlError = null,
            showDohTestDialog = false
        )
    }

    private fun testSingleDohServer(preset: DohServer, client: okhttp3.OkHttpClient): DohTestResult {
        return try {
            val dnsQuery = buildDnsQuery("example.com")
            val startTime = System.currentTimeMillis()

            val body = dnsQuery.toRequestBody("application/dns-message".toMediaType())
            val request = Request.Builder()
                .url(preset.url)
                .post(body)
                .header("Accept", "application/dns-message")
                .build()

            client.newCall(request).execute().use { response ->
                if (response.isSuccessful) {
                    response.body?.bytes()
                    val latency = System.currentTimeMillis() - startTime
                    DohTestResult(preset.name, preset.url, latencyMs = latency)
                } else {
                    DohTestResult(preset.name, preset.url, error = "HTTP ${response.code}")
                }
            }
        } catch (e: Exception) {
            val error = when (e) {
                is SocketTimeoutException -> "Timeout"
                is ConnectException -> "Connection refused"
                is UnknownHostException -> "DNS lookup failed"
                is SSLException -> "TLS error"
                else -> {
                    // Clean up raw Java messages like "Failed to connect to /1.2.3.4:443"
                    val msg = e.message ?: "Connection failed"
                    if (msg.contains("/")) msg.substringAfterLast("/").let {
                        if (it.isBlank()) "Unreachable" else it
                    } else msg
                }
            }
            DohTestResult(preset.name, preset.url, error = error)
        }
    }

    /**
     * Build a minimal DNS query for an A record lookup.
     * Wire format per RFC 1035.
     */
    private fun buildDnsQuery(domain: String): ByteArray {
        val out = ByteArrayOutputStream()
        // Transaction ID
        out.write(0x00); out.write(0x01)
        // Flags: standard query, recursion desired
        out.write(0x01); out.write(0x00)
        // Questions: 1
        out.write(0x00); out.write(0x01)
        // Answer/Authority/Additional RRs: 0
        out.write(0x00); out.write(0x00)
        out.write(0x00); out.write(0x00)
        out.write(0x00); out.write(0x00)
        // QNAME
        for (label in domain.split(".")) {
            out.write(label.length)
            out.write(label.toByteArray(Charsets.US_ASCII))
        }
        out.write(0x00) // root label
        // QTYPE: A (1)
        out.write(0x00); out.write(0x01)
        // QCLASS: IN (1)
        out.write(0x00); out.write(0x01)
        return out.toByteArray()
    }

    fun autoDetectResolver() {
        viewModelScope.launch {
            _uiState.value = _uiState.value.copy(isAutoDetecting = true)
            try {
                val state = _uiState.value
                val resolverIp = withContext(Dispatchers.IO) {
                    // Both tunnel types need the ISP DNS server as resolver
                    // to forward tunneled DNS queries to the authoritative server
                    getSystemDnsServer()
                }

                if (resolverIp != null) {
                    updateResolvers("$resolverIp:53")
                } else {
                    _uiState.value = _uiState.value.copy(
                        error = "Could not detect DNS server"
                    )
                }
                _uiState.value = _uiState.value.copy(isAutoDetecting = false)
            } catch (e: Exception) {
                _uiState.value = _uiState.value.copy(
                    isAutoDetecting = false,
                    error = "Auto-detect failed: ${e.message}"
                )
            }
        }
    }

    private fun getSystemDnsServer(): String? {
        val connectivityManager = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val network = connectivityManager.activeNetwork ?: return null
        val linkProperties = connectivityManager.getLinkProperties(network) ?: return null
        // Pick the first IPv4 DNS server — IPv6 resolvers are not supported
        return linkProperties.dnsServers
            .firstOrNull { it is java.net.Inet4Address }
            ?.hostAddress
    }


    fun save() {
        if (!validateProfile()) return
        persistProfile(forScanner = false)
    }

    /**
     * Save the profile and signal navigation to the DNS scanner.
     * If validation fails, errors are shown on the form fields.
     */
    fun saveForScanner() {
        if (!validateProfile(forScanner = true)) return
        persistProfile(forScanner = true)
    }

    fun clearScannerNavigation() {
        _uiState.value = _uiState.value.copy(savedProfileIdForScanner = null)
    }

    /**
     * Validate the current profile form. Sets field errors and returns false if invalid.
     */
    private fun validateProfile(forScanner: Boolean = false): Boolean {
        val state = _uiState.value
        var hasError = false

        if (state.name.isBlank()) {
            _uiState.value = _uiState.value.copy(nameError = "Name is required")
            hasError = true
        }

        val skipDomain = state.tunnelType == TunnelType.DOH || state.isVless
        if (!skipDomain && state.domain.isBlank()) {
            _uiState.value = _uiState.value.copy(domainError = "Domain is required")
            hasError = true
        } else if (!skipDomain && state.domain.isNotBlank()) {
            val domainError = validateDomain(state.domain.trim(), state.tunnelType)
            if (domainError != null) {
                _uiState.value = _uiState.value.copy(domainError = domainError)
                hasError = true
            }
        }

        // DoH URL validation (DOH tunnel type or DNSTT with DoH transport)
        val needsDohUrl = state.tunnelType == TunnelType.DOH ||
                (state.isDnsttOrNoizBased && state.dnsTransport == DnsTransport.DOH)
        if (needsDohUrl) {
            if (state.dohUrl.isBlank()) {
                _uiState.value = _uiState.value.copy(dohUrlError = "DoH server URL is required")
                hasError = true
            } else if (!state.dohUrl.startsWith("https://")) {
                _uiState.value = _uiState.value.copy(dohUrlError = "URL must start with https://")
                hasError = true
            }
        }

        // Resolver validation — skip when saving for scanner since the whole point
        // is to find resolvers. Also skip for tunnel types that don't need resolvers.
        val skipResolvers = forScanner || state.tunnelType == TunnelType.SSH || state.tunnelType == TunnelType.DOH ||
                state.isSocks5 || state.isProxyBased ||
                (state.isDnsttOrNoizBased && state.dnsTransport == DnsTransport.DOH) ||
                (state.resolversHidden && !state.useCustomResolver) ||
                // Soar can run on discovered resolvers alone
                (state.isSoarBased && state.soarDiscovery && state.resolvers.isBlank())
        if (!skipResolvers) {
            if (state.resolvers.isBlank()) {
                _uiState.value = _uiState.value.copy(resolversError = "At least one resolver is required")
                hasError = true
            } else {
                val resolversError = validateResolvers(state.resolvers)
                if (resolversError != null) {
                    _uiState.value = _uiState.value.copy(resolversError = resolversError)
                    hasError = true
                }
            }
        }

        // Soar custom discovery list (a hidden one came validated with its config).
        // It's saved whenever it's the selected list, so check it with discovery
        // off too (an empty list is fine then). The field is hidden while discovery
        // is off, so also flag it under the switch.
        // Soar needs a resolver or discovery. The resolver check above skips hidden
        // resolvers, and a locked profile's hidden list can be empty.
        if (!forScanner && state.isSoarBased && !state.soarDiscovery &&
            state.resolversHidden && !state.useCustomResolver && state.defaultResolversList.isEmpty()
        ) {
            _uiState.value = _uiState.value.copy(soarDiscoveryError = "This profile has no resolvers: turn on discovery or use a custom resolver")
            hasError = true
        }

        // DNSTT/NoizDNS-specific validation
        if (state.isDnsttOrNoizBased) {
            val publicKeyError = validateDnsttPublicKey(state.dnsttPublicKey)
            if (publicKeyError != null) {
                _uiState.value = _uiState.value.copy(dnsttPublicKeyError = publicKeyError)
                hasError = true
            }
        }

        // Soar: Ed25519 server key (base64 or hex)
        if (state.isSoarBased) {
            val publicKeyError = validateDnsttPublicKey(state.dnsttPublicKey)
            if (publicKeyError != null) {
                _uiState.value = _uiState.value.copy(dnsttPublicKeyError = publicKeyError)
                hasError = true
            }
        }

        // SOCKS5 proxy validation
        if (state.isSocks5) {
            val port = state.socks5ServerPort.toIntOrNull()
            if (port == null || port !in 1..65535) {
                _uiState.value = _uiState.value.copy(socks5ServerPortError = "Port must be between 1 and 65535")
                hasError = true
            }
        }

        // VLESS validation
        if (state.isVless) {
            if (state.vlessUuid.isBlank()) {
                _uiState.value = _uiState.value.copy(vlessUuidError = "VLESS UUID is required")
                hasError = true
            } else {
                val hex = state.vlessUuid.trim().replace("-", "")
                if (hex.length != 32 || !hex.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) {
                    _uiState.value = _uiState.value.copy(vlessUuidError = "Invalid UUID format")
                    hasError = true
                }
            }
            if (state.cdnIp.isBlank()) {
                _uiState.value = _uiState.value.copy(cdnIpError = "CDN IP is required")
                hasError = true
            }
            val cdnPort = state.cdnPort.toIntOrNull()
            if (cdnPort == null || cdnPort !in 1..65535) {
                _uiState.value = _uiState.value.copy(cdnPortError = "Port must be between 1 and 65535")
                hasError = true
            }
            if (state.vlessSecurity == "reality" && state.vlessRealityPublicKey.isBlank()) {
                _uiState.value = _uiState.value.copy(
                    error = "Reality needs a public key (pbk). Note: Reality is not supported by this build."
                )
                hasError = true
            }
        }

        // VMess validation
        if (state.isVmess) {
            if (state.vmessUuid.isBlank()) {
                _uiState.value = _uiState.value.copy(vmessUuidError = "VMess UUID is required")
                hasError = true
            } else {
                val hex = state.vmessUuid.trim().replace("-", "")
                if (hex.length != 32 || !hex.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) {
                    _uiState.value = _uiState.value.copy(vmessUuidError = "Invalid UUID format")
                    hasError = true
                }
            }
            if (state.domain.isBlank()) {
                _uiState.value = _uiState.value.copy(domainError = "Server host is required")
                hasError = true
            }
            val vmessPort = state.cdnPort.toIntOrNull()
            if (vmessPort == null || vmessPort !in 1..65535) {
                _uiState.value = _uiState.value.copy(cdnPortError = "Port must be between 1 and 65535")
                hasError = true
            }
        }

        // Trojan validation
        if (state.isTrojan) {
            if (state.trojanPassword.isBlank()) {
                _uiState.value = _uiState.value.copy(trojanPasswordError = "Trojan password is required")
                hasError = true
            }
            if (state.domain.isBlank()) {
                _uiState.value = _uiState.value.copy(domainError = "Server host is required")
                hasError = true
            }
            val trojanPort = state.cdnPort.toIntOrNull()
            if (trojanPort == null || trojanPort !in 1..65535) {
                _uiState.value = _uiState.value.copy(cdnPortError = "Port must be between 1 and 65535")
                hasError = true
            }
        }

        // SSH validation (SSH-only, DNSTT+SSH, NoizDNS+SSH)
        if (state.tunnelType == TunnelType.SSH || state.tunnelType == TunnelType.DNSTT_SSH || state.tunnelType == TunnelType.NOIZDNS_SSH) {
            if (state.sshUsername.isBlank()) {
                _uiState.value = _uiState.value.copy(sshUsernameError = "SSH username is required")
                hasError = true
            }
            if (state.sshAuthType == SshAuthType.PASSWORD) {
                if (state.sshPassword.isBlank()) {
                    _uiState.value = _uiState.value.copy(sshPasswordError = "SSH password is required")
                    hasError = true
                }
            } else {
                if (state.sshPrivateKey.isBlank()) {
                    _uiState.value = _uiState.value.copy(sshPrivateKeyError = "SSH private key is required")
                    hasError = true
                } else if (!state.sshPrivateKey.trimStart().startsWith("-----BEGIN")) {
                    _uiState.value = _uiState.value.copy(sshPrivateKeyError = "Invalid key format (must be PEM)")
                    hasError = true
                }
            }
        }

        // SSH port validation (SSH-only, DNSTT+SSH, NoizDNS+SSH)
        if (state.tunnelType == TunnelType.SSH || state.tunnelType == TunnelType.DNSTT_SSH || state.tunnelType == TunnelType.NOIZDNS_SSH) {
            val sshPort = state.sshPort.toIntOrNull()
            if (sshPort == null || sshPort !in 1..65535) {
                _uiState.value = _uiState.value.copy(sshPortError = "Port must be between 1 and 65535")
                hasError = true
            }
        }

        // HTTP proxy port validation (SSH-only with HTTP proxy transport)
        if (state.isSshOnly && state.sshTransport == SshTransport.HTTP_PROXY) {
            val httpProxyPort = state.sshHttpProxyPort.toIntOrNull()
            if (httpProxyPort == null || httpProxyPort !in 1..65535) {
                _uiState.value = _uiState.value.copy(sshHttpProxyPortError = "Port must be between 1 and 65535")
                hasError = true
            }
        }

        return !hasError
    }

    /**
     * Persist the validated profile. If [forScanner] is true, signals scanner navigation
     * instead of navigating back.
     */
    private fun persistProfile(forScanner: Boolean) {
        val state = _uiState.value

        viewModelScope.launch {
            _uiState.value = _uiState.value.copy(isSaving = true)

            try {
                // When resolvers are hidden and user isn't overriding, use the stored default resolvers
                val resolversList = if (state.resolversHidden && !state.useCustomResolver) {
                    state.defaultResolversList
                } else {
                    parseResolvers(state.resolvers, state.authoritativeMode || state.dnsttAuthoritative)
                }
                val keepAlive = state.keepAliveInterval.toIntOrNull() ?: 5000

                val profile = ServerProfile(
                    id = state.profileId ?: 0,
                    name = state.name.trim(),
                    domain = state.domain.trim(),
                    resolvers = resolversList,
                    authoritativeMode = state.authoritativeMode,
                    keepAliveInterval = keepAlive,
                    congestionControl = state.congestionControl,
                    gsoEnabled = state.gsoEnabled,
                    socksUsername = state.socksUsername.takeIf { it.isNotBlank() },
                    socksPassword = state.socksPassword.takeIf { it.isNotBlank() },
                    tunnelType = state.tunnelType,
                    dnsttPublicKey = state.dnsttPublicKey.trim(),
                    sshUsername = if (state.useSsh) state.sshUsername.trim() else "",
                    sshPassword = if (state.useSsh && state.sshAuthType == SshAuthType.PASSWORD) state.sshPassword else "",
                    sshPort = state.sshPort.toIntOrNull() ?: 22,
                    sshHost = "127.0.0.1",
                    dohUrl = if (state.isDoh || (state.isDnsttOrNoizBased && state.dnsTransport == DnsTransport.DOH)) state.dohUrl.trim() else "",
                    dnsTransport = if (state.isDnsttOrNoizBased) state.dnsTransport else DnsTransport.UDP,
                    sshAuthType = if (state.useSsh) state.sshAuthType else SshAuthType.PASSWORD,
                    sshPrivateKey = if (state.useSsh && state.sshAuthType == SshAuthType.KEY) state.sshPrivateKey else "",
                    sshKeyPassphrase = if (state.useSsh && state.sshAuthType == SshAuthType.KEY) state.sshKeyPassphrase else "",
                    dnsttAuthoritative = if (state.isDnsttOrNoizBased) state.dnsttAuthoritative else false,
                    noizdnsStealth = if (state.isNoizdnsBased) state.noizdnsStealth else false,
                    dnsAutoTune = if (state.isDnsttOrNoizBased) state.dnsAutoTune else false,
                    dnsPayloadSize = if (state.isDnsttOrNoizBased) state.dnsPayloadSize else 0,
                    sortOrder = state.sortOrder,
                    isPinned = state.isPinned,
                    isLocked = state.isLocked,
                    lockPasswordHash = state.lockPasswordHash,
                    expirationDate = state.expirationDate,
                    allowSharing = state.allowSharing,
                    boundDeviceId = state.boundDeviceId,
                    resolversHidden = state.resolversHidden,
                    defaultResolvers = state.defaultResolversList,
                    socks5ServerPort = if (state.isSocks5) (state.socks5ServerPort.toIntOrNull() ?: 1080) else 1080,
                    sshTlsEnabled = if (state.isSshOnly && state.sshTransport == SshTransport.DIRECT) state.sshTlsEnabled else false,
                    sshTlsSni = if (state.isSshOnly) state.sshTlsSni.trim() else "",
                    sshHttpProxyHost = if (state.isSshOnly && state.sshTransport == SshTransport.HTTP_PROXY) state.sshHttpProxyHost.trim() else "",
                    sshHttpProxyPort = if (state.isSshOnly && state.sshTransport == SshTransport.HTTP_PROXY) (state.sshHttpProxyPort.toIntOrNull() ?: 8080) else 8080,
                    sshHttpProxyCustomHost = if (state.isSshOnly && state.sshTransport == SshTransport.HTTP_PROXY) state.sshHttpProxyCustomHost.trim() else "",
                    sshWsEnabled = state.isSshOnly && state.sshTransport == SshTransport.WEBSOCKET,
                    sshWsPath = if (state.isSshOnly && state.sshTransport == SshTransport.WEBSOCKET) state.sshWsPath.ifBlank { "/" } else "/",
                    sshWsUseTls = if (state.isSshOnly && state.sshTransport == SshTransport.WEBSOCKET) state.sshWsUseTls else true,
                    sshWsCustomHost = if (state.isSshOnly && state.sshTransport == SshTransport.WEBSOCKET) state.sshWsCustomHost.trim() else "",
                    sshPayload = if (state.isSshOnly && state.sshTransport == SshTransport.DIRECT) state.sshPayload else "",
                    resolverMode = state.resolverMode,
                    rrSpreadCount = state.rrSpreadCount,
                    vlessUuid = if (state.isVless) state.vlessUuid.trim() else "",
                    vlessSecurity = if (state.isVless) state.vlessSecurity else "tls",
                    vlessTransport = if (state.isVless) state.vlessTransport else "ws",
                    vlessWsPath = if (state.isVless) state.vlessWsPath.ifBlank { "/" } else "/",
                    cdnIp = if (state.isVless) state.cdnIp.trim() else "",
                    cdnPort = if (state.isVless) (state.cdnPort.toIntOrNull() ?: 443) else 443,
                    sniFragmentEnabled = if (state.isVless) state.sniFragmentEnabled else true,
                    sniFragmentStrategy = if (state.isVless) state.sniFragmentStrategy else "sni_split",
                    sniFragmentDelayMs = if (state.isVless) (state.sniFragmentDelayMs.toIntOrNull() ?: 300) else 300,
                    sniSpoofTtl = if (state.isVless) (state.sniSpoofTtl.toIntOrNull()?.coerceIn(1, 64) ?: 8) else 8,
                    fakeDecoyHost = if (state.isVless) state.fakeDecoyHost.trim() else "",
                    tcpMaxSeg = if (state.isVless) {
                        val raw = state.tcpMaxSeg.toIntOrNull() ?: 0
                        when {
                            raw == 0 -> 0
                            raw < 0 -> -1
                            else -> raw.coerceIn(40, 1400)
                        }
                    } else 0,
                    vlessSni = if (state.isVless) state.vlessSni.trim() else "",
                    chPaddingEnabled = if (state.isVless) state.chPaddingEnabled else false,
                    wsHeaderObfuscation = if (state.isVless) state.wsHeaderObfuscation else false,
                    wsPaddingEnabled = if (state.isVless) state.wsPaddingEnabled else false,
                    vlessRealityPublicKey = if (state.isVless) state.vlessRealityPublicKey.trim() else "",
                    vlessRealityShortId = if (state.isVless) state.vlessRealityShortId.trim() else "",
                    vlessRealitySpiderX = if (state.isVless) state.vlessRealitySpiderX.ifBlank { "/" } else "/",
                    vlessRealityFingerprint = if (state.isVless) state.vlessRealityFingerprint.ifBlank { "chrome" } else "chrome",
                    vmessUuid = if (state.isVmess) state.vmessUuid.trim() else "",
                    vmessSecurity = if (state.isVmess) state.vmessSecurity else "none",
                    vmessTransport = if (state.isVmess) state.vmessTransport else "tcp",
                    vmessWsPath = if (state.isVmess) state.vmessWsPath.ifBlank { "/" } else "/",
                    vmessWsHost = if (state.isVmess && state.vmessTransport == "ws") state.vmessWsHost.trim() else "",
                    trojanPassword = if (state.isTrojan) state.trojanPassword else "",
                    trojanTransport = if (state.isTrojan) state.trojanTransport else "tcp",
                    trojanWsPath = if (state.isTrojan) state.trojanWsPath.ifBlank { "/" } else "/",
                    trojanSni = if (state.isTrojan) state.trojanSni.trim() else "",
                    trojanAllowInsecure = if (state.isTrojan) state.trojanAllowInsecure else true,
                )

                val savedId = saveProfileUseCase(profile)
                setActiveProfileUseCase(savedId)

                if (forScanner) {
                    _uiState.value = _uiState.value.copy(
                        isSaving = false,
                        profileId = savedId,
                        savedProfileIdForScanner = savedId
                    )
                } else {
                    // Check if VPN is currently connected to this profile
                    val connState = connectionManager.connectionState.value
                    val isVpnActive = connState is ConnectionState.Connected ||
                            connState is ConnectionState.Connecting

                    _uiState.value = _uiState.value.copy(
                        isSaving = false,
                        saveSuccess = true,
                        showRestartVpnMessage = isVpnActive
                    )
                }
            } catch (e: Exception) {
                _uiState.value = _uiState.value.copy(
                    isSaving = false,
                    error = e.message ?: "Failed to save profile"
                )
            }
        }
    }

    private fun parseResolvers(input: String, authoritativeMode: Boolean): List<DnsResolver> {
        return input.split(",", "\n")
            .map { it.trim() }
            .filter { it.isNotBlank() }
            .map { resolver ->
                val (host, port) = parseHostPort(resolver)
                DnsResolver(
                    host = host,
                    port = port,
                    authoritative = authoritativeMode
                )
            }
    }

    /** Format a DnsResolver as host:port, using bracket notation for IPv6. */
    private fun formatResolver(r: DnsResolver): String {
        return if (r.host.contains(':')) "[${r.host}]:${r.port}" else "${r.host}:${r.port}"
    }

    /** Parse host:port supporting IPv6 bracket notation like [fe80::]:53 */
    private fun parseHostPort(input: String): Pair<String, Int> {
        val trimmed = input.trim()
        if (trimmed.startsWith("[")) {
            val closeBracket = trimmed.indexOf(']')
            if (closeBracket != -1) {
                val host = trimmed.substring(1, closeBracket)
                val port = if (closeBracket + 2 < trimmed.length) {
                    trimmed.substring(closeBracket + 2).toIntOrNull() ?: 53
                } else 53
                return host to port
            }
        }
        val lastColon = trimmed.lastIndexOf(':')
        // Only treat as host:port if there's exactly one colon (IPv4 or hostname)
        if (lastColon != -1 && trimmed.indexOf(':') == lastColon) {
            val host = trimmed.substring(0, lastColon).trim()
            val port = trimmed.substring(lastColon + 1).trim().toIntOrNull() ?: 53
            return host to port
        }
        // Bare host (no port) — could be IPv6 without brackets
        return trimmed to 53
    }

    /**
     * Validates domain format for DNSTT and Slipstream tunnel types.
     * These require a proper DNS domain name (e.g., "t.example.com").
     * SSH tunnel type allows IP addresses as the domain field is the SSH host.
     * @return error message if invalid, null if valid
     */
    private fun validateDomain(domain: String, tunnelType: TunnelType): String? {
        val isDnsTunnel = tunnelType == TunnelType.DNSTT || tunnelType == TunnelType.DNSTT_SSH ||
                tunnelType == TunnelType.NOIZDNS || tunnelType == TunnelType.NOIZDNS_SSH

        // SSH accepts hostnames and IPs — no DNS domain validation needed
        if (!isDnsTunnel) return null

        // Must not be an IP address
        if (domain.all { it.isDigit() || it == '.' } && isValidIPv4(domain)) {
            return "Domain must be a hostname, not an IP address"
        }

        // Must be a valid domain with at least 2 labels (e.g., "example.com")
        if (!isValidDomainName(domain)) {
            return "Invalid domain format"
        }

        val labels = domain.split(".")
        if (labels.size < 2) {
            return "Domain must have at least two parts (e.g., t.example.com)"
        }

        return null
    }

    /**
     * Validates DNSTT public key format.
     * Noise protocol uses Curve25519 keys which are 32 bytes (64 hex characters).
     * @return error message if invalid, null if valid
     */
    private fun validateDnsttPublicKey(publicKey: String): String? {
        val trimmed = publicKey.trim()

        if (trimmed.isBlank()) {
            return "Public key is required for DNSTT"
        }

        // Check length: 32 bytes = 64 hex characters
        if (trimmed.length != 64) {
            return "Public key must be 64 hex characters (32 bytes), got ${trimmed.length}"
        }

        // Check if all characters are valid hex
        if (!trimmed.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) {
            return "Public key must contain only hex characters (0-9, a-f)"
        }

        return null
    }

    /**
     * Validates DNS resolver format.
     * Expected format: "host:port" or "host" (port defaults to 53)
     * Multiple resolvers can be comma-separated or newline-separated.
     * Supports IPv4, IPv6, and domain names.
     * @return error message if invalid, null if valid
     */
    private fun validateResolvers(input: String): String? {
        val resolvers = input.split(",", "\n").map { it.trim() }.filter { it.isNotBlank() }

        if (resolvers.isEmpty()) {
            return "At least one resolver is required"
        }

        if (resolvers.size > MAX_RESOLVERS) {
            return "Maximum $MAX_RESOLVERS resolvers allowed"
        }

        for (resolver in resolvers) {
            val error = validateSingleResolver(resolver)
            if (error != null) {
                return error
            }
        }

        return null
    }

    companion object {
        const val MAX_RESOLVERS = 10


    }

    private fun validateSingleResolver(resolver: String): String? {
        val trimmed = resolver.trim()

        if (trimmed.isBlank()) {
            return "Resolver cannot be empty"
        }

        // Block IPv6 — not supported by the tunnel stack
        if (trimmed.startsWith("[") || trimmed.count { it == ':' } > 1) {
            return "IPv6 resolvers are not supported"
        }

        // Count colons to distinguish IPv4:port from host:port
        val colonCount = trimmed.count { it == ':' }

        when {
            // IPv4:port or host:port (single colon)
            colonCount == 1 -> {
                val parts = trimmed.split(":")
                val host = parts[0]
                val portStr = parts[1]

                val hostError = validateHost(host)
                if (hostError != null) return hostError

                val portError = validatePort(portStr, trimmed)
                if (portError != null) return portError
            }
            // No colon - just host/IP (port defaults to 53)
            else -> {
                val hostError = validateHost(trimmed)
                if (hostError != null) return hostError
            }
        }

        return null
    }

    private fun validateHost(host: String): String? {
        if (host.isBlank()) {
            return "Host cannot be empty"
        }

        // Check if it's an IPv4 address (all digits and dots)
        if (host.all { it.isDigit() || it == '.' }) {
            if (!isValidIPv4(host)) {
                return "Invalid IPv4 address: '$host'"
            }
            return null
        }

        // Starts with digit + has 3 dots = IPv4 attempt with trailing garbage (e.g. "1.1.1.1abc")
        if (host.first().isDigit() && host.count { it == '.' } == 3) {
            return "Invalid IPv4 address: '$host'"
        }

        // Otherwise treat as domain name - basic validation
        if (!isValidDomainName(host)) {
            return "Invalid host: '$host'"
        }

        return null
    }

    private fun validatePort(portStr: String, context: String): String? {
        val port = portStr.toIntOrNull()
        if (port == null) {
            return "Invalid port number in '$context'"
        }
        if (port !in 1..65535) {
            return "Port must be between 1 and 65535 in '$context'"
        }
        return null
    }

    private fun isValidIPv4(ip: String): Boolean {
        val parts = ip.split(".")
        if (parts.size != 4) return false

        return parts.all { part ->
            val num = part.toIntOrNull() ?: return false
            num in 0..255 && (part == "0" || !part.startsWith("0"))
        }
    }

    private fun isValidIPv6(ip: String): Boolean {
        // Basic IPv6 validation
        val trimmed = ip.trim()

        // Handle :: shorthand
        if (trimmed.contains("::")) {
            val parts = trimmed.split("::")
            if (parts.size > 2) return false // Only one :: allowed

            val left = if (parts[0].isEmpty()) emptyList() else parts[0].split(":")
            val right = if (parts.size < 2 || parts[1].isEmpty()) emptyList() else parts[1].split(":")

            if (left.size + right.size > 7) return false

            return (left + right).all { isValidIPv6Segment(it) }
        }

        // Full IPv6 address
        val segments = trimmed.split(":")
        if (segments.size != 8) return false

        return segments.all { isValidIPv6Segment(it) }
    }

    private fun isValidIPv6Segment(segment: String): Boolean {
        if (segment.isEmpty() || segment.length > 4) return false
        return segment.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }
    }

    private fun isValidDomainName(domain: String): Boolean {
        // Basic domain name validation
        if (domain.isEmpty() || domain.length > 253) return false

        val labels = domain.split(".")
        if (labels.isEmpty()) return false

        return labels.all { label ->
            label.isNotEmpty() &&
                    label.length <= 63 &&
                    label.first().isLetterOrDigit() &&
                    label.last().isLetterOrDigit() &&
                    label.all { it.isLetterOrDigit() || it == '-' }
        }
    }

    fun clearError() {
        _uiState.value = _uiState.value.copy(error = null)
    }

    fun unlockProfile(password: String, onResult: (Boolean) -> Unit) {
        val state = _uiState.value
        if (!LockPasswordUtil.verifyPassword(password, state.lockPasswordHash)) {
            onResult(false)
            return
        }
        // Correct password — unlock permanently
        viewModelScope.launch {
            val profileId = state.profileId ?: return@launch
            val profile = getProfileByIdUseCase(profileId) ?: return@launch
            val unlocked = profile.copy(isLocked = false, lockPasswordHash = "")
            saveProfileUseCase(unlocked)
            _uiState.value = _uiState.value.copy(isLocked = false, lockPasswordHash = "")
            onResult(true)
        }
    }
}

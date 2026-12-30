package com.aucorp.pocketsec

import android.content.Context
import com.aucorp.pocketsec.core.ExecutionConfig
import com.aucorp.pocketsec.core.ExecutionMode
import com.aucorp.pocketsec.core.bootstrap.AlpineBootstrapManager
import com.aucorp.pocketsec.core.bootstrap.AlpineReleaseCatalog
import com.aucorp.pocketsec.core.bootstrap.BootstrapState
import com.aucorp.pocketsec.core.bootstrap.HttpUrlConnectionDownloader
import com.aucorp.pocketsec.core.bootstrap.HttpsDownloader
import com.aucorp.pocketsec.core.device.DeviceInspector
import com.aucorp.pocketsec.core.device.DeviceProfile
import com.aucorp.pocketsec.core.execution.ExecutionBackend
import com.aucorp.pocketsec.core.execution.ExecutionEvent
import com.aucorp.pocketsec.core.execution.InteractiveToolSessionManager
import com.aucorp.pocketsec.core.execution.NativePtyBridge
import com.aucorp.pocketsec.core.execution.OutputArchiver
import com.aucorp.pocketsec.core.execution.ProcessInvocation
import com.aucorp.pocketsec.core.execution.ProcessRunner
import com.aucorp.pocketsec.core.execution.ProotExecutionBackend
import com.aucorp.pocketsec.core.execution.RingBufferLogStore
import com.aucorp.pocketsec.core.execution.RootChrootExecutionBackend
import com.aucorp.pocketsec.core.execution.SavedLogInfo
import com.aucorp.pocketsec.core.execution.TerminalSessionManager
import com.aucorp.pocketsec.data.AndroidAssetReader
import com.aucorp.pocketsec.data.CatalogRepository
import com.aucorp.pocketsec.data.files.WorkspaceFileRepository
import com.aucorp.pocketsec.data.packages.AlpineRuntimeCoordinator
import com.aucorp.pocketsec.data.packages.InstalledModulesStore
import com.aucorp.pocketsec.data.packages.ModulePackageManager
import com.aucorp.pocketsec.data.packages.RuntimeMaintenanceProgress
import com.aucorp.pocketsec.data.packages.SnapshotRefreshCoordinator
import com.aucorp.pocketsec.data.packages.StorageBreakdown
import com.aucorp.pocketsec.data.packages.StorageUsageCalculator
import com.aucorp.pocketsec.data.settings.SettingsRepository
import com.aucorp.pocketsec.data.settings.SharedPreferencesSettingsRepository
import com.aucorp.pocketsec.domain.ModuleInstallPhase
import com.aucorp.pocketsec.domain.ModuleInstallProgress
import com.aucorp.pocketsec.domain.NucleiTemplateCatalog
import com.aucorp.pocketsec.domain.NucleiTemplateCategory
import com.aucorp.pocketsec.domain.SafeCommandBuilder
import com.aucorp.pocketsec.domain.model.ToolManifest
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.io.File
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Typed runtime operation outcome identifiers emitted by [AppContainer.operationMessages]
 * so the UI layer can format localized Snackbar messages from `strings.xml`.
 */
enum class RuntimeOperationEventType {
    BOOTSTRAP_READY,
    BOOTSTRAP_FAILED,
    MODULE_INSTALLED,
    MODULE_UNINSTALLED,
    MODULE_INSTALL_FAILED,
    MODULE_UNINSTALL_FAILED,
    ROOT_DOWNGRADED_TO_PROOT,
    ALPINE_RESET_DONE,
    ALPINE_RESET_FAILED,
    REINSTALL_MODULES_COMPLETED,
    REINSTALL_MODULES_PARTIAL_FAILURE,
    LOG_DELETED,
    LOGS_CLEARED,
}

/**
 * One-shot runtime operation notification emitted on [AppContainer.operationMessages].
 */
data class RuntimeOperationEvent(
    val type: RuntimeOperationEventType,
    val moduleName: String? = null,
    val detail: String? = null,
)

/**
 * Lightweight manual dependency container (no Hilt/Dagger or reflection) initialized once in [PocketSecApp].
 */
class AppContainer(appContext: Context) {

    private val context: Context = appContext.applicationContext

    val appScope: CoroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    private val runtimeOperationMutex = Mutex()
    private val runtimeMaintenanceActive = AtomicBoolean(false)
    private val startupRuntimeRefreshStarted = AtomicBoolean(false)
    private val busyLock = Any()
    private val logsAndStorageCoordinator = SnapshotRefreshCoordinator()

    val rootfsDir: File = File(context.filesDir, AlpineBootstrapManager.ROOTFS_DIR_NAME)

    val logsDir: File = File(context.filesDir, "logs")

    /**
     * Passively inspected once at startup (never invokes `su`).
     */
    val deviceProfile: DeviceProfile = DeviceInspector.inspect(context)

    private val deviceAbi: String =
        deviceProfile.preferredAbi ?: AlpineReleaseCatalog.ARM64_V8A.androidAbi

    val settingsRepository: SettingsRepository = SharedPreferencesSettingsRepository(context)

    val catalogRepository: CatalogRepository = CatalogRepository(AndroidAssetReader(context))

    val safeCommandBuilder: SafeCommandBuilder = SafeCommandBuilder

    val downloader: HttpsDownloader = HttpUrlConnectionDownloader()

    val alpineBootstrapManager: AlpineBootstrapManager = AlpineBootstrapManager(
        filesDir = context.filesDir,
        downloader = downloader,
    )

    val processRunner: ProcessRunner = ProcessRunner()

    val prootBackend: ProotExecutionBackend = ProotExecutionBackend(
        nativeLibraryDir = File(context.applicationInfo.nativeLibraryDir),
        cacheDir = context.cacheDir,
        defaultRootfsDir = rootfsDir,
        processRunner = processRunner,
    )

    val rootBackend: RootChrootExecutionBackend = RootChrootExecutionBackend(
        isRootModeEnabled = { settingsRepository.settings.value.executionMode == ExecutionMode.ROOT },
        suBinaryPath = { deviceProfile.suBinaryPath },
        defaultRootfsDir = rootfsDir,
        processRunner = processRunner,
    )

    /**
     * Returns [rootBackend] only when the user explicitly enabled [ExecutionMode.ROOT] and `su`
     * is present, otherwise returns the default non-root [prootBackend].
     */
    fun activeBackend(): ExecutionBackend {
        return if (
            deviceProfile.suBinaryPresent &&
            settingsRepository.settings.value.executionMode == ExecutionMode.ROOT
        ) {
            rootBackend
        } else {
            prootBackend
        }
    }

    val installedModulesStore: InstalledModulesStore = InstalledModulesStore(
        storeFile = File(context.filesDir, InstalledModulesStore.DEFAULT_FILE_NAME),
    )

    private val dynamicExecutionBackend: ExecutionBackend = object : ExecutionBackend {
        override val mode: ExecutionMode
            get() = activeBackend().mode

        override fun isAvailable(): Boolean = activeBackend().isAvailable()

        override fun buildInvocation(
            command: List<String>,
            config: ExecutionConfig,
        ): ProcessInvocation = activeBackend().buildInvocation(command, config)

        override fun execute(
            command: List<String>,
            config: ExecutionConfig,
            logStore: RingBufferLogStore?,
        ): Flow<ExecutionEvent> = activeBackend().execute(command, config, logStore)

        override suspend fun <T> withPreparedSession(
            command: List<String>,
            config: ExecutionConfig,
            block: suspend (ProcessInvocation) -> T,
        ): T = activeBackend().withPreparedSession(command, config, block)

        override fun cancelAll() {
            prootBackend.cancelAll()
            rootBackend.cancelAll()
        }
    }

    val modulePackageManager: ModulePackageManager = ModulePackageManager(
        rootfsDir = rootfsDir,
        cacheDir = context.cacheDir,
        executionBackend = dynamicExecutionBackend,
        downloader = downloader,
        installedStore = installedModulesStore,
        deviceAbi = deviceAbi,
    )

    val outputArchiver: OutputArchiver = OutputArchiver(logsDir)

    val workspaceFileRepository: WorkspaceFileRepository = WorkspaceFileRepository(
        rootfsDir = rootfsDir,
        onStorageChanged = { notifyLogsAndStorageChanged() },
    )

    val terminalSessionManager: TerminalSessionManager = TerminalSessionManager(
        scope = appScope,
        backendProvider = ::activeBackend,
        rootfsDir = rootfsDir,
        outputArchiver = outputArchiver,
        onArchiveSaved = { notifyLogsAndStorageChanged() },
    )

    val interactiveToolSessionManager: InteractiveToolSessionManager = InteractiveToolSessionManager(
        scope = appScope,
        backendProvider = { dynamicExecutionBackend },
        rootfsDir = rootfsDir,
        outputArchiver = outputArchiver,
        ptyBridge = NativePtyBridge,
        installedChecker = ::isModuleInstalled,
        onArchiveSaved = { notifyLogsAndStorageChanged() },
    )

    /**
     * Defense-in-depth runtime installation check for standard, guided, and interactive runs.
     *
     * Uses the IO-refreshed in-memory snapshot once loaded so main-thread button click guards
     * never perform synchronous disk I/O or JSON parsing.
     */
    fun isModuleInstalled(moduleId: String): Boolean {
        if (installedSnapshotLoaded) {
            return moduleId in _installedModuleIds.value
        }
        return modulePackageManager.isInstalled(moduleId)
    }

    private val _bootstrapState = MutableStateFlow<BootstrapState>(BootstrapState.Idle)
    val bootstrapState: StateFlow<BootstrapState> = _bootstrapState.asStateFlow()

    private val _runtimeMaintenanceProgress =
        MutableStateFlow<RuntimeMaintenanceProgress>(RuntimeMaintenanceProgress.Idle)
    val runtimeMaintenanceProgress: StateFlow<RuntimeMaintenanceProgress> =
        _runtimeMaintenanceProgress.asStateFlow()

    private val _isRootfsReady = MutableStateFlow(false)
    val isRootfsReady: StateFlow<Boolean> = _isRootfsReady.asStateFlow()

    private val _installedModuleIds = MutableStateFlow<Set<String>>(emptySet())
    val installedModuleIds: StateFlow<Set<String>> = _installedModuleIds.asStateFlow()

    private val _nucleiTemplateCategories = MutableStateFlow<List<NucleiTemplateCategory>>(emptyList())
    val nucleiTemplateCategories: StateFlow<List<NucleiTemplateCategory>> =
        _nucleiTemplateCategories.asStateFlow()

    private val _busyModuleIds = MutableStateFlow<Set<String>>(emptySet())
    val busyModuleIds: StateFlow<Set<String>> = _busyModuleIds.asStateFlow()

    private val _installProgressByModule =
        MutableStateFlow<Map<String, ModuleInstallProgress>>(emptyMap())
    val installProgressByModule: StateFlow<Map<String, ModuleInstallProgress>> =
        _installProgressByModule.asStateFlow()

    private val _savedLogs = MutableStateFlow<List<SavedLogInfo>>(emptyList())
    val savedLogs: StateFlow<List<SavedLogInfo>> = _savedLogs.asStateFlow()

    private val _storageBreakdown = MutableStateFlow(StorageBreakdown())
    val storageBreakdown: StateFlow<StorageBreakdown> = _storageBreakdown.asStateFlow()

    val isRefreshingLogsAndStorage: StateFlow<Boolean> = logsAndStorageCoordinator.isRefreshing

    private val _operationMessages = MutableSharedFlow<RuntimeOperationEvent>(extraBufferCapacity = 8)
    val operationMessages: SharedFlow<RuntimeOperationEvent> = _operationMessages.asSharedFlow()

    @Volatile
    private var cachedManifestsById: Map<String, ToolManifest>? = null

    @Volatile
    private var installedSnapshotLoaded: Boolean = false

    val alpineRuntimeCoordinator: AlpineRuntimeCoordinator = AlpineRuntimeCoordinator(
        alpineBootstrapManager = alpineBootstrapManager,
        modulePackageManager = modulePackageManager,
        installedModulesStore = installedModulesStore,
        manifestLoader = { moduleId ->
            loadManifestsById()[moduleId] ?: runCatching { catalogRepository.loadManifest(moduleId) }.getOrNull()
        },
        onStopTerminal = {
            terminalSessionManager.stop()
            interactiveToolSessionManager.terminate()
        },
        onStateChanged = {
            _isRootfsReady.value = alpineBootstrapManager.isBootstrapped()
            val refreshed = runCatching { installedModulesStore.getAll().keys }.getOrNull()
            if (refreshed != null) {
                _installedModuleIds.value = refreshed
                installedSnapshotLoaded = true
                refreshNucleiTemplateCategoriesLocked(refreshed)
            }
            runCatching { workspaceFileRepository.refreshWordlists() }
            refreshLogsAndStorageSnapshotLocked()
        },
    )

    init {
        if (enforceRootAvailability(settingsRepository, deviceProfile.suBinaryPresent)) {
            _operationMessages.tryEmit(
                RuntimeOperationEvent(RuntimeOperationEventType.ROOT_DOWNGRADED_TO_PROOT)
            )
        }
        observeExecutionModeChanges(
            scope = appScope,
            settingsRepository = settingsRepository,
        ) {
            terminalSessionManager.stop()
            interactiveToolSessionManager.terminate()
            logsAndStorageCoordinator.markDirty()
        }
        appScope.launch {
            try {
                workspaceFileRepository.cleanupEphemeralOnStartup()
                workspaceFileRepository.refreshWordlists()
            } catch (ce: CancellationException) {
                throw ce
            } catch (_: Exception) {
                // Keep startup resilient if rootfs has not been bootstrapped yet.
            }
        }
        refreshRuntimeStateIfNeeded()
    }

    /**
     * Launches the initial startup runtime reconcile and storage scan strictly once so repeated
     * UI startup effects do not trigger a redundant rootfs walk.
     */
    fun refreshRuntimeStateIfNeeded() {
        if (startupRuntimeRefreshStarted.compareAndSet(false, true)) {
            refreshRuntimeState()
        }
    }

    /**
     * Refreshes rootfs readiness, reconciles ghost modules, updates installed module IDs,
     * saved logs, and manifest-aware storage breakdown on [appScope].
     */
    fun refreshRuntimeState() {
        startupRuntimeRefreshStarted.set(true)
        appScope.launch {
            try {
                runtimeOperationMutex.withLock {
                    val ready = alpineBootstrapManager.isBootstrapped()
                    _isRootfsReady.value = ready
                    if (ready && _bootstrapState.value is BootstrapState.Idle) {
                        val spec = AlpineReleaseCatalog.forAbi(deviceAbi) ?: AlpineReleaseCatalog.ARM64_V8A
                        _bootstrapState.value = BootstrapState.Ready(rootfsDir, spec.version, spec.androidAbi)
                    }
                    val manifestsById = loadManifestsById()
                    modulePackageManager.reconcileInstalledModules(manifestsById)
                    val startGen = logsAndStorageCoordinator.markDirty()
                    val installed = installedModulesStore.getAll()
                    _installedModuleIds.value = installed.keys
                    installedSnapshotLoaded = true
                    refreshNucleiTemplateCategoriesLocked(installed.keys)
                    _savedLogs.value = outputArchiver.listArchivesAsync()
                    _storageBreakdown.value = StorageUsageCalculator.calculateBreakdownAsync(
                        rootfsDir = rootfsDir,
                        logsDir = logsDir,
                        installedModules = installed.values.toList(),
                        manifestsById = manifestsById,
                    )
                    logsAndStorageCoordinator.markFreshFromExternalLoad(startGen)
                }
            } catch (ce: CancellationException) {
                throw ce
            } catch (_: Exception) {
                // Keep last known snapshot on transient storage read error.
            }
        }
    }

    /**
     * Refreshes saved log archive metadata and app-private storage usage on [appScope] only when
     * the cached snapshot is uninitialized/dirty or [force] is `true`.
     *
     * Tab switches pass `force = false` for 0 ms / zero disk I/O when nothing has changed;
     * explicit user Refresh actions pass `force = true`.
     */
    fun refreshLogsAndStorageIfNeeded(force: Boolean = false) {
        appScope.launch {
            try {
                logsAndStorageCoordinator.refreshIfNeeded(force = force) {
                    val installed = installedModulesStore.getAll().values.toList()
                    val manifestsById = loadManifestsById()
                    _savedLogs.value = outputArchiver.listArchivesAsync()
                    _storageBreakdown.value = StorageUsageCalculator.calculateBreakdownAsync(
                        rootfsDir = rootfsDir,
                        logsDir = logsDir,
                        installedModules = installed,
                        manifestsById = manifestsById,
                    )
                }
            } catch (ce: CancellationException) {
                throw ce
            } catch (_: Exception) {
                // Keep last known snapshot on transient storage read error.
            }
        }
    }

    /**
     * Marks the cached logs and storage snapshot dirty and triggers a coalesced background refresh
     * on [appScope]. Call after saving logs, importing/deleting files, or modifying storage.
     */
    fun notifyLogsAndStorageChanged() {
        logsAndStorageCoordinator.markDirty()
        refreshLogsAndStorageIfNeeded(force = false)
    }

    /**
     * Backward-compatible entry point that invalidates and refreshes logs and storage on [appScope].
     */
    fun refreshLogsAndStorage() {
        notifyLogsAndStorageChanged()
    }

    /**
     * Deletes a single archived log file by [fileName] and refreshes logs/storage state.
     */
    fun deleteSavedLog(fileName: String) {
        appScope.launch {
            try {
                if (outputArchiver.deleteArchive(fileName)) {
                    _operationMessages.tryEmit(
                        RuntimeOperationEvent(
                            type = RuntimeOperationEventType.LOG_DELETED,
                            detail = fileName,
                        )
                    )
                }
                refreshLogsAndStorageSnapshotLocked()
            } catch (ce: CancellationException) {
                throw ce
            } catch (_: Exception) {
                refreshLogsAndStorageSnapshotLocked()
            }
        }
    }

    /**
     * Clears all archived `.txt` and `.xml` logs in `logsDir` and refreshes logs/storage state.
     */
    fun clearAllSavedLogs() {
        appScope.launch {
            try {
                val deleted = outputArchiver.clearAllArchives()
                refreshLogsAndStorageSnapshotLocked()
                _operationMessages.tryEmit(
                    RuntimeOperationEvent(
                        type = RuntimeOperationEventType.LOGS_CLEARED,
                        detail = deleted.toString(),
                    )
                )
            } catch (ce: CancellationException) {
                throw ce
            } catch (_: Exception) {
                refreshLogsAndStorageSnapshotLocked()
            }
        }
    }

    /**
     * Stops any active terminal session, wipes the Alpine rootfs under [runtimeOperationMutex],
     * clears persisted module records, and refreshes storage state.
     */
    fun resetAlpineEnvironment() {
        if (!runtimeMaintenanceActive.compareAndSet(false, true)) return

        appScope.launch {
            try {
                runtimeOperationMutex.withLock {
                    _runtimeMaintenanceProgress.value = RuntimeMaintenanceProgress.ResettingRuntime
                    terminalSessionManager.stop()
                    interactiveToolSessionManager.terminate()
                    val result = alpineBootstrapManager.resetEnvironment()
                    if (result.isSuccess) {
                        installedModulesStore.clear()
                        _isRootfsReady.value = false
                        _installedModuleIds.value = emptySet()
                        installedSnapshotLoaded = true
                        _nucleiTemplateCategories.value = emptyList()
                        _bootstrapState.value = BootstrapState.Idle
                        workspaceFileRepository.refreshWordlists()
                        refreshLogsAndStorageSnapshotLocked()
                        _operationMessages.tryEmit(
                            RuntimeOperationEvent(RuntimeOperationEventType.ALPINE_RESET_DONE)
                        )
                    } else {
                        val detail = result.exceptionOrNull()?.message ?: "Reset failed"
                        _operationMessages.tryEmit(
                            RuntimeOperationEvent(
                                type = RuntimeOperationEventType.ALPINE_RESET_FAILED,
                                detail = detail,
                            )
                        )
                    }
                }
            } catch (ce: CancellationException) {
                throw ce
            } catch (e: Exception) {
                _operationMessages.tryEmit(
                    RuntimeOperationEvent(
                        type = RuntimeOperationEventType.ALPINE_RESET_FAILED,
                        detail = e.message ?: e::class.java.simpleName,
                    )
                )
            } finally {
                _runtimeMaintenanceProgress.value = RuntimeMaintenanceProgress.Idle
                runtimeMaintenanceActive.set(false)
            }
        }
    }

    /**
     * Launches Alpine minirootfs bootstrap or reinstall in [appScope], serialized under
     * [runtimeOperationMutex] so Activity rotations cannot cancel or race bootstrap/package operations.
     */
    fun startAlpineBootstrap(
        forceReinstall: Boolean = false,
        reinstallInstalledModules: Boolean = false,
    ) {
        if (!runtimeMaintenanceActive.compareAndSet(false, true)) return

        appScope.launch {
            try {
                runtimeOperationMutex.withLock {
                    val outcome = alpineRuntimeCoordinator.runBootstrapOrReinstall(
                        androidAbi = deviceAbi,
                        forceReinstall = forceReinstall,
                        reinstallInstalledModules = reinstallInstalledModules,
                        onBootstrapState = { state ->
                            _bootstrapState.value = state
                            when (state) {
                                is BootstrapState.Ready -> _isRootfsReady.value = true
                                is BootstrapState.Failed -> _isRootfsReady.value = alpineBootstrapManager.isBootstrapped()
                                else -> Unit
                            }
                        },
                        onMaintenanceProgress = { progress ->
                            _runtimeMaintenanceProgress.value = progress
                        },
                    )

                    when {
                        !outcome.bootstrapSucceeded -> {
                            _isRootfsReady.value = alpineBootstrapManager.isBootstrapped()
                            _operationMessages.tryEmit(
                                RuntimeOperationEvent(
                                    type = RuntimeOperationEventType.BOOTSTRAP_FAILED,
                                    detail = outcome.bootstrapError,
                                )
                            )
                        }

                        outcome.failedModules.isNotEmpty() -> {
                            _operationMessages.tryEmit(
                                RuntimeOperationEvent(
                                    type = RuntimeOperationEventType.REINSTALL_MODULES_PARTIAL_FAILURE,
                                    moduleName = outcome.failedModules.joinToString(", ") { it.first },
                                    detail = "${outcome.succeededModuleIds.size}/${outcome.attemptedModuleCount}",
                                )
                            )
                        }

                        reinstallInstalledModules && outcome.attemptedModuleCount > 0 -> {
                            _operationMessages.tryEmit(
                                RuntimeOperationEvent(
                                    type = RuntimeOperationEventType.REINSTALL_MODULES_COMPLETED,
                                    detail = "${outcome.succeededModuleIds.size}/${outcome.attemptedModuleCount}",
                                )
                            )
                        }

                        else -> {
                            _operationMessages.tryEmit(
                                RuntimeOperationEvent(RuntimeOperationEventType.BOOTSTRAP_READY)
                            )
                        }
                    }
                }
            } catch (ce: CancellationException) {
                throw ce
            } catch (e: Exception) {
                val detail = e.message ?: e::class.java.simpleName
                _bootstrapState.value = BootstrapState.Failed(detail, e)
                _isRootfsReady.value = alpineBootstrapManager.isBootstrapped()
                _operationMessages.tryEmit(
                    RuntimeOperationEvent(
                        type = RuntimeOperationEventType.BOOTSTRAP_FAILED,
                        detail = detail,
                    )
                )
            } finally {
                _runtimeMaintenanceProgress.value = RuntimeMaintenanceProgress.Idle
                runtimeMaintenanceActive.set(false)
            }
        }
    }

    /**
     * Installs [manifest] in [appScope], serialized under [runtimeOperationMutex] to prevent
     * `/lib/apk/db/lock` contention and survive Activity recreation.
     */
    fun installModule(manifest: ToolManifest) {
        if (!markModuleBusy(manifest.id)) return
        _installProgressByModule.update {
            it + (manifest.id to ModuleInstallProgress(phase = ModuleInstallPhase.PREPARING))
        }

        appScope.launch {
            try {
                runtimeOperationMutex.withLock {
                    modulePackageManager.install(
                        manifest = manifest,
                        onProgress = { progress ->
                            _installProgressByModule.update { it + (manifest.id to progress) }
                        },
                    )
                    val installedIds = installedModulesStore.getAll().keys
                    _installedModuleIds.value = installedIds
                    installedSnapshotLoaded = true
                    refreshNucleiTemplateCategoriesLocked(installedIds)
                    workspaceFileRepository.refreshWordlists()
                    refreshLogsAndStorageSnapshotLocked()
                    _operationMessages.tryEmit(
                        RuntimeOperationEvent(
                            type = RuntimeOperationEventType.MODULE_INSTALLED,
                            moduleName = manifest.name,
                        )
                    )
                }
            } catch (ce: CancellationException) {
                throw ce
            } catch (e: Exception) {
                _operationMessages.tryEmit(
                    RuntimeOperationEvent(
                        type = RuntimeOperationEventType.MODULE_INSTALL_FAILED,
                        moduleName = manifest.name,
                        detail = e.message ?: e::class.java.simpleName,
                    )
                )
            } finally {
                _installProgressByModule.update { it - manifest.id }
                clearModuleBusy(manifest.id)
            }
        }
    }

    /**
     * Uninstalls [manifest] in [appScope], serialized under [runtimeOperationMutex].
     * Terminates any active session for [manifest] first and preserves shared APK packages
     * required by other installed modules.
     */
    fun uninstallModule(manifest: ToolManifest) {
        if (!markModuleBusy(manifest.id)) return

        appScope.launch {
            try {
                runtimeOperationMutex.withLock {
                    interactiveToolSessionManager.terminateIfMatching(manifest.id)
                    processRunner.cancelAll()
                    modulePackageManager.uninstall(
                        manifest = manifest,
                        installedManifestsById = loadManifestsById(),
                    )
                    val installedIds = installedModulesStore.getAll().keys
                    _installedModuleIds.value = installedIds
                    installedSnapshotLoaded = true
                    refreshNucleiTemplateCategoriesLocked(installedIds)
                    workspaceFileRepository.refreshWordlists()
                    refreshLogsAndStorageSnapshotLocked()
                    _operationMessages.tryEmit(
                        RuntimeOperationEvent(
                            type = RuntimeOperationEventType.MODULE_UNINSTALLED,
                            moduleName = manifest.name,
                        )
                    )
                }
            } catch (ce: CancellationException) {
                throw ce
            } catch (e: Exception) {
                val refreshedIds = runCatching { installedModulesStore.getAll().keys }
                    .getOrDefault(_installedModuleIds.value)
                _installedModuleIds.value = refreshedIds
                refreshNucleiTemplateCategoriesLocked(refreshedIds)
                refreshLogsAndStorageSnapshotLocked()
                _operationMessages.tryEmit(
                    RuntimeOperationEvent(
                        type = RuntimeOperationEventType.MODULE_UNINSTALL_FAILED,
                        moduleName = manifest.name,
                        detail = e.message ?: e::class.java.simpleName,
                    )
                )
            } finally {
                clearModuleBusy(manifest.id)
            }
        }
    }

    private fun loadManifestsById(): Map<String, ToolManifest> {
        cachedManifestsById?.let { return it }
        val loaded = runCatching {
            catalogRepository.loadAllManifests().associateBy(ToolManifest::id)
        }.getOrDefault(emptyMap())
        if (loaded.isNotEmpty()) {
            cachedManifestsById = loaded
        }
        return loaded
    }

    private fun refreshNucleiTemplateCategoriesLocked(installedIds: Set<String>) {
        _nucleiTemplateCategories.value = if (NUCLEI_TEMPLATES_MODULE_ID in installedIds) {
            runCatching { NucleiTemplateCatalog.discoverInstalledCategories(rootfsDir) }
                .getOrDefault(emptyList())
        } else {
            emptyList()
        }
    }

    private fun refreshLogsAndStorageSnapshotLocked() {
        val startGen = logsAndStorageCoordinator.markDirty()
        val installed = runCatching { installedModulesStore.getAll().values.toList() }.getOrDefault(emptyList())
        val manifestsById = loadManifestsById()
        val logsResult = runCatching { outputArchiver.listArchiveDetails() }
        val storageResult = runCatching {
            StorageUsageCalculator.calculateBreakdown(
                rootfsDir = rootfsDir,
                logsDir = logsDir,
                installedModules = installed,
                manifestsById = manifestsById,
            )
        }
        _savedLogs.value = logsResult.getOrDefault(_savedLogs.value)
        _storageBreakdown.value = storageResult.getOrDefault(_storageBreakdown.value)
        if (logsResult.isSuccess && storageResult.isSuccess) {
            logsAndStorageCoordinator.markFreshFromExternalLoad(startGen)
        }
    }

    private fun markModuleBusy(moduleId: String): Boolean = synchronized(busyLock) {
        val current = _busyModuleIds.value
        if (moduleId in current) return false
        _busyModuleIds.value = current + moduleId
        true
    }

    private fun clearModuleBusy(moduleId: String) {
        synchronized(busyLock) {
            _busyModuleIds.value = _busyModuleIds.value - moduleId
        }
    }

    companion object {
        private const val NUCLEI_TEMPLATES_MODULE_ID = "nuclei-templates"

        /**
         * Auto-downgrades stale persisted [ExecutionMode.ROOT] back to [ExecutionMode.PROOT]
         * when no `su` binary is present on the device. Returns true if downgraded.
         */
        fun enforceRootAvailability(
            settingsRepository: SettingsRepository,
            suBinaryPresent: Boolean,
        ): Boolean {
            if (!suBinaryPresent && settingsRepository.settings.value.executionMode == ExecutionMode.ROOT) {
                settingsRepository.setExecutionMode(ExecutionMode.PROOT)
                return true
            }
            return false
        }

        /**
         * Observes changes to [ExecutionMode] relative to the mode captured synchronously at
         * registration time and invokes [onModeChanged] so active root/proot terminal sessions
         * are torn down immediately even if a mode switch occurs before coroutine subscription.
         */
        fun observeExecutionModeChanges(
            scope: CoroutineScope,
            settingsRepository: SettingsRepository,
            onModeChanged: suspend (ExecutionMode) -> Unit,
        ): Job {
            var previousMode = settingsRepository.settings.value.executionMode
            return scope.launch {
                settingsRepository.settings
                    .map { it.executionMode }
                    .distinctUntilChanged()
                    .collect { mode ->
                        if (mode != previousMode) {
                            previousMode = mode
                            onModeChanged(mode)
                        }
                    }
            }
        }
    }
}

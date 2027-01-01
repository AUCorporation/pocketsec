package com.aucorp.pocketsec.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.systemBars
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Build
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.material.icons.outlined.ShoppingCart
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarDuration
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.SnackbarResult
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.saveable.rememberSaveableStateHolder
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalResources
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.aucorp.pocketsec.AppContainer
import com.aucorp.pocketsec.R
import com.aucorp.pocketsec.RuntimeOperationEventType
import com.aucorp.pocketsec.core.ExecutionMode
import com.aucorp.pocketsec.domain.ModuleCategory
import com.aucorp.pocketsec.domain.model.CatalogIndexEntry
import com.aucorp.pocketsec.domain.model.InteractiveQuickCommand
import com.aucorp.pocketsec.domain.model.ResourceImpact
import com.aucorp.pocketsec.domain.model.ToolManifest
import com.aucorp.pocketsec.ui.components.RootEnableConfirmDialog
import com.aucorp.pocketsec.ui.navigation.PocketSecTab
import com.aucorp.pocketsec.ui.navigation.TabNavigationPolicy
import com.aucorp.pocketsec.ui.screens.detail.HandoffResolution
import com.aucorp.pocketsec.ui.screens.detail.ToolDetailRetainedState
import com.aucorp.pocketsec.ui.screens.detail.ToolDetailScreen
import com.aucorp.pocketsec.ui.screens.detail.ToolFormValuesSaver
import com.aucorp.pocketsec.ui.screens.detail.ToolHandoffRequest
import com.aucorp.pocketsec.ui.screens.detail.VisualExplorerUiPolicy
import com.aucorp.pocketsec.ui.screens.mytools.MyToolsScreen
import com.aucorp.pocketsec.ui.screens.store.StoreFilter
import com.aucorp.pocketsec.ui.screens.store.StoreModuleItem
import com.aucorp.pocketsec.ui.screens.store.StoreScreen
import com.aucorp.pocketsec.ui.screens.system.LogsAndSystemScreen
import com.aucorp.pocketsec.ui.screens.terminal.InteractiveToolSessionScreen
import com.aucorp.pocketsec.ui.screens.terminal.TerminalScreen
import com.aucorp.pocketsec.ui.theme.PocketSecTheme
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Root composable wiring persisted settings, app-scoped runtime operations, rotation-safe
 * navigation state, Store/My Tools screens, and the 3-tab Tool Detail view.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun PocketSecAppRoot(container: AppContainer) {
    val resources = LocalResources.current
    val settings by container.settingsRepository.settings.collectAsStateWithLifecycle()
    val bootstrapState by container.bootstrapState.collectAsStateWithLifecycle()
    val isRootfsReady by container.isRootfsReady.collectAsStateWithLifecycle()
    val installedModuleIds by container.installedModuleIds.collectAsStateWithLifecycle()
    val busyModuleOperations by container.busyModuleOperations.collectAsStateWithLifecycle()
    val savedLogs by container.savedLogs.collectAsStateWithLifecycle()
    val storageBreakdown by container.storageBreakdown.collectAsStateWithLifecycle()
    val isRefreshingLogsAndStorage by container.isRefreshingLogsAndStorage.collectAsStateWithLifecycle()
    val runtimeMaintenanceProgress by container.runtimeMaintenanceProgress.collectAsStateWithLifecycle()
    val nucleiTemplateCategories by container.nucleiTemplateCategories.collectAsStateWithLifecycle()

    val scope = rememberCoroutineScope()
    val snackbarHostState = remember { SnackbarHostState() }

    val saveableStateHolder = rememberSaveableStateHolder()
    val myToolsListState = rememberLazyListState()
    val storeListState = rememberLazyListState()
    val storeCategoryScrollState = rememberScrollState()
    val terminalListState = rememberLazyListState()
    val logsAndSystemListState = rememberLazyListState()

    var selectedTabName by rememberSaveable { mutableStateOf(PocketSecTab.MY_TOOLS.name) }
    val selectedTab = remember(selectedTabName) {
        TabNavigationPolicy.resolveTab(selectedTabName)
    }
    var openedToolId by rememberSaveable { mutableStateOf<String?>(null) }
    var activeInteractiveToolName by rememberSaveable { mutableStateOf<String?>(null) }
    var activeInteractiveToolId by rememberSaveable { mutableStateOf<String?>(null) }
    var pendingHandoff by remember { mutableStateOf<ToolHandoffRequest?>(null) }
    var nextHandoffToken by remember { mutableStateOf(1L) }
    var selectedCategoryName by rememberSaveable { mutableStateOf<String?>(null) }
    val selectedCategory = remember(selectedCategoryName) {
        selectedCategoryName?.let { name -> ModuleCategory.entries.firstOrNull { it.name == name } }
    }
    var searchQuery by rememberSaveable { mutableStateOf("") }
    var showRootConfirmDialog by remember { mutableStateOf(false) }

    var catalogEntries by remember { mutableStateOf<List<CatalogModuleMeta>>(emptyList()) }
    val catalogNames = remember(catalogEntries) {
        catalogEntries.associate { it.entry.id to it.entry.name }
    }

    val catalogItems = remember(catalogEntries, installedModuleIds) {
        catalogEntries.map { meta ->
            StoreModuleItem(
                entry = meta.entry,
                isInstalled = meta.entry.id in installedModuleIds,
                hasHighImpactFlag = meta.hasHighImpactFlag,
                isInteractiveCapable = meta.isInteractiveCapable,
            )
        }
    }
    val installedToolsItems = remember(catalogItems) {
        StoreFilter.filter(
            items = catalogItems,
            selectedCategory = null,
            installedOnly = true,
            excludeResources = true,
        )
    }
    val filteredStoreItems = remember(catalogItems, selectedCategory, searchQuery) {
        StoreFilter.filter(
            items = catalogItems,
            selectedCategory = selectedCategory,
            installedOnly = false,
            query = searchQuery,
        )
    }

    // Load static catalog index on IO once at start.
    LaunchedEffect(Unit) {
        container.refreshRuntimeStateIfNeeded()
        val loaded = try {
            withContext(Dispatchers.IO) {
                val index = container.catalogRepository.loadIndex()
                index.modules.map { entry ->
                    var hasHighImpact = false
                    var isInteractiveCapable = false
                    try {
                        val manifest = container.catalogRepository.loadManifest(entry.id)
                        hasHighImpact = when (manifest.resourceImpact) {
                            ResourceImpact.HIGH -> true
                            ResourceImpact.NORMAL -> false
                            null -> manifest.parameters.any { it.resourceImpact == ResourceImpact.HIGH }
                        }
                        isInteractiveCapable = manifest.isInteractiveCapable
                    } catch (ce: CancellationException) {
                        throw ce
                    } catch (_: Exception) {
                        // Fall back to default badge flags if a manifest fails to load.
                    }
                    CatalogModuleMeta(
                        entry = entry,
                        hasHighImpactFlag = hasHighImpact,
                        isInteractiveCapable = isInteractiveCapable,
                    )
                }
            }
        } catch (ce: CancellationException) {
            throw ce
        } catch (e: Exception) {
            snackbarHostState.showSnackbar(
                resources.getString(
                    R.string.store_operation_failed,
                    e.message ?: e::class.java.simpleName,
                )
            )
            emptyList()
        }
        catalogEntries = loaded
    }

    // Refresh logs and storage breakdown lazily when navigating to Logs & System.
    LaunchedEffect(selectedTab) {
        if (TabNavigationPolicy.shouldCheckLogsAndStorageCache(selectedTab)) {
            container.refreshLogsAndStorageIfNeeded(force = false)
        }
    }

    // Surface app-scoped runtime operation outcomes as localized Snackbars.
    LaunchedEffect(container) {
        container.operationMessages.collect { event ->
            val message = when (event.type) {
                RuntimeOperationEventType.BOOTSTRAP_READY ->
                    resources.getString(R.string.op_bootstrap_ready)
                RuntimeOperationEventType.BOOTSTRAP_FAILED ->
                    resources.getString(R.string.op_bootstrap_failed, event.detail.orEmpty())
                RuntimeOperationEventType.REINSTALL_MODULES_COMPLETED ->
                    resources.getString(R.string.op_reinstall_modules_completed, event.detail.orEmpty())
                RuntimeOperationEventType.REINSTALL_MODULES_PARTIAL_FAILURE ->
                    resources.getString(
                        R.string.op_reinstall_modules_partial_failure,
                        event.detail.orEmpty(),
                        event.moduleName.orEmpty(),
                    )
                RuntimeOperationEventType.MODULE_INSTALLED ->
                    resources.getString(R.string.op_module_installed, event.moduleName.orEmpty())
                RuntimeOperationEventType.MODULE_UNINSTALLED ->
                    resources.getString(R.string.op_module_uninstalled, event.moduleName.orEmpty())
                RuntimeOperationEventType.MODULE_INSTALL_FAILED ->
                    resources.getString(
                        R.string.op_module_install_failed,
                        event.moduleName.orEmpty(),
                        event.detail.orEmpty(),
                    )
                RuntimeOperationEventType.MODULE_UNINSTALL_FAILED ->
                    resources.getString(
                        R.string.op_module_uninstall_failed,
                        event.moduleName.orEmpty(),
                        event.detail.orEmpty(),
                    )
                RuntimeOperationEventType.ROOT_DOWNGRADED_TO_PROOT ->
                    resources.getString(R.string.op_root_downgraded)
                RuntimeOperationEventType.ALPINE_RESET_DONE ->
                    resources.getString(R.string.op_alpine_reset_done)
                RuntimeOperationEventType.ALPINE_RESET_FAILED ->
                    resources.getString(R.string.op_alpine_reset_failed, event.detail.orEmpty())
                RuntimeOperationEventType.LOG_DELETED ->
                    resources.getString(R.string.op_log_deleted, event.detail.orEmpty())
                RuntimeOperationEventType.LOGS_CLEARED ->
                    resources.getString(R.string.op_logs_cleared, event.detail.orEmpty())
            }
            snackbarHostState.showSnackbar(message)
        }
    }

    fun showRootRequiredSnackbar() {
        scope.launch {
            val actionLabel = if (container.deviceProfile.suBinaryPresent) {
                resources.getString(R.string.action_enable)
            } else {
                null
            }
            val result = snackbarHostState.showSnackbar(
                message = resources.getString(R.string.form_root_required_snackbar),
                actionLabel = actionLabel,
                duration = SnackbarDuration.Short,
            )
            if (result == SnackbarResult.ActionPerformed && container.deviceProfile.suBinaryPresent) {
                // Always require explicit user confirmation dialog before enabling ROOT mode.
                showRootConfirmDialog = true
            }
        }
    }

    fun installModule(moduleId: String) {
        scope.launch {
            try {
                val manifest = withContext(Dispatchers.IO) {
                    container.catalogRepository.loadManifest(moduleId)
                }
                container.installModule(manifest)
            } catch (ce: CancellationException) {
                throw ce
            } catch (e: Exception) {
                snackbarHostState.showSnackbar(
                    resources.getString(
                        R.string.store_operation_failed,
                        e.message ?: e::class.java.simpleName,
                    )
                )
            }
        }
    }

    fun uninstallModule(moduleId: String) {
        scope.launch {
            try {
                val manifest = withContext(Dispatchers.IO) {
                    container.catalogRepository.loadManifest(moduleId)
                }
                container.uninstallModule(manifest)
            } catch (ce: CancellationException) {
                throw ce
            } catch (e: Exception) {
                snackbarHostState.showSnackbar(
                    resources.getString(
                        R.string.store_operation_failed,
                        e.message ?: e::class.java.simpleName,
                    )
                )
            }
        }
    }

    PocketSecTheme(
        themeMode = settings.themeMode,
        amoledDark = settings.amoledPureBlack,
    ) {
        if (showRootConfirmDialog) {
            RootEnableConfirmDialog(
                suDetected = container.deviceProfile.suBinaryPresent,
                onConfirm = {
                    showRootConfirmDialog = false
                    if (container.deviceProfile.suBinaryPresent) {
                        container.settingsRepository.setExecutionMode(ExecutionMode.ROOT)
                    }
                },
                onDismiss = { showRootConfirmDialog = false },
            )
        }

        val currentInteractiveToolName = activeInteractiveToolName
        val currentInteractiveToolId = activeInteractiveToolId
        val currentToolId = openedToolId

        // Hoist ToolDetail loading and state above the interactive terminal branch so
        // Open Terminal -> Terminate & Exit / Detach preserves form and Explorer state.
        var loadedDetail by remember(currentToolId) {
            mutableStateOf<Pair<ToolManifest, String>?>(null)
        }
        var loadError by remember(currentToolId) { mutableStateOf<String?>(null) }
        val retainedDetailState = remember(currentToolId) {
            if (currentToolId != null) ToolDetailRetainedState(currentToolId) else null
        }
        var savedFormValues by rememberSaveable(currentToolId, stateSaver = ToolFormValuesSaver) {
            mutableStateOf(emptyMap<String, Any>())
        }

        LaunchedEffect(currentToolId) {
            if (currentToolId == null) return@LaunchedEffect
            if (loadedDetail?.first?.id == currentToolId) return@LaunchedEffect
            loadError = null
            try {
                loadedDetail = withContext(Dispatchers.IO) {
                    val manifest = container.catalogRepository.loadManifest(currentToolId)
                    val guide = container.catalogRepository.loadGuide(manifest.guidePath)
                    manifest to guide
                }
            } catch (ce: CancellationException) {
                throw ce
            } catch (e: Exception) {
                loadError = e.message ?: currentToolId
            }
        }

        if (currentInteractiveToolName != null) {
            var activeQuickCommands by remember(currentInteractiveToolId) {
                mutableStateOf<List<InteractiveQuickCommand>>(emptyList())
            }
            LaunchedEffect(currentInteractiveToolId) {
                activeQuickCommands = if (currentInteractiveToolId != null) {
                    try {
                        withContext(Dispatchers.IO) {
                            container.catalogRepository.loadManifest(currentInteractiveToolId)
                                .interactiveQuickCommands
                        }
                    } catch (ce: CancellationException) {
                        throw ce
                    } catch (_: Exception) {
                        emptyList()
                    }
                } else {
                    emptyList()
                }
            }
            InteractiveToolSessionScreen(
                toolName = currentInteractiveToolName,
                sessionManager = container.interactiveToolSessionManager,
                snackbarHostState = snackbarHostState,
                onLogSaved = { container.notifyLogsAndStorageChanged() },
                onExit = {
                    activeInteractiveToolName = null
                    activeInteractiveToolId = null
                },
                quickCommands = activeQuickCommands,
            )
        } else if (currentToolId != null) {
            val detail = loadedDetail
            when {
                detail != null -> {
                    ToolDetailScreen(
                        manifest = detail.first,
                        guideMarkdown = detail.second,
                        executionMode = settings.executionMode,
                        isLowRamDevice = container.deviceProfile.isLowRamDevice,
                        isRootfsReady = isRootfsReady,
                        rootfsDir = container.rootfsDir,
                        executionBackend = container.activeBackend(),
                        outputArchiver = container.outputArchiver,
                        workspaceFileRepository = container.workspaceFileRepository,
                        snackbarHostState = snackbarHostState,
                        onLockedRootRowClick = { _ -> showRootRequiredSnackbar() },
                        onLogSaved = { container.notifyLogsAndStorageChanged() },
                        onBack = {
                            pendingHandoff = null
                            openedToolId = null
                        },
                        interactiveSessionManager = container.interactiveToolSessionManager,
                        onOpenInteractiveTerminal = { manifest ->
                            activeInteractiveToolId = manifest.id
                            activeInteractiveToolName = manifest.name
                        },
                        retainedState = retainedDetailState,
                        savedFormValues = savedFormValues,
                        onSavedFormValuesChange = { savedFormValues = it },
                        pendingHandoff = pendingHandoff,
                        onHandoffConsumed = { token ->
                            if (pendingHandoff?.token == token) {
                                pendingHandoff = null
                            }
                        },
                        isInstalled = detail.first.id in installedModuleIds,
                        busyOperation = busyModuleOperations[detail.first.id],
                        installProgressFlow = container.installProgressByModule,
                        isModuleInstalledCheck = { id ->
                            id in installedModuleIds && container.isModuleInstalled(id)
                        },
                        onGoToStore = {
                            pendingHandoff = null
                            openedToolId = null
                            selectedTabName = PocketSecTab.STORE.name
                        },
                        nucleiTemplateCategories = nucleiTemplateCategories,
                        onInstallNucleiTemplates = {
                            pendingHandoff = null
                            openedToolId = null
                            selectedCategoryName = null
                            searchQuery = "nuclei-templates"
                            selectedTabName = PocketSecTab.STORE.name
                        },
                        onPortHandoff = { target ->
                            when (val resolution = VisualExplorerUiPolicy.resolveHandoffTarget(
                                target = target,
                                installedModuleIds = installedModuleIds,
                                catalogNames = catalogNames,
                            )) {
                                is HandoffResolution.OpenTool -> {
                                    pendingHandoff = ToolHandoffRequest(
                                        token = nextHandoffToken++,
                                        toolId = resolution.toolId,
                                        prefillValues = resolution.prefillValues,
                                    )
                                    openedToolId = resolution.toolId
                                }
                                is HandoffResolution.NotInstalled -> {
                                    scope.launch {
                                        val result = snackbarHostState.showSnackbar(
                                            message = resources.getString(
                                                R.string.explorer_handoff_not_installed,
                                                resolution.displayName,
                                            ),
                                            actionLabel = resources.getString(R.string.tab_store),
                                            duration = SnackbarDuration.Short,
                                        )
                                        if (result == SnackbarResult.ActionPerformed) {
                                            pendingHandoff = null
                                            openedToolId = null
                                            selectedTabName = PocketSecTab.STORE.name
                                        }
                                    }
                                }
                            }
                        },
                    )
                }
                loadError != null -> {
                    Scaffold(snackbarHost = { SnackbarHost(snackbarHostState) }) { padding ->
                        Column(
                            modifier = Modifier
                                .fillMaxSize()
                                .padding(padding)
                                .padding(24.dp),
                            verticalArrangement = Arrangement.Center,
                            horizontalAlignment = Alignment.CenterHorizontally,
                        ) {
                            Text(
                                text = stringResource(R.string.detail_load_error, loadError.orEmpty()),
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.error,
                            )
                        }
                    }
                }
                else -> {
                    Scaffold(snackbarHost = { SnackbarHost(snackbarHostState) }) { padding ->
                        Box(
                            modifier = Modifier
                                .fillMaxSize()
                                .padding(padding),
                            contentAlignment = Alignment.Center,
                        ) {
                            CircularProgressIndicator()
                        }
                    }
                }
            }
        } else {
            Scaffold(
                modifier = Modifier.fillMaxSize(),
                contentWindowInsets = WindowInsets.systemBars,
                snackbarHost = { SnackbarHost(hostState = snackbarHostState) },
                topBar = {
                    TopAppBar(
                        title = {
                            Text(text = stringResource(selectedTab.labelRes))
                        },
                    )
                },
                bottomBar = {
                    NavigationBar {
                        PocketSecTab.entries.forEach { tab ->
                            val label = stringResource(tab.labelRes)
                            NavigationBarItem(
                                selected = selectedTab == tab,
                                onClick = {
                                    if (TabNavigationPolicy.shouldSwitchTab(selectedTab, tab)) {
                                        selectedTabName = tab.name
                                    }
                                },
                                icon = {
                                    when (tab) {
                                        PocketSecTab.MY_TOOLS -> Icon(
                                            imageVector = Icons.Outlined.Build,
                                            contentDescription = label,
                                        )
                                        PocketSecTab.STORE -> Icon(
                                            imageVector = Icons.Outlined.ShoppingCart,
                                            contentDescription = label,
                                        )
                                        PocketSecTab.TERMINAL -> Icon(
                                            painter = painterResource(R.drawable.ic_terminal),
                                            contentDescription = label,
                                        )
                                        PocketSecTab.LOGS_AND_SYSTEM -> Icon(
                                            imageVector = Icons.Outlined.Settings,
                                            contentDescription = label,
                                        )
                                    }
                                },
                                label = { Text(text = label) },
                            )
                        }
                    }
                },
            ) { innerPadding ->
                Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(innerPadding)
                        .consumeWindowInsets(innerPadding),
                ) {
                    saveableStateHolder.SaveableStateProvider(selectedTab.name) {
                        when (selectedTab) {
                            PocketSecTab.MY_TOOLS -> MyToolsScreen(
                                items = catalogItems,
                                rootModeEnabled = settings.executionMode == ExecutionMode.ROOT,
                                onOpenTool = { openedToolId = it },
                                onBrowseStore = { selectedTabName = PocketSecTab.STORE.name },
                                listState = myToolsListState,
                                preFilteredItems = installedToolsItems,
                            )
                            PocketSecTab.STORE -> StoreScreen(
                                items = catalogItems,
                                selectedCategory = selectedCategory,
                                searchQuery = searchQuery,
                                isRootfsReady = isRootfsReady,
                                bootstrapState = bootstrapState,
                                busyModuleOperations = busyModuleOperations,
                                installProgressFlow = container.installProgressByModule,
                                rootModeEnabled = settings.executionMode == ExecutionMode.ROOT,
                                onSelectCategory = { selectedCategoryName = it?.name },
                                onSearchQueryChange = { searchQuery = it },
                                onInstallAlpine = { container.startAlpineBootstrap(forceReinstall = false) },
                                onInstallModule = { installModule(it) },
                                onUninstallModule = { uninstallModule(it) },
                                onOpenTool = { openedToolId = it },
                                listState = storeListState,
                                categoryScrollState = storeCategoryScrollState,
                                preFilteredItems = filteredStoreItems,
                            )
                            PocketSecTab.TERMINAL -> TerminalScreen(
                                terminalSessionManager = container.terminalSessionManager,
                                isRootfsReady = isRootfsReady,
                                snackbarHostState = snackbarHostState,
                                onInstallAlpine = { container.startAlpineBootstrap(forceReinstall = false) },
                                onOpenLogsAndSystem = { selectedTabName = PocketSecTab.LOGS_AND_SYSTEM.name },
                                listState = terminalListState,
                            )
                            PocketSecTab.LOGS_AND_SYSTEM -> LogsAndSystemScreen(
                                settings = settings,
                                deviceProfile = container.deviceProfile,
                                isRootfsReady = isRootfsReady,
                                bootstrapState = bootstrapState,
                                storageBreakdown = storageBreakdown,
                                savedLogs = savedLogs,
                                outputArchiver = container.outputArchiver,
                                catalogRepository = container.catalogRepository,
                                snackbarHostState = snackbarHostState,
                                onThemeModeChanged = { container.settingsRepository.setThemeMode(it) },
                                onAmoledChanged = { container.settingsRepository.setAmoledPureBlack(it) },
                                onExecutionModeChanged = { container.settingsRepository.setExecutionMode(it) },
                                onBootstrapAlpine = { force, reinstallModules ->
                                    container.startAlpineBootstrap(
                                        forceReinstall = force,
                                        reinstallInstalledModules = reinstallModules,
                                    )
                                },
                                onResetAlpine = { container.resetAlpineEnvironment() },
                                onDeleteLog = { fileName -> container.deleteSavedLog(fileName) },
                                onClearAllLogs = { container.clearAllSavedLogs() },
                                runtimeMaintenanceProgress = runtimeMaintenanceProgress,
                                listState = logsAndSystemListState,
                                isRefreshingLogsAndStorage = isRefreshingLogsAndStorage,
                                onRefreshLogsAndStorage = { container.refreshLogsAndStorageIfNeeded(force = true) },
                            )
                        }
                    }
                }
            }
        }
    }
}

private data class CatalogModuleMeta(
    val entry: CatalogIndexEntry,
    val hasHighImpactFlag: Boolean,
    val isInteractiveCapable: Boolean,
)

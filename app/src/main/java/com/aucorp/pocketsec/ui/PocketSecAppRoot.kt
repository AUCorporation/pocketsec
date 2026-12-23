package com.aucorp.pocketsec.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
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
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.aucorp.pocketsec.AppContainer
import com.aucorp.pocketsec.R
import com.aucorp.pocketsec.core.ExecutionMode
import com.aucorp.pocketsec.core.bootstrap.AlpineReleaseCatalog
import com.aucorp.pocketsec.core.bootstrap.BootstrapState
import com.aucorp.pocketsec.domain.ModuleCategory
import com.aucorp.pocketsec.domain.model.ResourceImpact
import com.aucorp.pocketsec.domain.model.ToolManifest
import com.aucorp.pocketsec.ui.components.RootEnableConfirmDialog
import com.aucorp.pocketsec.ui.navigation.PocketSecTab
import com.aucorp.pocketsec.ui.screens.detail.ToolDetailScreen
import com.aucorp.pocketsec.ui.screens.mytools.MyToolsScreen
import com.aucorp.pocketsec.ui.screens.store.StoreModuleItem
import com.aucorp.pocketsec.ui.screens.store.StoreScreen
import com.aucorp.pocketsec.ui.screens.system.LogsAndSystemScreen
import com.aucorp.pocketsec.ui.screens.terminal.TerminalPlaceholderScreen
import com.aucorp.pocketsec.ui.theme.PocketSecTheme
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Root composable wiring settings, navigation bar, Store/My Tools state, Alpine bootstrap,
 * module package operations, and the 3-tab Tool Detail view.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun PocketSecAppRoot(container: AppContainer) {
    val settings by container.settingsRepository.settings.collectAsStateWithLifecycle()
    val scope = rememberCoroutineScope()
    val snackbarHostState = remember { SnackbarHostState() }

    var selectedTab by remember { mutableStateOf(PocketSecTab.MY_TOOLS) }
    var openedToolId by remember { mutableStateOf<String?>(null) }
    var selectedCategory by remember { mutableStateOf<ModuleCategory?>(null) }
    var searchQuery by remember { mutableStateOf("") }
    var showRootConfirmDialog by remember { mutableStateOf(false) }

    var catalogItems by remember { mutableStateOf<List<StoreModuleItem>>(emptyList()) }
    var busyModuleIds by remember { mutableStateOf<Set<String>>(emptySet()) }
    var isRootfsReady by remember { mutableStateOf(false) }
    var bootstrapState by remember { mutableStateOf<BootstrapState>(BootstrapState.Idle) }
    var savedLogsCount by remember { mutableIntStateOf(0) }

    suspend fun refreshWorkspaceState() {
        val loaded = withContext(Dispatchers.IO) {
            val rootfsReady = container.alpineBootstrapManager.isBootstrapped()
            val installedIds = container.modulePackageManager.listInstalled().keys
            val logsCount = container.outputArchiver.listArchivedLogs().size
            val index = container.catalogRepository.loadIndex()
            val items = index.modules.map { entry ->
                val hasHighImpact = runCatching {
                    container.catalogRepository.loadManifest(entry.id)
                        .parameters
                        .any { it.resourceImpact == ResourceImpact.HIGH }
                }.getOrDefault(false)
                StoreModuleItem(
                    entry = entry,
                    isInstalled = entry.id in installedIds,
                    hasHighImpactFlag = hasHighImpact,
                )
            }
            Triple(rootfsReady, logsCount, items)
        }
        isRootfsReady = loaded.first
        savedLogsCount = loaded.second
        catalogItems = loaded.third
        if (isRootfsReady && bootstrapState is BootstrapState.Idle) {
            val abi = container.deviceProfile.preferredAbi ?: AlpineReleaseCatalog.ARM64_V8A.androidAbi
            bootstrapState = BootstrapState.Ready(
                rootfsDir = container.rootfsDir,
                version = AlpineReleaseCatalog.forAbi(abi)?.version ?: "alpine",
                abi = abi,
            )
        }
    }

    LaunchedEffect(Unit) {
        refreshWorkspaceState()
    }

    val rootRequiredMsg = stringResource(R.string.form_root_required_snackbar)
    val enableLabel = stringResource(R.string.action_enable)

    fun showRootRequiredSnackbar() {
        scope.launch {
            val actionLabel = if (container.deviceProfile.suBinaryPresent) enableLabel else null
            val result = snackbarHostState.showSnackbar(
                message = rootRequiredMsg,
                actionLabel = actionLabel,
                duration = SnackbarDuration.Short,
            )
            if (result == SnackbarResult.ActionPerformed && container.deviceProfile.suBinaryPresent) {
                // Always require explicit user confirmation dialog before enabling ROOT mode.
                showRootConfirmDialog = true
            }
        }
    }

    fun startAlpineBootstrap(forceReinstall: Boolean) {
        val abi = container.deviceProfile.preferredAbi ?: AlpineReleaseCatalog.ARM64_V8A.androidAbi
        scope.launch {
            container.alpineBootstrapManager
                .bootstrap(androidAbi = abi, forceReinstall = forceReinstall)
                .collect { state ->
                    bootstrapState = state
                    if (state is BootstrapState.Ready) {
                        isRootfsReady = true
                        refreshWorkspaceState()
                    }
                    if (state is BootstrapState.Failed) {
                        snackbarHostState.showSnackbar(state.message)
                    }
                }
        }
    }

    fun installModule(moduleId: String) {
        scope.launch {
            busyModuleIds = busyModuleIds + moduleId
            try {
                withContext(Dispatchers.IO) {
                    val manifest = container.catalogRepository.loadManifest(moduleId)
                    container.modulePackageManager.install(manifest, settings.executionMode)
                }
                refreshWorkspaceState()
            } catch (throwable: Throwable) {
                snackbarHostState.showSnackbar(
                    throwable.message ?: "Failed to install module."
                )
            } finally {
                busyModuleIds = busyModuleIds - moduleId
            }
        }
    }

    fun uninstallModule(moduleId: String) {
        scope.launch {
            busyModuleIds = busyModuleIds + moduleId
            try {
                withContext(Dispatchers.IO) {
                    val manifest = container.catalogRepository.loadManifest(moduleId)
                    container.modulePackageManager.uninstall(manifest, settings.executionMode)
                }
                refreshWorkspaceState()
            } catch (throwable: Throwable) {
                snackbarHostState.showSnackbar(
                    throwable.message ?: "Failed to uninstall module."
                )
            } finally {
                busyModuleIds = busyModuleIds - moduleId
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
                    container.settingsRepository.setExecutionMode(ExecutionMode.ROOT)
                },
                onDismiss = { showRootConfirmDialog = false },
            )
        }

        val currentToolId = openedToolId
        if (currentToolId != null) {
            var loadedDetail by remember(currentToolId) {
                mutableStateOf<Pair<ToolManifest, String>?>(null)
            }
            var loadError by remember(currentToolId) { mutableStateOf<String?>(null) }

            LaunchedEffect(currentToolId) {
                loadError = null
                val result = runCatching {
                    withContext(Dispatchers.IO) {
                        val manifest = container.catalogRepository.loadManifest(currentToolId)
                        val guide = container.catalogRepository.loadGuide(manifest.guidePath)
                        manifest to guide
                    }
                }
                result.onSuccess { loadedDetail = it }
                result.onFailure { loadError = it.message ?: currentToolId }
            }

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
                        snackbarHostState = snackbarHostState,
                        onLockedRootRowClick = { _ -> showRootRequiredSnackbar() },
                        onLogSaved = {
                            scope.launch {
                                savedLogsCount = withContext(Dispatchers.IO) {
                                    container.outputArchiver.listArchivedLogs().size
                                }
                            }
                        },
                        onBack = { openedToolId = null },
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
                                onClick = { selectedTab = tab },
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
                        .padding(innerPadding),
                ) {
                    when (selectedTab) {
                        PocketSecTab.MY_TOOLS -> MyToolsScreen(
                            items = catalogItems,
                            rootModeEnabled = settings.executionMode == ExecutionMode.ROOT,
                            onOpenTool = { openedToolId = it },
                            onBrowseStore = { selectedTab = PocketSecTab.STORE },
                        )
                        PocketSecTab.STORE -> StoreScreen(
                            items = catalogItems,
                            selectedCategory = selectedCategory,
                            searchQuery = searchQuery,
                            isRootfsReady = isRootfsReady,
                            bootstrapState = bootstrapState,
                            busyModuleIds = busyModuleIds,
                            rootModeEnabled = settings.executionMode == ExecutionMode.ROOT,
                            onSelectCategory = { selectedCategory = it },
                            onSearchQueryChange = { searchQuery = it },
                            onInstallAlpine = { startAlpineBootstrap(forceReinstall = false) },
                            onInstallModule = { installModule(it) },
                            onUninstallModule = { uninstallModule(it) },
                            onOpenTool = { openedToolId = it },
                        )
                        PocketSecTab.TERMINAL -> TerminalPlaceholderScreen(
                            isRootfsReady = isRootfsReady,
                            executionMode = settings.executionMode,
                        )
                        PocketSecTab.LOGS_AND_SYSTEM -> LogsAndSystemScreen(
                            settings = settings,
                            deviceProfile = container.deviceProfile,
                            isRootfsReady = isRootfsReady,
                            bootstrapState = bootstrapState,
                            savedLogsCount = savedLogsCount,
                            onThemeModeChanged = { container.settingsRepository.setThemeMode(it) },
                            onAmoledChanged = { container.settingsRepository.setAmoledPureBlack(it) },
                            onExecutionModeChanged = { container.settingsRepository.setExecutionMode(it) },
                            onBootstrapAlpine = { force -> startAlpineBootstrap(force) },
                        )
                    }
                }
            }
        }
    }
}

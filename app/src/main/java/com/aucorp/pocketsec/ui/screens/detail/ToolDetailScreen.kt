package com.aucorp.pocketsec.ui.screens.detail

import android.content.ActivityNotFoundException
import android.content.ClipData
import android.os.SystemClock
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBars
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.systemBars
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.material.icons.outlined.PlayArrow
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ListItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedCard
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.PrimaryTabRow
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Tab
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.ClipEntry
import androidx.compose.ui.platform.LocalClipboard
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalResources
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.aucorp.pocketsec.R
import com.aucorp.pocketsec.core.ExecutionConfig
import com.aucorp.pocketsec.core.ExecutionMode
import com.aucorp.pocketsec.core.execution.ExecutionBackend
import com.aucorp.pocketsec.core.execution.ExecutionEvent
import com.aucorp.pocketsec.core.execution.InteractiveSessionUiState
import com.aucorp.pocketsec.core.execution.InteractiveToolSessionManager
import com.aucorp.pocketsec.core.execution.LogArchiveFormat
import com.aucorp.pocketsec.core.execution.LogLine
import com.aucorp.pocketsec.core.execution.ModuleNotInstalledException
import com.aucorp.pocketsec.core.execution.OutputArchiver
import com.aucorp.pocketsec.core.execution.RingBufferLogStore
import com.aucorp.pocketsec.core.execution.StreamType
import com.aucorp.pocketsec.core.execution.TerminalReadiness
import com.aucorp.pocketsec.core.execution.ToolExecutionGuard
import com.aucorp.pocketsec.core.explorer.DbExplorerCaps
import com.aucorp.pocketsec.core.explorer.DbExplorerState
import com.aucorp.pocketsec.core.explorer.MariaDbActionBuilder
import com.aucorp.pocketsec.core.explorer.MariaDbBatchParser
import com.aucorp.pocketsec.core.explorer.MariaDbCredentialSidecar
import com.aucorp.pocketsec.core.explorer.MariaDbExplorerStep
import com.aucorp.pocketsec.core.explorer.NmapScanSummary
import com.aucorp.pocketsec.core.explorer.NmapXmlSidecar
import com.aucorp.pocketsec.core.explorer.NucleiJsonlParser
import com.aucorp.pocketsec.core.explorer.NucleiParseSummary
import com.aucorp.pocketsec.core.explorer.PgPassFileSidecar
import com.aucorp.pocketsec.core.explorer.PortHandoffTarget
import com.aucorp.pocketsec.core.explorer.PostgresActionBuilder
import com.aucorp.pocketsec.core.explorer.PostgresDelimitedParser
import com.aucorp.pocketsec.core.explorer.PostgresExplorerStep
import com.aucorp.pocketsec.core.explorer.Radare2ExplorerCommandBuilder
import com.aucorp.pocketsec.core.explorer.Radare2ExplorerState
import com.aucorp.pocketsec.core.explorer.Radare2ExplorerTab
import com.aucorp.pocketsec.core.explorer.Radare2FunctionEntry
import com.aucorp.pocketsec.core.explorer.Radare2JsonParser
import com.aucorp.pocketsec.core.explorer.RemoteFileEntry
import com.aucorp.pocketsec.core.explorer.RemoteFileExplorerCaps
import com.aucorp.pocketsec.core.explorer.RemoteFileExplorerState
import com.aucorp.pocketsec.core.explorer.RemoteUploadTooLargeException
import com.aucorp.pocketsec.core.explorer.SearchSploitExplorerParser
import com.aucorp.pocketsec.core.explorer.SearchSploitExplorerResult
import com.aucorp.pocketsec.core.explorer.SftpActionBuilder
import com.aucorp.pocketsec.core.explorer.SftpAskpassSidecar
import com.aucorp.pocketsec.core.explorer.SftpBatchFileSidecar
import com.aucorp.pocketsec.core.explorer.SftpDownloadSidecar
import com.aucorp.pocketsec.core.explorer.SftpListParser
import com.aucorp.pocketsec.core.explorer.SftpPathValidator
import com.aucorp.pocketsec.core.explorer.SmbAuthFileSidecar
import com.aucorp.pocketsec.core.explorer.SmbClientActionBuilder
import com.aucorp.pocketsec.core.explorer.SmbClientParser
import com.aucorp.pocketsec.core.explorer.SmbDownloadSidecar
import com.aucorp.pocketsec.core.explorer.SmbPathValidator
import com.aucorp.pocketsec.core.explorer.SqliteActionBuilder
import com.aucorp.pocketsec.core.explorer.SqliteExplorerStep
import com.aucorp.pocketsec.core.explorer.SqliteJsonParser
import com.aucorp.pocketsec.core.explorer.SqlmapGuidedActionBuilder
import com.aucorp.pocketsec.core.explorer.SqlmapGuidedExplorerParser
import com.aucorp.pocketsec.core.explorer.SqlmapGuidedStep
import com.aucorp.pocketsec.data.files.StagedRemoteUpload
import com.aucorp.pocketsec.data.files.WorkspaceFileRepository
import com.aucorp.pocketsec.domain.CommandBuildException
import com.aucorp.pocketsec.domain.InteractiveExecutionPolicy
import com.aucorp.pocketsec.domain.ModuleBusyOperation
import com.aucorp.pocketsec.domain.ModuleInstallProgress
import com.aucorp.pocketsec.domain.NucleiCommandPolicy
import com.aucorp.pocketsec.domain.NucleiRuntimeConfig
import com.aucorp.pocketsec.domain.NucleiTemplateCategory
import com.aucorp.pocketsec.domain.RedisClientPolicy
import com.aucorp.pocketsec.domain.SafeCommandBuilder
import com.aucorp.pocketsec.domain.model.ExplorerMode
import com.aucorp.pocketsec.domain.model.FilePickerMode
import com.aucorp.pocketsec.domain.model.ModuleType
import com.aucorp.pocketsec.domain.model.OutputTip
import com.aucorp.pocketsec.domain.model.OutputTipLevel
import com.aucorp.pocketsec.domain.model.ResourceImpact
import com.aucorp.pocketsec.domain.model.ToolExecutionMode
import com.aucorp.pocketsec.domain.model.ToolManifest
import com.aucorp.pocketsec.ui.components.BusyModuleProgressSlot
import com.aucorp.pocketsec.ui.components.EmptyInstallProgressFlow
import com.aucorp.pocketsec.ui.components.HighImpactBadge
import com.aucorp.pocketsec.ui.components.InteractiveBadge
import com.aucorp.pocketsec.ui.components.RootBadge
import com.aucorp.pocketsec.ui.form.CommandPreview
import com.aucorp.pocketsec.ui.form.DynamicManifestForm
import com.aucorp.pocketsec.ui.form.FormEffect
import com.aucorp.pocketsec.ui.form.ToolFormStateReducer
import com.aucorp.pocketsec.ui.markdown.LightweightMarkdownParser
import com.aucorp.pocketsec.ui.markdown.LightweightMarkdownView
import com.aucorp.pocketsec.ui.screens.terminal.InteractiveBackAction
import com.aucorp.pocketsec.ui.screens.terminal.InteractiveSessionUiPolicy
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.util.Locale
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

private const val LOG_FLUSH_INTERVAL_MS = 33L
private const val BURST_FLUSH_LINE_THRESHOLD = 64

/**
 * 3-tab Tool Detail screen hosting the dynamic form (`Run`), offline Markdown guide (`Quick Guide`),
 * and beginner-friendly token reference (`Output Tips`).
 */
@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun ToolDetailScreen(
    manifest: ToolManifest,
    guideMarkdown: String,
    executionMode: ExecutionMode,
    isLowRamDevice: Boolean,
    isRootfsReady: Boolean,
    rootfsDir: File,
    executionBackend: ExecutionBackend,
    outputArchiver: OutputArchiver,
    workspaceFileRepository: WorkspaceFileRepository,
    snackbarHostState: SnackbarHostState,
    onLockedRootRowClick: (String) -> Unit,
    onLogSaved: () -> Unit,
    onBack: () -> Unit,
    modifier: Modifier = Modifier,
    interactiveSessionManager: InteractiveToolSessionManager? = null,
    onOpenInteractiveTerminal: ((manifest: ToolManifest) -> Unit)? = null,
    pendingHandoff: ToolHandoffRequest? = null,
    onHandoffConsumed: (Long) -> Unit = {},
    onPortHandoff: (PortHandoffTarget) -> Unit = {},
    isInstalled: Boolean = true,
    isModuleInstalledCheck: (String) -> Boolean = { isInstalled },
    onGoToStore: () -> Unit = onBack,
    nucleiTemplateCategories: List<NucleiTemplateCategory> = emptyList(),
    onInstallNucleiTemplates: () -> Unit = onGoToStore,
    busyOperation: ModuleBusyOperation? = null,
    installProgressFlow: StateFlow<Map<String, ModuleInstallProgress>> = EmptyInstallProgressFlow,
    retainedState: ToolDetailRetainedState? = null,
    savedFormValues: Map<String, Any> = emptyMap(),
    onSavedFormValuesChange: (Map<String, Any>) -> Unit = {},
) {
    if (manifest.moduleType == ModuleType.RESOURCE) {
        BackHandler(onBack = onBack)
        ResourcePackDetailScreen(
            manifest = manifest,
            guideMarkdown = guideMarkdown,
            workspaceFileRepository = workspaceFileRepository,
            snackbarHostState = snackbarHostState,
            onBack = onBack,
            isInstalled = isInstalled,
            onGoToStore = onGoToStore,
            busyOperation = busyOperation,
            installProgressFlow = installProgressFlow,
            modifier = modifier,
        )
        return
    }

    val scopedRetainedState = retainedState?.takeIf { it.toolId == manifest.id }
    val context = LocalContext.current
    val resources = LocalResources.current
    val scope = rememberCoroutineScope()
    val interactiveState by if (interactiveSessionManager != null) {
        interactiveSessionManager.state.collectAsStateWithLifecycle()
    } else {
        remember { mutableStateOf(InteractiveSessionUiState()) }
    }
    var interactiveToggleEnabled by rememberSaveable(manifest.id) {
        mutableStateOf(
            scopedRetainedState?.interactiveToggleEnabled
                ?: (interactiveSessionManager != null &&
                    InteractiveSessionUiPolicy.initialInteractiveToggleEnabled(manifest, interactiveState))
        )
    }
    var lastRunWasInteractive by rememberSaveable(manifest.id) {
        mutableStateOf(
            scopedRetainedState?.lastRunWasInteractive
                ?: (manifest.executionMode == ToolExecutionMode.INTERACTIVE ||
                    (interactiveSessionManager != null &&
                        InteractiveSessionUiPolicy.initialLastRunWasInteractive(manifest, interactiveState)))
        )
    }

    val clipboard = LocalClipboard.current
    val reducer = remember { ToolFormStateReducer(SafeCommandBuilder) }

    var selectedTabIndex by remember(manifest.id) {
        mutableIntStateOf(scopedRetainedState?.selectedTabIndex ?: 0)
    }
    var formState by remember(manifest.id) {
        val restored = scopedRetainedState?.formState
            ?: if (savedFormValues.isNotEmpty()) {
                reducer.restoreValues(
                    manifest = manifest,
                    savedValues = savedFormValues,
                    executionMode = executionMode,
                    isLowRamDevice = isLowRamDevice,
                )
            } else {
                reducer.initialState(
                    manifest = manifest,
                    executionMode = executionMode,
                    isLowRamDevice = isLowRamDevice,
                )
            }
        mutableStateOf(restored)
    }

    LaunchedEffect(manifest.id, formState) {
        scopedRetainedState?.formState = formState
        onSavedFormValuesChange(formState.values)
    }
    LaunchedEffect(manifest.id, selectedTabIndex) {
        scopedRetainedState?.selectedTabIndex = selectedTabIndex
    }
    LaunchedEffect(manifest.id, interactiveToggleEnabled) {
        scopedRetainedState?.interactiveToggleEnabled = interactiveToggleEnabled
    }
    LaunchedEffect(manifest.id, lastRunWasInteractive) {
        scopedRetainedState?.lastRunWasInteractive = lastRunWasInteractive
    }

    val interactiveDecision = remember(manifest, formState.values, interactiveToggleEnabled) {
        InteractiveExecutionPolicy.evaluate(
            manifest = manifest,
            formValues = formState.values,
            interactiveToggleEnabled = interactiveToggleEnabled,
        )
    }
    val useInteractiveForRun = interactiveDecision.useInteractivePty && interactiveSessionManager != null
    val isMatchingInteractiveSession = interactiveSessionManager != null &&
        InteractiveSessionUiPolicy.isMatchingInteractiveSession(interactiveState, manifest.id)
    val isInteractiveRunning = isMatchingInteractiveSession && interactiveState.isRunning
    val showOpenTerminalButton = interactiveSessionManager != null &&
        InteractiveSessionUiPolicy.shouldShowOpenTerminalButton(
            useInteractivePty = useInteractiveForRun,
            state = interactiveState,
            toolId = manifest.id,
        )
    val canOpenTerminal = isMatchingInteractiveSession &&
        InteractiveSessionUiPolicy.canOpenInteractiveTerminal(
            state = interactiveState,
            toolId = manifest.id,
            isInstalled = isInstalled,
        )
    var showTerminateDialog by remember(manifest.id) { mutableStateOf(false) }
    var isTerminating by remember(manifest.id) { mutableStateOf(false) }

    // Keep live command preview and DynamicManifestForm suppressed parameters strictly in sync.
    LaunchedEffect(manifest.id, interactiveDecision.suppressedParameterIds) {
        if (formState.suppressedParameterIds != interactiveDecision.suppressedParameterIds) {
            formState = reducer.onSuppressedParametersChanged(
                formState,
                interactiveDecision.suppressedParameterIds,
            ).state
        }
    }

    fun requestBack() {
        if (isTerminating) return
        if (isInteractiveRunning &&
            InteractiveSessionUiPolicy.resolveInteractiveBackAction(isInteractiveRunning) ==
            InteractiveBackAction.SHOW_TERMINATE_CONFIRM
        ) {
            showTerminateDialog = true
        } else {
            onBack()
        }
    }

    BackHandler(onBack = ::requestBack)

    if (showTerminateDialog && interactiveSessionManager != null) {
        AlertDialog(
            onDismissRequest = { if (!isTerminating) showTerminateDialog = false },
            title = { Text(text = stringResource(R.string.interactive_terminate_title)) },
            text = { Text(text = stringResource(R.string.interactive_detail_terminate_body)) },
            confirmButton = {
                Button(
                    enabled = !isTerminating,
                    onClick = {
                        if (isTerminating) return@Button
                        isTerminating = true
                        showTerminateDialog = false
                        scope.launch {
                            try {
                                interactiveSessionManager.terminate()
                                onBack()
                            } finally {
                                isTerminating = false
                            }
                        }
                    },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = MaterialTheme.colorScheme.error,
                        contentColor = MaterialTheme.colorScheme.onError,
                    ),
                ) {
                    Text(text = stringResource(R.string.interactive_terminate_confirm))
                }
            },
            dismissButton = {
                TextButton(
                    enabled = !isTerminating,
                    onClick = { showTerminateDialog = false },
                ) {
                    Text(text = stringResource(R.string.interactive_terminate_stay))
                }
            },
        )
    }

    // Automatically sync execution mode changes (e.g. ROOT -> PROOT clears locked toggles).
    LaunchedEffect(executionMode) {
        formState = reducer.onExecutionModeChanged(formState, executionMode).state
    }

    // Consume one-shot cross-tool handoff prefill values strictly once.
    LaunchedEffect(manifest.id, pendingHandoff?.token) {
        val request = pendingHandoff ?: return@LaunchedEffect
        if (request.toolId == manifest.id) {
            val result = reducer.applyPrefillValues(formState, request.prefillValues)
            formState = result.state
            result.effects.forEach { effect ->
                if (effect is FormEffect.ShowRootRequiredSnackbar) {
                    onLockedRootRowClick(effect.parameterLabel)
                }
            }
            onHandoffConsumed(request.token)
        }
    }

    val hasWordlistPicker = remember(manifest.id) {
        manifest.parameters.any { it.filePicker?.mode == FilePickerMode.PERSISTENT_WORDLIST }
    }
    val managedWordlists by workspaceFileRepository.wordlists.collectAsStateWithLifecycle()
    LaunchedEffect(manifest.id, hasWordlistPicker) {
        if (hasWordlistPicker) {
            try {
                workspaceFileRepository.refreshWordlists()
            } catch (ce: CancellationException) {
                throw ce
            } catch (_: Exception) {
                // Keep previous wordlist snapshot on transient storage error.
            }
        }
    }

    var pendingPickerParamId by rememberSaveable(manifest.id) { mutableStateOf<String?>(null) }
    var importingParameterId by remember(manifest.id) { mutableStateOf<String?>(null) }

    val openDocumentLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument(),
    ) { uri ->
        val targetParamId = pendingPickerParamId
        pendingPickerParamId = null
        val targetParam = targetParamId?.let { id ->
            manifest.parameters.firstOrNull { it.id == id }
        }
        if (uri == null || targetParam == null) return@rememberLauncherForActivityResult
        val picker = targetParam.filePicker ?: return@rememberLauncherForActivityResult
        if (importingParameterId != null) return@rememberLauncherForActivityResult

        importingParameterId = targetParam.id
        scope.launch {
            try {
                val imported = withContext(Dispatchers.IO) {
                    workspaceFileRepository.importFromUri(
                        context = context,
                        mode = picker.mode,
                        toolId = manifest.id,
                        uri = uri,
                    )
                }
                formState = reducer.onTextChanged(formState, targetParam.id, imported.guestPath).state
                val formattedSize = if (imported.sizeBytes >= 1024L * 1024L) {
                    String.format(
                        Locale.US,
                        resources.getString(R.string.format_size_mb),
                        imported.sizeBytes / (1024.0 * 1024.0),
                    )
                } else {
                    String.format(
                        Locale.US,
                        resources.getString(R.string.format_size_kb),
                        imported.sizeBytes / 1024.0,
                    )
                }
                snackbarHostState.showSnackbar(
                    resources.getString(
                        R.string.form_file_imported_snackbar,
                        imported.sanitizedName,
                        formattedSize,
                    )
                )
            } catch (ce: CancellationException) {
                throw ce
            } catch (e: Exception) {
                snackbarHostState.showSnackbar(
                    resources.getString(
                        R.string.form_file_import_failed,
                        e.message ?: e::class.java.simpleName,
                    )
                )
            } finally {
                importingParameterId = null
            }
        }
    }

    val logStore = remember(manifest.id) { RingBufferLogStore(maxLines = RingBufferLogStore.DEFAULT_MAX_LINES) }
    var outputLines by remember(manifest.id) { mutableStateOf(scopedRetainedState?.outputLines ?: emptyList()) }
    var runningJob by remember(manifest.id) { mutableStateOf<Job?>(null) }
    val outputDirty = remember(manifest.id) { AtomicBoolean(false) }

    var outputViewMode by remember(manifest.id) {
        mutableStateOf(scopedRetainedState?.outputViewMode ?: VisualExplorerUiPolicy.defaultOutputViewMode(manifest))
    }
    var nmapSummary by remember(manifest.id) { mutableStateOf(scopedRetainedState?.nmapSummary) }
    var sqlmapGuidedState by remember(manifest.id) {
        mutableStateOf(scopedRetainedState?.sqlmapGuidedState ?: SqlmapGuidedUiState())
    }
    var dbExplorerState by remember(manifest.id) {
        mutableStateOf(scopedRetainedState?.dbExplorerState ?: DbExplorerState())
    }
    var fileExplorerState by remember(manifest.id) {
        mutableStateOf(scopedRetainedState?.fileExplorerState ?: RemoteFileExplorerState())
    }
    var radare2ExplorerState by remember(manifest.id) {
        mutableStateOf(scopedRetainedState?.radare2ExplorerState ?: Radare2ExplorerState())
    }
    var searchSploitResult by remember(manifest.id) {
        mutableStateOf(SearchSploitExplorerResult(entries = emptyList(), totalReported = null, truncated = false))
    }
    var searchSploitFilterState by remember(manifest.id) {
        mutableStateOf(scopedRetainedState?.searchSploitFilterState ?: SearchSploitFilterState())
    }
    var nucleiParseSummary by remember(manifest.id) { mutableStateOf(NucleiParseSummary()) }
    var nucleiFilterState by remember(manifest.id) {
        mutableStateOf(scopedRetainedState?.nucleiFilterState ?: NucleiExplorerFilterState())
    }
    var r2SearchQuery by remember(manifest.id, radare2ExplorerState.activeTab, radare2ExplorerState.targetBinaryPath) {
        mutableStateOf("")
    }
    val r2DisasmHorizontalScroll = rememberScrollState()
    LaunchedEffect(radare2ExplorerState.selectedFunction) {
        r2DisasmHorizontalScroll.scrollTo(0)
    }
    var pendingDownloadEntry by remember(manifest.id) { mutableStateOf<RemoteFileEntry?>(null) }
    var pendingDeleteRequest by remember(manifest.id) { mutableStateOf<PendingFileDeleteRequest?>(null) }
    var pendingCreateDirContext by remember(manifest.id) { mutableStateOf<PendingCreateDirectoryContext?>(null) }
    var createDirNameInput by remember(manifest.id) { mutableStateOf("") }
    var sftpAuthInteractiveHint by remember(manifest.id) {
        mutableStateOf(scopedRetainedState?.sftpAuthInteractiveHint)
    }

    LaunchedEffect(isInteractiveRunning) {
        if (isInteractiveRunning) {
            pendingDeleteRequest = null
            pendingCreateDirContext = null
            createDirNameInput = ""
        }
    }

    // Non-saveable transient credential inputs (never persisted to Android Bundle or logs).
    var credentialPassword by remember(manifest.id) { mutableStateOf(scopedRetainedState?.credentialPassword.orEmpty()) }
    var smbDomain by remember(manifest.id) { mutableStateOf(scopedRetainedState?.smbDomain.orEmpty()) }
    var smbShareName by remember(manifest.id) { mutableStateOf(scopedRetainedState?.smbShareName.orEmpty()) }
    var showPassword by remember(manifest.id) { mutableStateOf(false) }

    LaunchedEffect(manifest.id, outputViewMode) { scopedRetainedState?.outputViewMode = outputViewMode }
    LaunchedEffect(manifest.id, outputLines) { scopedRetainedState?.outputLines = outputLines }
    LaunchedEffect(manifest.id, nmapSummary) { scopedRetainedState?.nmapSummary = nmapSummary }
    LaunchedEffect(manifest.id, sqlmapGuidedState) { scopedRetainedState?.sqlmapGuidedState = sqlmapGuidedState }
    LaunchedEffect(manifest.id, dbExplorerState) { scopedRetainedState?.dbExplorerState = dbExplorerState }
    LaunchedEffect(manifest.id, fileExplorerState) { scopedRetainedState?.fileExplorerState = fileExplorerState }
    LaunchedEffect(manifest.id, radare2ExplorerState) { scopedRetainedState?.radare2ExplorerState = radare2ExplorerState }
    LaunchedEffect(manifest.id, searchSploitFilterState) {
        scopedRetainedState?.searchSploitFilterState = searchSploitFilterState
    }
    LaunchedEffect(manifest.id, nucleiFilterState) { scopedRetainedState?.nucleiFilterState = nucleiFilterState }
    LaunchedEffect(manifest.id, sftpAuthInteractiveHint) {
        scopedRetainedState?.sftpAuthInteractiveHint = sftpAuthInteractiveHint
    }
    LaunchedEffect(manifest.id, credentialPassword) { scopedRetainedState?.credentialPassword = credentialPassword }
    LaunchedEffect(manifest.id, smbDomain) { scopedRetainedState?.smbDomain = smbDomain }
    LaunchedEffect(manifest.id, smbShareName) { scopedRetainedState?.smbShareName = smbShareName }

    val isDbExplorer = manifest.explorerMode == ExplorerMode.DB_EXPLORER
    val isFileExplorer = manifest.explorerMode == ExplorerMode.FILE_EXPLORER
    val isBinaryJsonExplorer = manifest.explorerMode == ExplorerMode.BINARY_JSON
    val isNucleiJsonlExplorer = manifest.explorerMode == ExplorerMode.NUCLEI_JSONL
    val isNucleiTemplatesInstalled = if (isNucleiJsonlExplorer) isModuleInstalledCheck("nuclei-templates") else false
    val isMariaDb = manifest.id == "mariadb"
    val isSqlite = manifest.id == "sqlite3"
    val isPostgres = manifest.id == "psql"
    val isSmbClient = manifest.id == "smbclient"
    val isSftp = manifest.id == "sftp"
    val isRedisCli = manifest.id == "redis-cli"
    val showCredentialsCard = VisualExplorerUiPolicy.showsTransientPasswordCard(manifest)
    val smbNoPass = isSmbClient && (formState.values["no_pass"] as? Boolean == true)

    val currentTargetUrl = (formState.values["url"] as? String).orEmpty()
    LaunchedEffect(manifest.id, currentTargetUrl) {
        if (manifest.explorerMode == ExplorerMode.GUIDED_DB) {
            val previousUrl = scopedRetainedState?.sqlmapTrackedUrl
            if (scopedRetainedState == null || (previousUrl != null && previousUrl != currentTargetUrl)) {
                runningJob?.cancel()
                runningJob = null
                sqlmapGuidedState = SqlmapGuidedUiState()
            }
            scopedRetainedState?.sqlmapTrackedUrl = currentTargetUrl
        }
    }

    val currentRadare2FilePath = (formState.values["file_path"] as? String).orEmpty()
    LaunchedEffect(manifest.id, currentRadare2FilePath) {
        if (isBinaryJsonExplorer) {
            val next = Radare2ExplorerUiPolicy.resolveNextStateForTarget(
                current = radare2ExplorerState,
                currentTargetPath = currentRadare2FilePath,
            )
            if (next !== radare2ExplorerState) {
                runningJob?.cancel()
                runningJob = null
                radare2ExplorerState = next
            }
        }
    }

    val currentDbConnectionKey = VisualExplorerUiPolicy.dbConnectionKey(formState.values, manifest.id)
    LaunchedEffect(manifest.id, currentDbConnectionKey) {
        if (isDbExplorer) {
            val previousKey = scopedRetainedState?.dbTrackedConnectionKey
            if (scopedRetainedState == null || (previousKey != null && previousKey != currentDbConnectionKey)) {
                runningJob?.cancel()
                runningJob = null
                dbExplorerState = DbExplorerState()
            }
            scopedRetainedState?.dbTrackedConnectionKey = currentDbConnectionKey
        }
    }

    val currentSmbConnectionKey = VisualExplorerUiPolicy.fileConnectionKey(manifest.id, formState.values, smbDomain)
    LaunchedEffect(manifest.id, currentSmbConnectionKey) {
        if (isFileExplorer) {
            val previousKey = scopedRetainedState?.fileTrackedConnectionKey
            if (scopedRetainedState == null || (previousKey != null && previousKey != currentSmbConnectionKey)) {
                runningJob?.cancel()
                runningJob = null
                fileExplorerState = RemoteFileExplorerState()
                sftpAuthInteractiveHint = null
                pendingDeleteRequest = null
                pendingCreateDirContext = null
                createDirNameInput = ""
            }
            scopedRetainedState?.fileTrackedConnectionKey = currentSmbConnectionKey
        }
    }

    val smbUser = (formState.values["user"] as? String).orEmpty().trim()
    val redactedPreview = remember(
        manifest,
        formState.preview,
        credentialPassword,
        smbDomain,
        smbNoPass,
        smbUser,
    ) {
        VisualExplorerUiPolicy.redactCommandPreview(
            manifest = manifest,
            basePreview = formState.preview,
            hasPassword = credentialPassword.isNotEmpty(),
            hasDomain = smbDomain.isNotBlank(),
            noPass = smbNoPass,
            user = smbUser,
        )
    }

    val parsedGuideBlocks = remember(guideMarkdown) {
        LightweightMarkdownParser.parse(guideMarkdown)
    }

    // Cancel strictly this screen's scoped job on exit (never block Main Thread or cancel Store ops).
    DisposableEffect(manifest.id) {
        onDispose {
            runningJob?.cancel()
        }
    }

    val createDocumentLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/octet-stream"),
    ) { uri ->
        val entry = pendingDownloadEntry
        pendingDownloadEntry = null
        val share = fileExplorerState.selectedShare
        val pathSegments = fileExplorerState.currentPath
        if (uri == null || entry == null || (!isSftp && share.isNullOrBlank())) {
            return@rememberLauncherForActivityResult
        }

        try {
            ToolExecutionGuard.requireInstalled(manifest, isModuleInstalledCheck)
        } catch (exception: ModuleNotInstalledException) {
            scope.launch {
                snackbarHostState.showSnackbar(
                    exception.message ?: resources.getString(R.string.module_not_installed_banner)
                )
            }
            return@rememberLauncherForActivityResult
        }

        if (!isRootfsReady) {
            scope.launch {
                snackbarHostState.showSnackbar(resources.getString(R.string.store_requires_runtime_note))
            }
            return@rememberLauncherForActivityResult
        }

        if (!entry.isSafeName) {
            scope.launch {
                snackbarHostState.showSnackbar(
                    entry.unsafeReason ?: resources.getString(R.string.explorer_files_unsafe_name)
                )
            }
            return@rememberLauncherForActivityResult
        }

        if (isInteractiveRunning) return@rememberLauncherForActivityResult

        if (isSftp) {
            val baseValuesSnapshot = formState.values
            val passwordSnapshot = credentialPassword
            val previousJob = runningJob
            var currentJob: Job? = null
            currentJob = scope.launch {
                previousJob?.cancelAndJoin()
                fileExplorerState = fileExplorerState.copy(
                    activeOperation = resources.getString(R.string.explorer_files_downloading, entry.name),
                    lastError = null,
                )

                val downloadSidecarRef = AtomicReference<SftpDownloadSidecar?>(null)
                var batchSidecar: SftpBatchFileSidecar? = null
                var askpassSidecar: SftpAskpassSidecar? = null
                val sizeExceeded = AtomicBoolean(false)
                var lastExitCode: Int? = null

                val watcherJob = launch(Dispatchers.IO) {
                    while (isActive) {
                        delay(250L)
                        val target = downloadSidecarRef.get()?.hostFile ?: continue
                        if (target.exists() && target.length() > RemoteFileExplorerCaps.MAX_DOWNLOAD_BYTES) {
                            sizeExceeded.set(true)
                            currentJob?.cancel()
                            break
                        }
                    }
                }

                try {
                    val preparedDownload = withContext(Dispatchers.IO) {
                        SftpDownloadSidecar.prepare(rootfsDir)
                    }
                    downloadSidecarRef.set(preparedDownload)
                    val batchLines = SftpActionBuilder.buildDownloadBatchLines(
                        currentPath = pathSegments,
                        fileName = entry.name,
                        guestDestPath = preparedDownload.guestFilePath,
                    )
                    batchSidecar = withContext(Dispatchers.IO) {
                        SftpBatchFileSidecar.create(rootfsDir, batchLines)
                    }
                    if (passwordSnapshot.isNotEmpty()) {
                        askpassSidecar = withContext(Dispatchers.IO) {
                            SftpAskpassSidecar.create(rootfsDir, passwordSnapshot)
                        }
                    }
                    val downloadArgv = SftpActionBuilder.buildDownloadCommand(
                        manifest = manifest,
                        baseValues = baseValuesSnapshot,
                        batchSidecar = batchSidecar,
                        isInstalled = isModuleInstalledCheck,
                        useAskpass = askpassSidecar != null,
                    )
                    val config = ExecutionConfig(
                        mode = executionMode,
                        workingDirectory = ExecutionConfig.DEFAULT_WORKING_DIRECTORY,
                        rootfsPath = withContext(Dispatchers.IO) { rootfsDir.canonicalPath },
                        extraEnvironment = askpassSidecar?.buildEnvironment().orEmpty(),
                    )
                    executionBackend.execute(downloadArgv, config, logStore).collect { event ->
                        if (event is ExecutionEvent.Exited) {
                            lastExitCode = event.exitCode
                        }
                    }
                    watcherJob.cancel()
                    outputLines = logStore.snapshot()

                    val withinLimit = withContext(Dispatchers.IO) {
                        preparedDownload.isWithinSizeLimit()
                    }
                    if (sizeExceeded.get() || !withinLimit) {
                        val msg = resources.getString(R.string.explorer_files_download_too_large)
                        fileExplorerState = fileExplorerState.copy(lastError = msg)
                        snackbarHostState.showSnackbar(msg)
                    } else if (lastExitCode != 0) {
                        val msg = resources.getString(
                            R.string.explorer_files_download_failed,
                            resources.getString(R.string.form_exit_code, lastExitCode ?: -1),
                        )
                        fileExplorerState = fileExplorerState.copy(lastError = msg)
                        snackbarHostState.showSnackbar(msg)
                    } else {
                        val copiedBytes = withContext(Dispatchers.IO) {
                            val out = context.contentResolver.openOutputStream(uri)
                                ?: throw IllegalStateException("Unable to open destination file.")
                            out.use { preparedDownload.copyBoundedToOutputStream(it) }
                        }
                        val sizeText = if (copiedBytes >= 1024L * 1024L) {
                            String.format(Locale.US, resources.getString(R.string.format_size_mb), copiedBytes / (1024.0 * 1024.0))
                        } else {
                            String.format(Locale.US, resources.getString(R.string.format_size_kb), copiedBytes / 1024.0)
                        }
                        snackbarHostState.showSnackbar(
                            resources.getString(R.string.explorer_files_download_saved, entry.name, sizeText)
                        )
                    }
                } catch (ce: CancellationException) {
                    if (sizeExceeded.get()) {
                        val msg = resources.getString(R.string.explorer_files_download_too_large)
                        fileExplorerState = fileExplorerState.copy(lastError = msg)
                        scope.launch { snackbarHostState.showSnackbar(msg) }
                    } else {
                        throw ce
                    }
                } catch (e: Exception) {
                    val msg = resources.getString(
                        R.string.explorer_files_download_failed,
                        e.message ?: e::class.java.simpleName,
                    )
                    fileExplorerState = fileExplorerState.copy(lastError = msg)
                    snackbarHostState.showSnackbar(msg)
                } finally {
                    watcherJob.cancel()
                    val dl = downloadSidecarRef.get()
                    val batch = batchSidecar
                    val askpass = askpassSidecar
                    withContext(NonCancellable + Dispatchers.IO) {
                        dl?.cleanup()
                        batch?.cleanup()
                        askpass?.cleanup()
                    }
                    if (runningJob === currentJob) {
                        runningJob = null
                        fileExplorerState = fileExplorerState.copy(activeOperation = null)
                    }
                }
            }
            runningJob = currentJob
            return@rememberLauncherForActivityResult
        }

        val smbShare = share ?: return@rememberLauncherForActivityResult
        val host = (formState.values["list_host"] as? String).orEmpty().trim()
        val port = (formState.values["port"] as? String)?.trim()?.toIntOrNull()
        val user = (formState.values["user"] as? String)?.trim().orEmpty()
        val passwordSnapshot = credentialPassword
        val domainSnapshot = smbDomain.trim()
        val noPassSnapshot = smbNoPass

        val previousJob = runningJob
        var currentJob: Job? = null
        currentJob = scope.launch {
            previousJob?.cancelAndJoin()
            fileExplorerState = fileExplorerState.copy(
                activeOperation = resources.getString(R.string.explorer_files_downloading, entry.name),
                lastError = null,
            )

            val downloadSidecarRef = AtomicReference<SmbDownloadSidecar?>(null)
            var authSidecar: SmbAuthFileSidecar? = null
            val sizeExceeded = AtomicBoolean(false)
            var lastExitCode: Int? = null

            val watcherJob = launch(Dispatchers.IO) {
                while (isActive) {
                    delay(250L)
                    val target = downloadSidecarRef.get()?.hostFile ?: continue
                    if (target.exists() && target.length() > RemoteFileExplorerCaps.MAX_DOWNLOAD_BYTES) {
                        sizeExceeded.set(true)
                        currentJob?.cancel()
                        break
                    }
                }
            }

            try {
                val preparedDownload = withContext(Dispatchers.IO) {
                    SmbDownloadSidecar.prepare(rootfsDir)
                }
                downloadSidecarRef.set(preparedDownload)
                if (!noPassSnapshot && user.isNotBlank() && (passwordSnapshot.isNotEmpty() || domainSnapshot.isNotBlank())) {
                    authSidecar = withContext(Dispatchers.IO) {
                        SmbAuthFileSidecar.create(
                            rootfsDir = rootfsDir,
                            username = user,
                            password = passwordSnapshot,
                            domain = domainSnapshot.ifBlank { null },
                        )
                    }
                }
                val downloadArgv = SmbClientActionBuilder.buildDownloadCommand(
                    host = host,
                    share = smbShare,
                    pathSegments = pathSegments,
                    fileName = entry.name,
                    guestTempDestPath = preparedDownload.guestFilePath,
                    port = port,
                    noPass = noPassSnapshot,
                    user = user.ifBlank { null },
                    authSidecar = authSidecar,
                )
                val config = ExecutionConfig(
                    mode = executionMode,
                    workingDirectory = ExecutionConfig.DEFAULT_WORKING_DIRECTORY,
                    rootfsPath = withContext(Dispatchers.IO) { rootfsDir.canonicalPath },
                )
                executionBackend.execute(downloadArgv, config, logStore).collect { event ->
                    if (event is ExecutionEvent.Exited) {
                        lastExitCode = event.exitCode
                    }
                }
                watcherJob.cancel()
                outputLines = logStore.snapshot()

                val withinLimit = withContext(Dispatchers.IO) {
                    preparedDownload.isWithinSizeLimit()
                }
                if (sizeExceeded.get() || !withinLimit) {
                    val msg = resources.getString(R.string.explorer_files_download_too_large)
                    fileExplorerState = fileExplorerState.copy(lastError = msg)
                    snackbarHostState.showSnackbar(msg)
                } else if (lastExitCode != 0) {
                    val msg = resources.getString(
                        R.string.explorer_files_download_failed,
                        resources.getString(R.string.form_exit_code, lastExitCode ?: -1),
                    )
                    fileExplorerState = fileExplorerState.copy(lastError = msg)
                    snackbarHostState.showSnackbar(msg)
                } else {
                    val copiedBytes = withContext(Dispatchers.IO) {
                        val out = context.contentResolver.openOutputStream(uri)
                            ?: throw IllegalStateException("Unable to open destination file.")
                        out.use { preparedDownload.copyBoundedToOutputStream(it) }
                    }
                    val sizeText = if (copiedBytes >= 1024L * 1024L) {
                        String.format(Locale.US, resources.getString(R.string.format_size_mb), copiedBytes / (1024.0 * 1024.0))
                    } else {
                        String.format(Locale.US, resources.getString(R.string.format_size_kb), copiedBytes / 1024.0)
                    }
                    snackbarHostState.showSnackbar(
                        resources.getString(R.string.explorer_files_download_saved, entry.name, sizeText)
                    )
                }
            } catch (ce: CancellationException) {
                if (sizeExceeded.get()) {
                    val msg = resources.getString(R.string.explorer_files_download_too_large)
                    fileExplorerState = fileExplorerState.copy(lastError = msg)
                    scope.launch { snackbarHostState.showSnackbar(msg) }
                } else {
                    throw ce
                }
            } catch (e: Exception) {
                val msg = resources.getString(
                    R.string.explorer_files_download_failed,
                    e.message ?: e::class.java.simpleName,
                )
                fileExplorerState = fileExplorerState.copy(lastError = msg)
                snackbarHostState.showSnackbar(msg)
            } finally {
                watcherJob.cancel()
                val dl = downloadSidecarRef.get()
                val auth = authSidecar
                withContext(NonCancellable + Dispatchers.IO) {
                    dl?.cleanup()
                    auth?.cleanup()
                }
                if (runningJob === currentJob) {
                    runningJob = null
                    fileExplorerState = fileExplorerState.copy(activeOperation = null)
                }
            }
        }
        runningJob = currentJob
    }

    fun launchStandardProcess(
        argv: List<String>,
        enableNmapSidecar: Boolean,
        extraEnvironment: Map<String, String> = emptyMap(),
        onCleanupSidecar: (suspend () -> Unit)? = null,
        isSameConnection: (() -> Boolean)? = null,
        onFinished: (suspend (List<LogLine>) -> Unit)? = null,
    ) {
        try {
            ToolExecutionGuard.requireInstalled(manifest, isModuleInstalledCheck)
        } catch (exception: ModuleNotInstalledException) {
            if (onCleanupSidecar != null) {
                scope.launch(NonCancellable + Dispatchers.IO) {
                    onCleanupSidecar()
                }
            }
            scope.launch {
                snackbarHostState.showSnackbar(
                    exception.message ?: resources.getString(R.string.module_not_installed_banner)
                )
            }
            return
        }
        lastRunWasInteractive = false
        scopedRetainedState?.lastRunWasInteractive = false
        val runTargetUrl = currentTargetUrl
        val isSqlmapRun = manifest.explorerMode == ExplorerMode.GUIDED_DB
        val previousJob = runningJob
        var currentJob: Job? = null
        currentJob = scope.launch {
            // Ensure previous execution exits and releases its resources before clearing the buffer.
            previousJob?.cancelAndJoin()
            logStore.clear()
            outputDirty.set(false)
            outputLines = emptyList()
            if (enableNmapSidecar) {
                nmapSummary = null
            }

            if (manifest.explorerMode == ExplorerMode.NUCLEI_JSONL) {
                NucleiRuntimeConfig.ensureNucleiIgnoreFileAsync(rootfsDir)
            }

            val sidecar = if (enableNmapSidecar) {
                try {
                    withContext(Dispatchers.IO) {
                        NmapXmlSidecar.prepare(argv, rootfsDir)
                    }
                } catch (ce: CancellationException) {
                    throw ce
                } catch (_: Exception) {
                    null
                }
            } else {
                null
            }
            val effectiveArgv = sidecar?.effectiveArgv ?: argv

            val config = ExecutionConfig(
                mode = executionMode,
                workingDirectory = ExecutionConfig.DEFAULT_WORKING_DIRECTORY,
                rootfsPath = withContext(Dispatchers.IO) { rootfsDir.canonicalPath },
                extraEnvironment = extraEnvironment,
            )

            // Coalesce rapid stdout/stderr bursts onto a ~33 ms (~30 FPS) cadence or burst threshold.
            val pendingLinesSinceFlush = java.util.concurrent.atomic.AtomicInteger(0)
            val tickerJob = launch {
                while (isActive) {
                    delay(LOG_FLUSH_INTERVAL_MS)
                    if (outputDirty.compareAndSet(true, false)) {
                        pendingLinesSinceFlush.set(0)
                        outputLines = logStore.snapshot()
                    }
                }
            }

            var lastFlushMs = SystemClock.elapsedRealtime()
            try {
                executionBackend.execute(effectiveArgv, config, logStore).collect { event ->
                    when (event) {
                        is ExecutionEvent.Output -> {
                            outputDirty.set(true)
                            val burstCount = pendingLinesSinceFlush.incrementAndGet()
                            val now = SystemClock.elapsedRealtime()
                            if ((now - lastFlushMs >= LOG_FLUSH_INTERVAL_MS ||
                                    burstCount >= BURST_FLUSH_LINE_THRESHOLD) &&
                                outputDirty.compareAndSet(true, false)
                            ) {
                                lastFlushMs = now
                                pendingLinesSinceFlush.set(0)
                                outputLines = logStore.snapshot()
                            }
                        }

                        is ExecutionEvent.Exited -> {
                            logStore.append(
                                LogLine(
                                    timestampMs = System.currentTimeMillis(),
                                    stream = StreamType.SYSTEM,
                                    text = resources.getString(R.string.form_exit_code, event.exitCode),
                                )
                            )
                            outputDirty.set(false)
                            pendingLinesSinceFlush.set(0)
                            outputLines = logStore.snapshot()
                        }
                    }
                }
                if (sidecar != null && runningJob === currentJob) {
                    val parsed = sidecar.parseAndCleanupAsync()
                    if (parsed != null && runningJob === currentJob) {
                        nmapSummary = parsed
                    }
                }
                val isSameTarget = (!isSqlmapRun ||
                    (formState.values["url"] as? String).orEmpty() == runTargetUrl) &&
                    (isSameConnection?.invoke() != false)
                if (runningJob === currentJob && isSameTarget) {
                    onFinished?.invoke(logStore.snapshot())
                }
            } catch (ce: CancellationException) {
                throw ce
            } catch (throwable: Throwable) {
                logStore.append(
                    LogLine(
                        timestampMs = System.currentTimeMillis(),
                        stream = StreamType.STDERR,
                        text = resources.getString(
                            R.string.form_execution_error,
                            throwable.message ?: throwable::class.java.simpleName,
                        ),
                    )
                )
                outputDirty.set(false)
                pendingLinesSinceFlush.set(0)
                outputLines = logStore.snapshot()
            } finally {
                withContext(NonCancellable + Dispatchers.IO) {
                    sidecar?.cleanup()
                    onCleanupSidecar?.invoke()
                }
                tickerJob.cancel()
                if (outputDirty.compareAndSet(true, false)) {
                    pendingLinesSinceFlush.set(0)
                    outputLines = logStore.snapshot()
                }
                if (runningJob === currentJob) {
                    runningJob = null
                    if (isSqlmapRun && sqlmapGuidedState.activeStep != null) {
                        sqlmapGuidedState = sqlmapGuidedState.copy(activeStep = null)
                    }
                    if (isDbExplorer && dbExplorerState.activeOperation != null) {
                        dbExplorerState = dbExplorerState.copy(activeOperation = null)
                    }
                    if (isFileExplorer && fileExplorerState.activeOperation != null) {
                        fileExplorerState = fileExplorerState.copy(activeOperation = null)
                    }
                    if (isBinaryJsonExplorer && radare2ExplorerState.isBusy) {
                        radare2ExplorerState = radare2ExplorerState.copy(
                            isBusy = false,
                            activeOperation = null,
                        )
                    }
                }
            }
        }
        runningJob = currentJob
    }

    fun triggerRadare2Inspector(tab: Radare2ExplorerTab) {
        if (!isRootfsReady) {
            scope.launch {
                snackbarHostState.showSnackbar(resources.getString(R.string.form_runtime_required))
            }
            return
        }
        if (!Radare2ExplorerUiPolicy.canRunInspectorAction(
                isInstalled = isInstalled,
                isBusy = radare2ExplorerState.isBusy,
                isAnyRunActive = InteractiveSessionUiPolicy.isAnyExecutionActive(
                    isInteractiveRunning = isInteractiveRunning,
                    isStandardJobActive = runningJob?.isActive == true,
                ),
                isInteractiveMode = interactiveDecision.useInteractivePty,
                hasTargetPath = currentRadare2FilePath.isNotBlank(),
            )
        ) {
            return
        }

        val capturedPath = currentRadare2FilePath.trim()
        val argv = try {
            when (tab) {
                Radare2ExplorerTab.SECTIONS ->
                    Radare2ExplorerCommandBuilder.buildSectionsCommand(
                        manifest = manifest,
                        formValues = formState.values,
                        isInstalled = isModuleInstalledCheck,
                    )
                Radare2ExplorerTab.STRINGS ->
                    Radare2ExplorerCommandBuilder.buildStringsCommand(
                        manifest = manifest,
                        formValues = formState.values,
                        isInstalled = isModuleInstalledCheck,
                    )
                Radare2ExplorerTab.FUNCTIONS ->
                    Radare2ExplorerCommandBuilder.buildFunctionsCommand(
                        manifest = manifest,
                        formValues = formState.values,
                        isInstalled = isModuleInstalledCheck,
                    )
            }
        } catch (e: Exception) {
            val msg = e.message ?: e::class.java.simpleName
            radare2ExplorerState = radare2ExplorerState.copy(errorMessage = msg)
            scope.launch { snackbarHostState.showSnackbar(msg) }
            return
        }

        val opText = when (tab) {
            Radare2ExplorerTab.SECTIONS -> resources.getString(R.string.explorer_r2_op_sections)
            Radare2ExplorerTab.STRINGS -> resources.getString(R.string.explorer_r2_op_strings)
            Radare2ExplorerTab.FUNCTIONS -> resources.getString(R.string.explorer_r2_op_functions)
        }
        radare2ExplorerState = radare2ExplorerState.copy(
            targetBinaryPath = capturedPath,
            activeTab = tab,
            selectedFunction = if (tab == Radare2ExplorerTab.FUNCTIONS) null else radare2ExplorerState.selectedFunction,
            disassembly = if (tab == Radare2ExplorerTab.FUNCTIONS) null else radare2ExplorerState.disassembly,
            isBusy = true,
            activeOperation = opText,
            errorMessage = null,
        )

        launchStandardProcess(
            argv = argv,
            enableNmapSidecar = false,
            isSameConnection = { (formState.values["file_path"] as? String).orEmpty().trim() == capturedPath },
            onFinished = { finalLines ->
                val isStillCurrent = {
                    isInstalled &&
                        !interactiveDecision.useInteractivePty &&
                        radare2ExplorerState.targetBinaryPath == capturedPath
                }
                if (!isStillCurrent()) {
                    return@launchStandardProcess
                }
                when (tab) {
                    Radare2ExplorerTab.SECTIONS -> {
                        val parsed = Radare2JsonParser.parseSectionsFromLogLinesAsync(finalLines)
                        if (!isStillCurrent()) return@launchStandardProcess
                        radare2ExplorerState = radare2ExplorerState.copy(
                            sections = parsed,
                            isBusy = false,
                            activeOperation = null,
                        )
                    }
                    Radare2ExplorerTab.STRINGS -> {
                        val parsed = Radare2JsonParser.parseStringsFromLogLinesAsync(finalLines)
                        if (!isStillCurrent()) return@launchStandardProcess
                        radare2ExplorerState = radare2ExplorerState.copy(
                            strings = parsed,
                            isBusy = false,
                            activeOperation = null,
                        )
                    }
                    Radare2ExplorerTab.FUNCTIONS -> {
                        val parsed = Radare2JsonParser.parseFunctionsFromLogLinesAsync(finalLines)
                        if (!isStillCurrent()) return@launchStandardProcess
                        radare2ExplorerState = radare2ExplorerState.copy(
                            functions = parsed,
                            isBusy = false,
                            activeOperation = null,
                        )
                    }
                }
            },
        )
    }

    fun triggerRadare2Disassembly(
        fn: Radare2FunctionEntry,
        linearFallback: Boolean = false,
    ) {
        if (!isRootfsReady) {
            scope.launch {
                snackbarHostState.showSnackbar(resources.getString(R.string.form_runtime_required))
            }
            return
        }
        if (!linearFallback && !Radare2ExplorerUiPolicy.canRunInspectorAction(
                isInstalled = isInstalled,
                isBusy = radare2ExplorerState.isBusy,
                isAnyRunActive = InteractiveSessionUiPolicy.isAnyExecutionActive(
                    isInteractiveRunning = isInteractiveRunning,
                    isStandardJobActive = runningJob?.isActive == true,
                ),
                isInteractiveMode = interactiveDecision.useInteractivePty,
                hasTargetPath = currentRadare2FilePath.isNotBlank(),
            )
        ) {
            return
        }

        val capturedPath = currentRadare2FilePath.trim()
        val argv = try {
            Radare2ExplorerCommandBuilder.buildDisassemblyCommand(
                manifest = manifest,
                formValues = formState.values,
                offset = fn.offset,
                isInstalled = isModuleInstalledCheck,
                linearFallback = linearFallback,
            )
        } catch (e: Exception) {
            val msg = e.message ?: e::class.java.simpleName
            radare2ExplorerState = radare2ExplorerState.copy(
                isBusy = false,
                activeOperation = null,
                errorMessage = msg,
            )
            scope.launch { snackbarHostState.showSnackbar(msg) }
            return
        }

        radare2ExplorerState = radare2ExplorerState.copy(
            targetBinaryPath = capturedPath,
            activeTab = Radare2ExplorerTab.FUNCTIONS,
            selectedFunction = fn,
            disassembly = null,
            isBusy = true,
            activeOperation = resources.getString(R.string.explorer_r2_op_disasm, fn.name),
            errorMessage = null,
        )

        launchStandardProcess(
            argv = argv,
            enableNmapSidecar = false,
            isSameConnection = { (formState.values["file_path"] as? String).orEmpty().trim() == capturedPath },
            onFinished = { finalLines ->
                val isStillCurrent = {
                    isInstalled &&
                        !interactiveDecision.useInteractivePty &&
                        radare2ExplorerState.targetBinaryPath == capturedPath &&
                        radare2ExplorerState.selectedFunction == fn
                }
                if (!isStillCurrent()) {
                    return@launchStandardProcess
                }
                val parsed = Radare2JsonParser.parseDisassemblyFromLogLinesAsync(
                    lines = finalLines,
                    functionName = fn.name,
                    offsetHex = fn.offsetHex,
                )
                if (!isStillCurrent()) {
                    return@launchStandardProcess
                }
                if (!linearFallback && Radare2ExplorerUiPolicy.shouldFallbackToLinearDisasm(parsed)) {
                    triggerRadare2Disassembly(fn = fn, linearFallback = true)
                } else {
                    radare2ExplorerState = radare2ExplorerState.copy(
                        disassembly = parsed,
                        isBusy = false,
                        activeOperation = null,
                    )
                }
            },
        )
    }

    fun triggerDbExplorerStep(
        step: MariaDbExplorerStep,
        database: String?,
        table: String?,
    ) {
        try {
            ToolExecutionGuard.requireInstalled(manifest, isModuleInstalledCheck)
        } catch (exception: ModuleNotInstalledException) {
            scope.launch {
                snackbarHostState.showSnackbar(
                    exception.message ?: resources.getString(R.string.module_not_installed_banner)
                )
            }
            return
        }
        if (!isRootfsReady) {
            scope.launch {
                snackbarHostState.showSnackbar(resources.getString(R.string.form_runtime_required))
            }
            return
        }
        if (!VisualExplorerUiPolicy.canTriggerDbExplorerStep(
                isRunning = runningJob?.isActive == true,
                step = step,
                database = database,
                table = table,
                isInstalled = isInstalled,
                isInteractiveSessionRunning = isInteractiveRunning,
            )
        ) {
            return
        }

        val capturedConnectionKey = currentDbConnectionKey
        val passwordSnapshot = credentialPassword
        val baseValues = formState.values
        val opLabel = when (step) {
            MariaDbExplorerStep.LIST_DATABASES -> resources.getString(R.string.explorer_sqlmap_list_dbs)
            MariaDbExplorerStep.LIST_TABLES -> "${resources.getString(R.string.explorer_sqlmap_tables)}: $database"
            MariaDbExplorerStep.LIST_COLUMNS -> "${resources.getString(R.string.explorer_sqlmap_columns)}: $table"
            MariaDbExplorerStep.PREVIEW_TABLE -> "${resources.getString(R.string.explorer_db_preview_50)}: $table"
        }

        dbExplorerState = dbExplorerState.copy(
            selectedDatabase = when (step) {
                MariaDbExplorerStep.LIST_DATABASES -> null
                MariaDbExplorerStep.LIST_TABLES,
                MariaDbExplorerStep.LIST_COLUMNS,
                MariaDbExplorerStep.PREVIEW_TABLE,
                -> database
            },
            selectedTable = when (step) {
                MariaDbExplorerStep.LIST_DATABASES,
                MariaDbExplorerStep.LIST_TABLES,
                -> null
                MariaDbExplorerStep.LIST_COLUMNS,
                MariaDbExplorerStep.PREVIEW_TABLE,
                -> table
            },
            activeOperation = opLabel,
            lastError = null,
        )

        var prepJob: Job? = null
        prepJob = scope.launch {
            var credSidecar: MariaDbCredentialSidecar? = null
            var handedOff = false
            try {
                if (passwordSnapshot.isNotEmpty()) {
                    credSidecar = withContext(Dispatchers.IO) {
                        MariaDbCredentialSidecar.create(rootfsDir, passwordSnapshot)
                    }
                }
                val cmdArgv = MariaDbActionBuilder.buildCommand(
                    manifest = manifest,
                    baseValues = baseValues,
                    executionMode = executionMode,
                    step = step,
                    database = database,
                    table = table,
                    credentialSidecar = credSidecar,
                )
                val sidecarToClose = credSidecar
                credSidecar = null
                handedOff = true
                if (runningJob === prepJob) {
                    runningJob = null
                }
                launchStandardProcess(
                    argv = cmdArgv,
                    enableNmapSidecar = false,
                    onCleanupSidecar = sidecarToClose?.let { s -> { s.cleanup() } },
                    isSameConnection = { VisualExplorerUiPolicy.dbConnectionKey(formState.values, manifest.id) == capturedConnectionKey },
                    onFinished = { finalLines ->
                        dbExplorerState = when (step) {
                            MariaDbExplorerStep.LIST_DATABASES -> {
                                val dbs = MariaDbBatchParser.parseDatabasesFromLogLinesAsync(finalLines)
                                dbExplorerState.copy(databases = dbs, activeOperation = null)
                            }
                            MariaDbExplorerStep.LIST_TABLES -> {
                                val tables = MariaDbBatchParser.parseTablesFromLogLinesAsync(finalLines)
                                val updatedTables = LinkedHashMap(dbExplorerState.tablesByDb)
                                if (database != null) {
                                    updatedTables[database] = tables
                                }
                                dbExplorerState.copy(tablesByDb = updatedTables, activeOperation = null)
                            }
                            MariaDbExplorerStep.LIST_COLUMNS -> {
                                val cols = MariaDbBatchParser.parseColumnsFromLogLinesAsync(finalLines)
                                val updatedCols = LinkedHashMap(dbExplorerState.columnsByTable)
                                if (table != null) {
                                    updatedCols[DbExplorerCaps.tableKey(database, table)] = cols
                                }
                                dbExplorerState.copy(columnsByTable = updatedCols, activeOperation = null)
                            }
                            MariaDbExplorerStep.PREVIEW_TABLE -> {
                                val preview = if (table != null) {
                                    MariaDbBatchParser.parsePreviewFromLogLinesAsync(finalLines, database, table)
                                } else {
                                    null
                                }
                                dbExplorerState.copy(preview = preview, activeOperation = null)
                            }
                        }
                    },
                )
            } catch (ce: CancellationException) {
                credSidecar?.let { s ->
                    withContext(NonCancellable + Dispatchers.IO) { s.cleanup() }
                }
                throw ce
            } catch (e: Exception) {
                credSidecar?.let { s ->
                    withContext(NonCancellable + Dispatchers.IO) { s.cleanup() }
                }
                val msg = e.message ?: e::class.java.simpleName
                dbExplorerState = dbExplorerState.copy(activeOperation = null, lastError = msg)
                snackbarHostState.showSnackbar(msg)
            } finally {
                if (!handedOff && runningJob === prepJob) {
                    runningJob = null
                }
            }
        }
        runningJob = prepJob
    }


    fun triggerSqliteExplorerStep(
        step: SqliteExplorerStep,
        database: String?,
        table: String?,
    ) {
        try {
            ToolExecutionGuard.requireInstalled(manifest, isModuleInstalledCheck)
        } catch (exception: ModuleNotInstalledException) {
            scope.launch {
                snackbarHostState.showSnackbar(
                    exception.message ?: resources.getString(R.string.module_not_installed_banner)
                )
            }
            return
        }
        if (!isRootfsReady) {
            scope.launch {
                snackbarHostState.showSnackbar(resources.getString(R.string.form_runtime_required))
            }
            return
        }
        if (!VisualExplorerUiPolicy.canTriggerSqliteExplorerStep(
                isRunning = runningJob?.isActive == true,
                step = step,
                database = database,
                table = table,
                isInstalled = isInstalled,
                isInteractiveSessionRunning = isInteractiveRunning,
            )
        ) {
            return
        }

        val capturedConnectionKey = currentDbConnectionKey
        val cmdArgv = try {
            SqliteActionBuilder.buildCommand(
                manifest = manifest,
                formValues = formState.values,
                step = step,
                database = database,
                table = table,
                isInstalled = isModuleInstalledCheck,
            )
        } catch (e: Exception) {
            val msg = e.message ?: e::class.java.simpleName
            dbExplorerState = dbExplorerState.copy(activeOperation = null, lastError = msg)
            scope.launch { snackbarHostState.showSnackbar(msg) }
            return
        }

        val opLabel = when (step) {
            SqliteExplorerStep.LIST_DATABASES -> resources.getString(R.string.explorer_sqlmap_list_dbs)
            SqliteExplorerStep.LIST_TABLES -> "${resources.getString(R.string.explorer_sqlmap_tables)}: $database"
            SqliteExplorerStep.LIST_COLUMNS -> "${resources.getString(R.string.explorer_sqlmap_columns)}: $table"
            SqliteExplorerStep.PREVIEW_TABLE -> "${resources.getString(R.string.explorer_db_preview_50)}: $table"
        }
        dbExplorerState = dbExplorerState.copy(
            selectedDatabase = when (step) {
                SqliteExplorerStep.LIST_DATABASES -> null
                SqliteExplorerStep.LIST_TABLES,
                SqliteExplorerStep.LIST_COLUMNS,
                SqliteExplorerStep.PREVIEW_TABLE,
                -> database
            },
            selectedTable = when (step) {
                SqliteExplorerStep.LIST_DATABASES,
                SqliteExplorerStep.LIST_TABLES,
                -> null
                SqliteExplorerStep.LIST_COLUMNS,
                SqliteExplorerStep.PREVIEW_TABLE,
                -> table
            },
            activeOperation = opLabel,
            lastError = null,
        )

        launchStandardProcess(
            argv = cmdArgv,
            enableNmapSidecar = false,
            isSameConnection = { VisualExplorerUiPolicy.dbConnectionKey(formState.values, manifest.id) == capturedConnectionKey },
            onFinished = { finalLines ->
                dbExplorerState = when (step) {
                    SqliteExplorerStep.LIST_DATABASES -> {
                        val dbs = SqliteJsonParser.parseDatabasesFromLogLinesAsync(finalLines)
                        dbExplorerState.copy(databases = dbs, activeOperation = null)
                    }
                    SqliteExplorerStep.LIST_TABLES -> {
                        val tables = SqliteJsonParser.parseTablesFromLogLinesAsync(finalLines)
                        val updatedTables = LinkedHashMap(dbExplorerState.tablesByDb)
                        if (database != null) {
                            updatedTables[database] = tables
                        }
                        dbExplorerState.copy(tablesByDb = updatedTables, activeOperation = null)
                    }
                    SqliteExplorerStep.LIST_COLUMNS -> {
                        val cols = SqliteJsonParser.parseColumnsFromLogLinesAsync(finalLines)
                        val updatedCols = LinkedHashMap(dbExplorerState.columnsByTable)
                        if (table != null) {
                            updatedCols[DbExplorerCaps.tableKey(database, table)] = cols
                        }
                        dbExplorerState.copy(columnsByTable = updatedCols, activeOperation = null)
                    }
                    SqliteExplorerStep.PREVIEW_TABLE -> {
                        val preview = if (table != null) {
                            SqliteJsonParser.parseTablePreviewFromLogLinesAsync(finalLines, database, table)
                        } else {
                            null
                        }
                        dbExplorerState.copy(preview = preview, activeOperation = null)
                    }
                }
            },
        )
    }

    fun triggerPostgresExplorerStep(
        step: PostgresExplorerStep,
        database: String?,
        table: String?,
    ) {
        try {
            ToolExecutionGuard.requireInstalled(manifest, isModuleInstalledCheck)
        } catch (exception: ModuleNotInstalledException) {
            scope.launch {
                snackbarHostState.showSnackbar(
                    exception.message ?: resources.getString(R.string.module_not_installed_banner)
                )
            }
            return
        }
        if (!isRootfsReady) {
            scope.launch {
                snackbarHostState.showSnackbar(resources.getString(R.string.form_runtime_required))
            }
            return
        }
        if (!VisualExplorerUiPolicy.canTriggerPostgresExplorerStep(
                isRunning = runningJob?.isActive == true,
                step = step,
                database = database,
                table = table,
                isInstalled = isInstalled,
                isInteractiveSessionRunning = isInteractiveRunning,
            )
        ) {
            return
        }

        val capturedConnectionKey = currentDbConnectionKey
        val passwordSnapshot = credentialPassword
        val baseValues = formState.values
        val opLabel = when (step) {
            PostgresExplorerStep.LIST_DATABASES -> resources.getString(R.string.explorer_sqlmap_list_dbs)
            PostgresExplorerStep.LIST_TABLES -> "${resources.getString(R.string.explorer_sqlmap_tables)}: $database"
            PostgresExplorerStep.LIST_COLUMNS -> "${resources.getString(R.string.explorer_sqlmap_columns)}: $table"
            PostgresExplorerStep.PREVIEW_TABLE -> "${resources.getString(R.string.explorer_db_preview_50)}: $table"
        }

        dbExplorerState = dbExplorerState.copy(
            selectedDatabase = when (step) {
                PostgresExplorerStep.LIST_DATABASES -> null
                PostgresExplorerStep.LIST_TABLES,
                PostgresExplorerStep.LIST_COLUMNS,
                PostgresExplorerStep.PREVIEW_TABLE,
                -> database
            },
            selectedTable = when (step) {
                PostgresExplorerStep.LIST_DATABASES,
                PostgresExplorerStep.LIST_TABLES,
                -> null
                PostgresExplorerStep.LIST_COLUMNS,
                PostgresExplorerStep.PREVIEW_TABLE,
                -> table
            },
            activeOperation = opLabel,
            lastError = null,
        )

        val host = (baseValues["host"] as? String).orEmpty().trim()
        val port = (baseValues["port"] as? String)?.trim()?.toIntOrNull()
        val user = (baseValues["user"] as? String).orEmpty().trim()
        val dbForPgPass = when (step) {
            PostgresExplorerStep.LIST_DATABASES -> null
            else -> database?.takeIf { it.isNotBlank() }
        }

        var prepJob: Job? = null
        prepJob = scope.launch {
            var pgPassSidecar: PgPassFileSidecar? = null
            var handedOff = false
            try {
                if (passwordSnapshot.isNotEmpty()) {
                    pgPassSidecar = withContext(Dispatchers.IO) {
                        PgPassFileSidecar.create(
                            rootfsDir = rootfsDir,
                            host = host,
                            port = port,
                            database = dbForPgPass,
                            username = user,
                            password = passwordSnapshot,
                        )
                    }
                }
                val invocation = PostgresActionBuilder.buildInvocation(
                    manifest = manifest,
                    baseValues = baseValues,
                    executionMode = executionMode,
                    step = step,
                    database = database,
                    table = table,
                    pgPassSidecar = pgPassSidecar,
                    hasPassword = passwordSnapshot.isNotEmpty(),
                    isInstalled = isModuleInstalledCheck,
                )
                val sidecarToClose = pgPassSidecar
                pgPassSidecar = null
                handedOff = true
                if (runningJob === prepJob) {
                    runningJob = null
                }
                launchStandardProcess(
                    argv = invocation.argv,
                    enableNmapSidecar = false,
                    extraEnvironment = invocation.extraEnvironment,
                    onCleanupSidecar = sidecarToClose?.let { s -> { s.cleanup() } },
                    isSameConnection = { VisualExplorerUiPolicy.dbConnectionKey(formState.values, manifest.id) == capturedConnectionKey },
                    onFinished = { finalLines ->
                        dbExplorerState = when (step) {
                            PostgresExplorerStep.LIST_DATABASES -> {
                                val dbs = PostgresDelimitedParser.parseDatabasesFromLogLinesAsync(finalLines)
                                dbExplorerState.copy(databases = dbs, activeOperation = null)
                            }
                            PostgresExplorerStep.LIST_TABLES -> {
                                val tables = PostgresDelimitedParser.parseTablesFromLogLinesAsync(finalLines)
                                val updatedTables = LinkedHashMap(dbExplorerState.tablesByDb)
                                if (database != null) {
                                    updatedTables[database] = tables
                                }
                                dbExplorerState.copy(tablesByDb = updatedTables, activeOperation = null)
                            }
                            PostgresExplorerStep.LIST_COLUMNS -> {
                                val cols = PostgresDelimitedParser.parseColumnsFromLogLinesAsync(finalLines)
                                val updatedCols = LinkedHashMap(dbExplorerState.columnsByTable)
                                if (table != null) {
                                    updatedCols[DbExplorerCaps.tableKey(database, table)] = cols
                                }
                                dbExplorerState.copy(columnsByTable = updatedCols, activeOperation = null)
                            }
                            PostgresExplorerStep.PREVIEW_TABLE -> {
                                val preview = if (table != null) {
                                    PostgresDelimitedParser.parseTablePreviewFromLogLinesAsync(finalLines, database, table)
                                } else {
                                    null
                                }
                                dbExplorerState.copy(preview = preview, activeOperation = null)
                            }
                        }
                    },
                )
            } catch (ce: CancellationException) {
                pgPassSidecar?.let { s ->
                    withContext(NonCancellable + Dispatchers.IO) { s.cleanup() }
                }
                throw ce
            } catch (e: Exception) {
                pgPassSidecar?.let { s ->
                    withContext(NonCancellable + Dispatchers.IO) { s.cleanup() }
                }
                val msg = e.message ?: e::class.java.simpleName
                dbExplorerState = dbExplorerState.copy(activeOperation = null, lastError = msg)
                snackbarHostState.showSnackbar(msg)
            } finally {
                if (!handedOff && runningJob === prepJob) {
                    runningJob = null
                }
            }
        }
        runningJob = prepJob
    }


    fun triggerSftpBrowse(pathSegments: List<String>) {
        try {
            ToolExecutionGuard.requireInstalled(manifest, isModuleInstalledCheck)
        } catch (exception: ModuleNotInstalledException) {
            scope.launch {
                snackbarHostState.showSnackbar(
                    exception.message ?: resources.getString(R.string.module_not_installed_banner)
                )
            }
            return
        }
        if (!isRootfsReady) {
            scope.launch {
                snackbarHostState.showSnackbar(resources.getString(R.string.form_runtime_required))
            }
            return
        }
        if (!VisualExplorerUiPolicy.canTriggerFileExplorerAction(
                isRunning = runningJob?.isActive == true,
                isInstalled = isInstalled,
                isInteractiveSessionRunning = isInteractiveRunning,
            )
        ) {
            return
        }

        val capturedConnectionKey = currentSmbConnectionKey
        val baseValues = formState.values
        val passwordSnapshot = credentialPassword
        val opLabel = if (pathSegments.isEmpty()) {
            resources.getString(R.string.explorer_sftp_list_files)
        } else {
            pathSegments.joinToString("/")
        }
        fileExplorerState = fileExplorerState.copy(
            selectedShare = null,
            currentPath = pathSegments,
            activeOperation = opLabel,
            lastError = null,
        )
        sftpAuthInteractiveHint = null

        var prepJob: Job? = null
        prepJob = scope.launch {
            var batchSidecar: SftpBatchFileSidecar? = null
            var askpassSidecar: SftpAskpassSidecar? = null
            var handedOff = false
            try {
                val batchLines = SftpActionBuilder.buildListDirectoryBatchLines(pathSegments)
                batchSidecar = withContext(Dispatchers.IO) {
                    SftpBatchFileSidecar.create(rootfsDir, batchLines)
                }
                if (passwordSnapshot.isNotEmpty()) {
                    askpassSidecar = withContext(Dispatchers.IO) {
                        SftpAskpassSidecar.create(rootfsDir, passwordSnapshot)
                    }
                }
                val cmdArgv = SftpActionBuilder.buildListDirectoryCommand(
                    manifest = manifest,
                    baseValues = baseValues,
                    batchSidecar = batchSidecar,
                    isInstalled = isModuleInstalledCheck,
                    useAskpass = askpassSidecar != null,
                )
                val extraEnv = askpassSidecar?.buildEnvironment().orEmpty()
                val batchToClose = batchSidecar
                val askpassToClose = askpassSidecar
                batchSidecar = null
                askpassSidecar = null
                handedOff = true
                if (runningJob === prepJob) {
                    runningJob = null
                }
                launchStandardProcess(
                    argv = cmdArgv,
                    enableNmapSidecar = false,
                    extraEnvironment = extraEnv,
                    onCleanupSidecar = {
                        batchToClose.cleanup()
                        askpassToClose?.cleanup()
                    },
                    isSameConnection = {
                        VisualExplorerUiPolicy.fileConnectionKey(manifest.id, formState.values, smbDomain) == capturedConnectionKey
                    },
                    onFinished = { finalLines ->
                        val parsed = SftpListParser.parseLogLinesAsync(finalLines)
                        fileExplorerState = fileExplorerState.copy(
                            entries = parsed.entries,
                            truncated = parsed.truncated,
                            activeOperation = null,
                        )
                        sftpAuthInteractiveHint = if (parsed.authRequiresInteractiveHint) {
                            resources.getString(R.string.explorer_sftp_auth_interactive_hint)
                        } else {
                            null
                        }
                    },
                )
            } catch (ce: CancellationException) {
                val b = batchSidecar
                val a = askpassSidecar
                withContext(NonCancellable + Dispatchers.IO) {
                    b?.cleanup()
                    a?.cleanup()
                }
                throw ce
            } catch (e: Exception) {
                val b = batchSidecar
                val a = askpassSidecar
                withContext(NonCancellable + Dispatchers.IO) {
                    b?.cleanup()
                    a?.cleanup()
                }
                val msg = e.message ?: e::class.java.simpleName
                fileExplorerState = fileExplorerState.copy(activeOperation = null, lastError = msg)
                snackbarHostState.showSnackbar(msg)
            } finally {
                if (!handedOff && runningJob === prepJob) {
                    runningJob = null
                }
            }
        }
        runningJob = prepJob
    }


    fun triggerSmbBrowse(
        share: String?,
        pathSegments: List<String>,
    ) {
        try {
            ToolExecutionGuard.requireInstalled(manifest, isModuleInstalledCheck)
        } catch (exception: ModuleNotInstalledException) {
            scope.launch {
                snackbarHostState.showSnackbar(
                    exception.message ?: resources.getString(R.string.module_not_installed_banner)
                )
            }
            return
        }
        if (!isRootfsReady) {
            scope.launch {
                snackbarHostState.showSnackbar(resources.getString(R.string.form_runtime_required))
            }
            return
        }
        if (!VisualExplorerUiPolicy.canTriggerFileExplorerAction(
                isRunning = runningJob?.isActive == true,
                isInstalled = isInstalled,
                isInteractiveSessionRunning = isInteractiveRunning,
            )
        ) {
            return
        }

        if (share != null && !SmbPathValidator.isSafeShareName(share)) {
            scope.launch {
                snackbarHostState.showSnackbar(
                    SmbPathValidator.unsafeReasonForShare(share)
                        ?: resources.getString(R.string.explorer_files_unsafe_name)
                )
            }
            return
        }

        val capturedConnectionKey = currentSmbConnectionKey
        val host = (formState.values["list_host"] as? String).orEmpty().trim()
        val port = (formState.values["port"] as? String)?.trim()?.toIntOrNull()
        val user = (formState.values["user"] as? String)?.trim().orEmpty()
        val passwordSnapshot = credentialPassword
        val domainSnapshot = smbDomain.trim()
        val noPassSnapshot = smbNoPass

        val opLabel = if (share == null) {
            resources.getString(R.string.explorer_files_list_shares)
        } else {
            "//$host/$share" + if (pathSegments.isEmpty()) "" else "/${pathSegments.joinToString("/")}"
        }
        fileExplorerState = fileExplorerState.copy(
            selectedShare = share,
            currentPath = pathSegments,
            activeOperation = opLabel,
            lastError = null,
        )
        if (!share.isNullOrBlank()) {
            smbShareName = share
        }

        var prepJob: Job? = null
        prepJob = scope.launch {
            var authSidecar: SmbAuthFileSidecar? = null
            var handedOff = false
            try {
                if (!noPassSnapshot && user.isNotBlank() && (passwordSnapshot.isNotEmpty() || domainSnapshot.isNotBlank())) {
                    authSidecar = withContext(Dispatchers.IO) {
                        SmbAuthFileSidecar.create(
                            rootfsDir = rootfsDir,
                            username = user,
                            password = passwordSnapshot,
                            domain = domainSnapshot.ifBlank { null },
                        )
                    }
                }
                val cmdArgv = if (share == null) {
                    SmbClientActionBuilder.buildListSharesCommand(
                        host = host,
                        port = port,
                        noPass = noPassSnapshot,
                        user = user.ifBlank { null },
                        authSidecar = authSidecar,
                    )
                } else {
                    SmbClientActionBuilder.buildListDirectoryCommand(
                        host = host,
                        share = share,
                        pathSegments = pathSegments,
                        port = port,
                        noPass = noPassSnapshot,
                        user = user.ifBlank { null },
                        authSidecar = authSidecar,
                    )
                }
                val sidecarToClose = authSidecar
                authSidecar = null
                handedOff = true
                if (runningJob === prepJob) {
                    runningJob = null
                }
                launchStandardProcess(
                    argv = cmdArgv,
                    enableNmapSidecar = false,
                    onCleanupSidecar = sidecarToClose?.let { s -> { s.cleanup() } },
                    isSameConnection = { VisualExplorerUiPolicy.smbConnectionKey(formState.values, smbDomain) == capturedConnectionKey },
                    onFinished = { finalLines ->
                        fileExplorerState = if (share == null) {
                            val shares = SmbClientParser.parseSharesFromLogLinesAsync(finalLines)
                            fileExplorerState.copy(shares = shares, activeOperation = null)
                        } else {
                            val listing = SmbClientParser.parseDirectoryListingFromLogLinesAsync(finalLines)
                            fileExplorerState.copy(
                                entries = listing.entries,
                                truncated = listing.truncated,
                                activeOperation = null,
                            )
                        }
                    },
                )
            } catch (ce: CancellationException) {
                authSidecar?.let { s ->
                    withContext(NonCancellable + Dispatchers.IO) { s.cleanup() }
                }
                throw ce
            } catch (e: Exception) {
                authSidecar?.let { s ->
                    withContext(NonCancellable + Dispatchers.IO) { s.cleanup() }
                }
                val msg = e.message ?: e::class.java.simpleName
                fileExplorerState = fileExplorerState.copy(activeOperation = null, lastError = msg)
                snackbarHostState.showSnackbar(msg)
            } finally {
                if (!handedOff && runningJob === prepJob) {
                    runningJob = null
                }
            }
        }
        runningJob = prepJob
    }

    val uploadDocumentLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument(),
    ) { uri ->
        if (uri == null || !isFileExplorer) return@rememberLauncherForActivityResult
        try {
            ToolExecutionGuard.requireInstalled(manifest, isModuleInstalledCheck)
        } catch (exception: ModuleNotInstalledException) {
            scope.launch {
                snackbarHostState.showSnackbar(
                    exception.message ?: resources.getString(R.string.module_not_installed_banner)
                )
            }
            return@rememberLauncherForActivityResult
        }
        if (!isRootfsReady) {
            scope.launch {
                snackbarHostState.showSnackbar(resources.getString(R.string.form_runtime_required))
            }
            return@rememberLauncherForActivityResult
        }
        val anyActiveUpload = InteractiveSessionUiPolicy.isAnyExecutionActive(
            isInteractiveRunning = isInteractiveRunning,
            isStandardJobActive = runningJob?.isActive == true,
        )
        val canConnectFileAction = if (isSftp) {
            !(formState.values["host"] as? String).isNullOrBlank()
        } else {
            !(formState.values["list_host"] as? String).isNullOrBlank()
        }
        val share = fileExplorerState.selectedShare
        if (!VisualExplorerUiPolicy.canTriggerFileExplorerUpload(
                isRunning = anyActiveUpload,
                isInstalled = isInstalled,
                canConnect = canConnectFileAction,
                skipShares = isSftp,
                selectedShare = share,
                isInteractiveSessionRunning = isInteractiveRunning,
            )
        ) {
            return@rememberLauncherForActivityResult
        }

        val capturedConnectionKey = currentSmbConnectionKey
        val pathSegments = fileExplorerState.currentPath
        val baseValuesSnapshot = formState.values
        val passwordSnapshot = credentialPassword
        val domainSnapshot = smbDomain.trim()
        val noPassSnapshot = smbNoPass
        val smbHost = (baseValuesSnapshot["list_host"] as? String).orEmpty().trim()
        val smbPort = (baseValuesSnapshot["port"] as? String)?.trim()?.toIntOrNull()
        val smbUserSnapshot = (baseValuesSnapshot["user"] as? String)?.trim().orEmpty()

        lastRunWasInteractive = false
        scopedRetainedState?.lastRunWasInteractive = false
        fileExplorerState = fileExplorerState.copy(
            activeOperation = resources.getString(R.string.explorer_files_uploading),
            lastError = null,
        )

        var uploadJob: Job? = null
        uploadJob = scope.launch {
            val stagedRef = AtomicReference<StagedRemoteUpload?>(null)
            var batchSidecar: SftpBatchFileSidecar? = null
            var askpassSidecar: SftpAskpassSidecar? = null
            var authSidecar: SmbAuthFileSidecar? = null
            var lastExitCode: Int? = null
            var uploadSucceeded = false

            try {
                val staged = workspaceFileRepository.stageRemoteUploadFromUri(
                    context = context,
                    uri = uri,
                    validateRemoteFileName = if (isSftp) {
                        SftpPathValidator::validatePathSegment
                    } else {
                        SmbPathValidator::validatePathSegment
                    },
                    maxBytes = RemoteFileExplorerCaps.MAX_UPLOAD_BYTES,
                    onStaged = { stagedRef.set(it) },
                )
                stagedRef.set(staged)
                fileExplorerState = fileExplorerState.copy(
                    activeOperation = resources.getString(R.string.explorer_files_uploading),
                    lastError = null,
                )

                val argv: List<String>
                val extraEnv: Map<String, String>
                if (isSftp) {
                    val batchLines = SftpActionBuilder.buildUploadBatchLines(
                        currentPath = pathSegments,
                        stagedGuestPath = staged.sidecar.guestFilePath,
                        remoteFileName = staged.remoteFileName,
                    )
                    batchSidecar = withContext(Dispatchers.IO) {
                        SftpBatchFileSidecar.create(rootfsDir, batchLines)
                    }
                    if (passwordSnapshot.isNotEmpty()) {
                        askpassSidecar = withContext(Dispatchers.IO) {
                            SftpAskpassSidecar.create(rootfsDir, passwordSnapshot)
                        }
                    }
                    argv = SftpActionBuilder.buildUploadCommand(
                        manifest = manifest,
                        baseValues = baseValuesSnapshot,
                        batchSidecar = batchSidecar,
                        isInstalled = isModuleInstalledCheck,
                        useAskpass = askpassSidecar != null,
                    )
                    extraEnv = askpassSidecar?.buildEnvironment().orEmpty()
                } else {
                    if (!noPassSnapshot && smbUserSnapshot.isNotBlank() &&
                        (passwordSnapshot.isNotEmpty() || domainSnapshot.isNotBlank())
                    ) {
                        authSidecar = withContext(Dispatchers.IO) {
                            SmbAuthFileSidecar.create(
                                rootfsDir = rootfsDir,
                                username = smbUserSnapshot,
                                password = passwordSnapshot,
                                domain = domainSnapshot.ifBlank { null },
                            )
                        }
                    }
                    argv = SmbClientActionBuilder.buildUploadCommand(
                        host = smbHost,
                        share = share.orEmpty(),
                        pathSegments = pathSegments,
                        stagedGuestPath = staged.sidecar.guestFilePath,
                        remoteFileName = staged.remoteFileName,
                        port = smbPort,
                        noPass = noPassSnapshot,
                        user = smbUserSnapshot.ifBlank { null },
                        authSidecar = authSidecar,
                    )
                    extraEnv = emptyMap()
                }

                logStore.clear()
                outputDirty.set(false)
                outputLines = emptyList()

                val config = ExecutionConfig(
                    mode = executionMode,
                    workingDirectory = ExecutionConfig.DEFAULT_WORKING_DIRECTORY,
                    rootfsPath = withContext(Dispatchers.IO) { rootfsDir.canonicalPath },
                    extraEnvironment = extraEnv,
                )
                executionBackend.execute(argv, config, logStore).collect { event ->
                    if (event is ExecutionEvent.Exited) {
                        lastExitCode = event.exitCode
                        logStore.append(
                            LogLine(
                                timestampMs = System.currentTimeMillis(),
                                stream = StreamType.SYSTEM,
                                text = resources.getString(R.string.form_exit_code, event.exitCode),
                            )
                        )
                    }
                }
                outputLines = logStore.snapshot()

                if (lastExitCode == 0) {
                    uploadSucceeded = true
                } else {
                    val detail = resources.getString(R.string.form_exit_code, lastExitCode ?: -1)
                    val msg = resources.getString(R.string.explorer_files_upload_failed, detail)
                    fileExplorerState = fileExplorerState.copy(lastError = msg)
                    snackbarHostState.showSnackbar(msg)
                }
            } catch (ce: CancellationException) {
                throw ce
            } catch (_: RemoteUploadTooLargeException) {
                val msg = resources.getString(R.string.explorer_files_upload_too_large)
                fileExplorerState = fileExplorerState.copy(lastError = msg)
                snackbarHostState.showSnackbar(msg)
            } catch (e: Exception) {
                val detail = e.message ?: e::class.java.simpleName
                val msg = resources.getString(R.string.explorer_files_upload_failed, detail)
                fileExplorerState = fileExplorerState.copy(lastError = msg)
                snackbarHostState.showSnackbar(msg)
            } finally {
                withContext(NonCancellable + Dispatchers.IO) {
                    stagedRef.get()?.sidecar?.cleanup()
                    batchSidecar?.cleanup()
                    askpassSidecar?.cleanup()
                    authSidecar?.cleanup()
                }
                if (runningJob === uploadJob) {
                    runningJob = null
                    fileExplorerState = fileExplorerState.copy(activeOperation = null)
                }
            }

            if (uploadSucceeded) {
                val uploadedName = stagedRef.get()?.remoteFileName
                if (uploadedName != null) {
                    scope.launch {
                        snackbarHostState.showSnackbar(
                            resources.getString(R.string.explorer_files_upload_succeeded, uploadedName)
                        )
                    }
                }
                if (VisualExplorerUiPolicy.fileConnectionKey(manifest.id, formState.values, smbDomain) ==
                    capturedConnectionKey
                ) {
                    if (isSftp) {
                        triggerSftpBrowse(pathSegments = pathSegments)
                    } else if (!share.isNullOrBlank()) {
                        triggerSmbBrowse(share = share, pathSegments = pathSegments)
                    }
                }
            }
        }
        runningJob = uploadJob
    }

    fun triggerRemoteDelete(request: PendingFileDeleteRequest) {
        try {
            ToolExecutionGuard.requireInstalled(manifest, isModuleInstalledCheck)
        } catch (exception: ModuleNotInstalledException) {
            scope.launch {
                snackbarHostState.showSnackbar(
                    exception.message ?: resources.getString(R.string.module_not_installed_banner)
                )
            }
            return
        }
        if (!isRootfsReady) {
            scope.launch {
                snackbarHostState.showSnackbar(resources.getString(R.string.form_runtime_required))
            }
            return
        }
        val anyActive = InteractiveSessionUiPolicy.isAnyExecutionActive(
            isInteractiveRunning = isInteractiveRunning,
            isStandardJobActive = runningJob?.isActive == true,
        )
        val canConnectFileAction = if (isSftp) {
            !(formState.values["host"] as? String).isNullOrBlank()
        } else {
            !(formState.values["list_host"] as? String).isNullOrBlank()
        }
        if (!VisualExplorerUiPolicy.canTriggerFileExplorerDelete(
                isRunning = anyActive,
                isInstalled = isInstalled,
                canConnect = canConnectFileAction,
                skipShares = isSftp,
                selectedShare = request.share,
                entry = request.entry,
                isInteractiveSessionRunning = isInteractiveRunning,
            )
        ) {
            return
        }

        val capturedConnectionKey = currentSmbConnectionKey
        val baseValuesSnapshot = formState.values
        val passwordSnapshot = credentialPassword
        val domainSnapshot = smbDomain.trim()
        val noPassSnapshot = smbNoPass
        val smbHost = (baseValuesSnapshot["list_host"] as? String).orEmpty().trim()
        val smbPort = (baseValuesSnapshot["port"] as? String)?.trim()?.toIntOrNull()
        val smbUserSnapshot = (baseValuesSnapshot["user"] as? String)?.trim().orEmpty()

        lastRunWasInteractive = false
        scopedRetainedState?.lastRunWasInteractive = false
        fileExplorerState = fileExplorerState.copy(
            activeOperation = resources.getString(R.string.explorer_files_deleting, request.entry.name),
            lastError = null,
        )

        var deleteJob: Job? = null
        deleteJob = scope.launch {
            var batchSidecar: SftpBatchFileSidecar? = null
            var askpassSidecar: SftpAskpassSidecar? = null
            var authSidecar: SmbAuthFileSidecar? = null
            var lastExitCode: Int? = null
            var deleteSucceeded = false

            try {
                val argv: List<String>
                val extraEnv: Map<String, String>
                if (isSftp) {
                    val batchLines = SftpActionBuilder.buildDeleteBatchLines(
                        currentPath = request.pathSegments,
                        entryName = request.entry.name,
                        isDirectory = request.entry.isDirectory,
                    )
                    batchSidecar = withContext(Dispatchers.IO) {
                        SftpBatchFileSidecar.create(rootfsDir, batchLines)
                    }
                    if (passwordSnapshot.isNotEmpty()) {
                        askpassSidecar = withContext(Dispatchers.IO) {
                            SftpAskpassSidecar.create(rootfsDir, passwordSnapshot)
                        }
                    }
                    argv = SftpActionBuilder.buildDeleteCommand(
                        manifest = manifest,
                        baseValues = baseValuesSnapshot,
                        batchSidecar = batchSidecar,
                        isInstalled = isModuleInstalledCheck,
                        useAskpass = askpassSidecar != null,
                    )
                    extraEnv = askpassSidecar?.buildEnvironment().orEmpty()
                } else {
                    if (!noPassSnapshot && smbUserSnapshot.isNotBlank() &&
                        (passwordSnapshot.isNotEmpty() || domainSnapshot.isNotBlank())
                    ) {
                        authSidecar = withContext(Dispatchers.IO) {
                            SmbAuthFileSidecar.create(
                                rootfsDir = rootfsDir,
                                username = smbUserSnapshot,
                                password = passwordSnapshot,
                                domain = domainSnapshot.ifBlank { null },
                            )
                        }
                    }
                    argv = SmbClientActionBuilder.buildDeleteCommand(
                        host = smbHost,
                        share = request.share.orEmpty(),
                        pathSegments = request.pathSegments,
                        entryName = request.entry.name,
                        isDirectory = request.entry.isDirectory,
                        port = smbPort,
                        noPass = noPassSnapshot,
                        user = smbUserSnapshot.ifBlank { null },
                        authSidecar = authSidecar,
                    )
                    extraEnv = emptyMap()
                }

                logStore.clear()
                outputDirty.set(false)
                outputLines = emptyList()

                val config = ExecutionConfig(
                    mode = executionMode,
                    workingDirectory = ExecutionConfig.DEFAULT_WORKING_DIRECTORY,
                    rootfsPath = withContext(Dispatchers.IO) { rootfsDir.canonicalPath },
                    extraEnvironment = extraEnv,
                )
                executionBackend.execute(argv, config, logStore).collect { event ->
                    if (event is ExecutionEvent.Exited) {
                        lastExitCode = event.exitCode
                        logStore.append(
                            LogLine(
                                timestampMs = System.currentTimeMillis(),
                                stream = StreamType.SYSTEM,
                                text = resources.getString(R.string.form_exit_code, event.exitCode),
                            )
                        )
                    }
                }
                val finalLines = logStore.snapshot()
                outputLines = finalLines

                if (lastExitCode == 0) {
                    deleteSucceeded = true
                } else {
                    val isDirNotEmpty = request.entry.isDirectory && finalLines.any { line ->
                        val lower = line.text.lowercase()
                        "directory_not_empty" in lower || "not empty" in lower
                    }
                    val detail = if (isDirNotEmpty) {
                        resources.getString(R.string.explorer_files_delete_dir_not_empty)
                    } else {
                        resources.getString(R.string.form_exit_code, lastExitCode ?: -1)
                    }
                    val msg = resources.getString(R.string.explorer_files_delete_failed, detail)
                    fileExplorerState = fileExplorerState.copy(lastError = msg)
                    snackbarHostState.showSnackbar(msg)
                }
            } catch (ce: CancellationException) {
                throw ce
            } catch (e: Exception) {
                val detail = e.message ?: e::class.java.simpleName
                val msg = resources.getString(R.string.explorer_files_delete_failed, detail)
                fileExplorerState = fileExplorerState.copy(lastError = msg)
                snackbarHostState.showSnackbar(msg)
            } finally {
                withContext(NonCancellable + Dispatchers.IO) {
                    batchSidecar?.cleanup()
                    askpassSidecar?.cleanup()
                    authSidecar?.cleanup()
                }
                if (runningJob === deleteJob) {
                    runningJob = null
                    fileExplorerState = fileExplorerState.copy(activeOperation = null)
                }
            }

            if (deleteSucceeded) {
                scope.launch {
                    snackbarHostState.showSnackbar(
                        resources.getString(R.string.explorer_files_delete_succeeded, request.entry.name)
                    )
                }
                if (VisualExplorerUiPolicy.fileConnectionKey(manifest.id, formState.values, smbDomain) ==
                    capturedConnectionKey
                ) {
                    if (isSftp) {
                        triggerSftpBrowse(pathSegments = request.pathSegments)
                    } else if (!request.share.isNullOrBlank()) {
                        triggerSmbBrowse(share = request.share, pathSegments = request.pathSegments)
                    }
                }
            }
        }
        runningJob = deleteJob
    }

    val activeDeleteRequest = pendingDeleteRequest
    if (activeDeleteRequest != null) {
        AlertDialog(
            onDismissRequest = { pendingDeleteRequest = null },
            title = {
                Text(
                    text = stringResource(
                        if (activeDeleteRequest.entry.isDirectory) {
                            R.string.explorer_files_delete_dir_title
                        } else {
                            R.string.explorer_files_delete_file_title
                        }
                    )
                )
            },
            text = {
                Text(
                    text = stringResource(
                        if (activeDeleteRequest.entry.isDirectory) {
                            R.string.explorer_files_delete_dir_body
                        } else {
                            R.string.explorer_files_delete_file_body
                        },
                        activeDeleteRequest.remoteDisplayPath,
                    )
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        pendingDeleteRequest = null
                        triggerRemoteDelete(activeDeleteRequest)
                    },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = MaterialTheme.colorScheme.error,
                        contentColor = MaterialTheme.colorScheme.onError,
                    ),
                ) {
                    Text(text = stringResource(R.string.action_delete))
                }
            },
            dismissButton = {
                TextButton(onClick = { pendingDeleteRequest = null }) {
                    Text(text = stringResource(R.string.action_cancel))
                }
            },
        )
    }

    fun triggerRemoteCreateDirectory(
        context: PendingCreateDirectoryContext,
        dirName: String,
    ) {
        try {
            ToolExecutionGuard.requireInstalled(manifest, isModuleInstalledCheck)
        } catch (exception: ModuleNotInstalledException) {
            scope.launch {
                snackbarHostState.showSnackbar(
                    exception.message ?: resources.getString(R.string.module_not_installed_banner)
                )
            }
            return
        }
        if (!isRootfsReady) {
            scope.launch {
                snackbarHostState.showSnackbar(resources.getString(R.string.form_runtime_required))
            }
            return
        }
        val anyActive = InteractiveSessionUiPolicy.isAnyExecutionActive(
            isInteractiveRunning = isInteractiveRunning,
            isStandardJobActive = runningJob?.isActive == true,
        )
        val canConnectFileAction = if (isSftp) {
            !(formState.values["host"] as? String).isNullOrBlank()
        } else {
            !(formState.values["list_host"] as? String).isNullOrBlank()
        }
        if (!VisualExplorerUiPolicy.canConfirmCreateDirectory(
                isRunning = anyActive,
                isInstalled = isInstalled,
                canConnect = canConnectFileAction,
                skipShares = isSftp,
                selectedShare = context.share,
                dirName = dirName,
                isInteractiveSessionRunning = isInteractiveRunning,
            )
        ) {
            return
        }

        val capturedConnectionKey = currentSmbConnectionKey
        val baseValuesSnapshot = formState.values
        val passwordSnapshot = credentialPassword
        val domainSnapshot = smbDomain.trim()
        val noPassSnapshot = smbNoPass
        val smbHost = (baseValuesSnapshot["list_host"] as? String).orEmpty().trim()
        val smbPort = (baseValuesSnapshot["port"] as? String)?.trim()?.toIntOrNull()
        val smbUserSnapshot = (baseValuesSnapshot["user"] as? String)?.trim().orEmpty()

        lastRunWasInteractive = false
        scopedRetainedState?.lastRunWasInteractive = false
        fileExplorerState = fileExplorerState.copy(
            activeOperation = resources.getString(R.string.explorer_files_creating_dir, dirName),
            lastError = null,
        )

        var createDirJob: Job? = null
        createDirJob = scope.launch {
            val batchSidecarRef = AtomicReference<SftpBatchFileSidecar?>(null)
            val askpassSidecarRef = AtomicReference<SftpAskpassSidecar?>(null)
            val authSidecarRef = AtomicReference<SmbAuthFileSidecar?>(null)
            var lastExitCode: Int? = null
            var createSucceeded = false

            try {
                val argv: List<String>
                val extraEnv: Map<String, String>
                if (isSftp) {
                    val batchLines = SftpActionBuilder.buildCreateDirectoryBatchLines(
                        currentPath = context.pathSegments,
                        dirName = dirName,
                    )
                    val batchSidecar = withContext(Dispatchers.IO) {
                        SftpBatchFileSidecar.create(rootfsDir, batchLines).also(batchSidecarRef::set)
                    }
                    val askpassSidecar = if (passwordSnapshot.isNotEmpty()) {
                        withContext(Dispatchers.IO) {
                            SftpAskpassSidecar.create(rootfsDir, passwordSnapshot).also(askpassSidecarRef::set)
                        }
                    } else {
                        null
                    }
                    argv = SftpActionBuilder.buildCreateDirectoryCommand(
                        manifest = manifest,
                        baseValues = baseValuesSnapshot,
                        batchSidecar = batchSidecar,
                        isInstalled = isModuleInstalledCheck,
                        useAskpass = askpassSidecar != null,
                    )
                    extraEnv = askpassSidecar?.buildEnvironment().orEmpty()
                } else {
                    val authSidecar = if (!noPassSnapshot && smbUserSnapshot.isNotBlank() &&
                        (passwordSnapshot.isNotEmpty() || domainSnapshot.isNotBlank())
                    ) {
                        withContext(Dispatchers.IO) {
                            SmbAuthFileSidecar.create(
                                rootfsDir = rootfsDir,
                                username = smbUserSnapshot,
                                password = passwordSnapshot,
                                domain = domainSnapshot.ifBlank { null },
                            ).also(authSidecarRef::set)
                        }
                    } else {
                        null
                    }
                    argv = SmbClientActionBuilder.buildCreateDirectoryCommand(
                        host = smbHost,
                        share = context.share.orEmpty(),
                        pathSegments = context.pathSegments,
                        dirName = dirName,
                        port = smbPort,
                        noPass = noPassSnapshot,
                        user = smbUserSnapshot.ifBlank { null },
                        authSidecar = authSidecar,
                    )
                    extraEnv = emptyMap()
                }

                logStore.clear()
                outputDirty.set(false)
                outputLines = emptyList()

                val config = ExecutionConfig(
                    mode = executionMode,
                    workingDirectory = ExecutionConfig.DEFAULT_WORKING_DIRECTORY,
                    rootfsPath = withContext(Dispatchers.IO) { rootfsDir.canonicalPath },
                    extraEnvironment = extraEnv,
                )
                executionBackend.execute(argv, config, logStore).collect { event ->
                    if (event is ExecutionEvent.Exited) {
                        lastExitCode = event.exitCode
                        logStore.append(
                            LogLine(
                                timestampMs = System.currentTimeMillis(),
                                stream = StreamType.SYSTEM,
                                text = resources.getString(R.string.form_exit_code, event.exitCode),
                            )
                        )
                    }
                }
                val finalLines = logStore.snapshot()
                outputLines = finalLines

                if (lastExitCode == 0) {
                    createSucceeded = true
                } else {
                    val alreadyExists = finalLines.any { line ->
                        val lower = line.text.lowercase()
                        "already exists" in lower || "object_name_collision" in lower
                    }
                    val detail = if (alreadyExists) {
                        resources.getString(R.string.explorer_files_create_dir_exists)
                    } else {
                        resources.getString(R.string.form_exit_code, lastExitCode ?: -1)
                    }
                    val msg = resources.getString(R.string.explorer_files_create_dir_failed, detail)
                    fileExplorerState = fileExplorerState.copy(lastError = msg)
                    snackbarHostState.showSnackbar(msg)
                }
            } catch (ce: CancellationException) {
                throw ce
            } catch (e: Exception) {
                val detail = e.message ?: e::class.java.simpleName
                val msg = resources.getString(R.string.explorer_files_create_dir_failed, detail)
                fileExplorerState = fileExplorerState.copy(lastError = msg)
                snackbarHostState.showSnackbar(msg)
            } finally {
                withContext(NonCancellable + Dispatchers.IO) {
                    batchSidecarRef.get()?.cleanup()
                    askpassSidecarRef.get()?.cleanup()
                    authSidecarRef.get()?.cleanup()
                }
                if (runningJob === createDirJob) {
                    runningJob = null
                    fileExplorerState = fileExplorerState.copy(activeOperation = null)
                }
            }

            if (createSucceeded) {
                scope.launch {
                    snackbarHostState.showSnackbar(
                        resources.getString(R.string.explorer_files_create_dir_succeeded, dirName)
                    )
                }
                if (VisualExplorerUiPolicy.fileConnectionKey(manifest.id, formState.values, smbDomain) ==
                    capturedConnectionKey
                ) {
                    if (isSftp) {
                        triggerSftpBrowse(pathSegments = context.pathSegments)
                    } else if (!context.share.isNullOrBlank()) {
                        triggerSmbBrowse(share = context.share, pathSegments = context.pathSegments)
                    }
                }
            }
        }
        runningJob = createDirJob
    }

    val activeCreateDirContext = pendingCreateDirContext
    if (activeCreateDirContext != null) {
        val validationError = if (createDirNameInput.isEmpty()) {
            null
        } else {
            VisualExplorerUiPolicy.validateNewDirectoryName(createDirNameInput)
        }
        val anyActiveForCreate = InteractiveSessionUiPolicy.isAnyExecutionActive(
            isInteractiveRunning = isInteractiveRunning,
            isStandardJobActive = runningJob?.isActive == true,
        )
        val canConnectForCreate = if (isSftp) {
            !(formState.values["host"] as? String).isNullOrBlank()
        } else {
            !(formState.values["list_host"] as? String).isNullOrBlank()
        }
        val canConfirmCreate = VisualExplorerUiPolicy.canConfirmCreateDirectory(
            isRunning = anyActiveForCreate,
            isInstalled = isInstalled,
            canConnect = canConnectForCreate,
            skipShares = isSftp,
            selectedShare = activeCreateDirContext.share,
            dirName = createDirNameInput,
            isInteractiveSessionRunning = isInteractiveRunning,
        )
        AlertDialog(
            onDismissRequest = {
                pendingCreateDirContext = null
                createDirNameInput = ""
            },
            title = { Text(text = stringResource(R.string.explorer_files_create_dir_title)) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        text = stringResource(
                            R.string.explorer_files_create_dir_target,
                            activeCreateDirContext.targetDisplayPath,
                        ),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    OutlinedTextField(
                        value = createDirNameInput,
                        onValueChange = { createDirNameInput = it },
                        label = { Text(text = stringResource(R.string.explorer_files_create_dir_label)) },
                        singleLine = true,
                        isError = validationError != null,
                        supportingText = validationError?.let { errorText ->
                            { Text(text = errorText) }
                        },
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
            },
            confirmButton = {
                FilledTonalButton(
                    enabled = canConfirmCreate,
                    onClick = {
                        val dirName = createDirNameInput
                        pendingCreateDirContext = null
                        createDirNameInput = ""
                        triggerRemoteCreateDirectory(activeCreateDirContext, dirName)
                    },
                ) {
                    Text(text = stringResource(R.string.explorer_files_create_dir_confirm))
                }
            },
            dismissButton = {
                TextButton(
                    onClick = {
                        pendingCreateDirContext = null
                        createDirNameInput = ""
                    },
                ) {
                    Text(text = stringResource(R.string.action_cancel))
                }
            },
        )
    }

    fun triggerSqlmapGuidedStep(
        step: SqlmapGuidedStep,
        database: String?,
        table: String?,
    ) {
        try {
            ToolExecutionGuard.requireInstalled(manifest, isModuleInstalledCheck)
        } catch (exception: ModuleNotInstalledException) {
            scope.launch {
                snackbarHostState.showSnackbar(
                    exception.message ?: resources.getString(R.string.module_not_installed_banner)
                )
            }
            return
        }
        if (!isRootfsReady) {
            scope.launch {
                snackbarHostState.showSnackbar(resources.getString(R.string.form_runtime_required))
            }
            return
        }
        if (!VisualExplorerUiPolicy.canTriggerGuidedStep(
                isRunning = runningJob?.isActive == true,
                step = step,
                database = database,
                table = table,
                isInstalled = isInstalled,
            )
        ) {
            return
        }
        val guidedArgv = try {
            SqlmapGuidedActionBuilder.buildCommand(
                manifest = manifest,
                baseValues = formState.values,
                executionMode = executionMode,
                step = step,
                database = database,
                table = table,
            )
        } catch (exception: Exception) {
            scope.launch {
                snackbarHostState.showSnackbar(
                    exception.message ?: resources.getString(R.string.form_runtime_required)
                )
            }
            return
        }
        sqlmapGuidedState = sqlmapGuidedState.copy(
            selectedDatabase = when (step) {
                SqlmapGuidedStep.LIST_DATABASES -> null
                SqlmapGuidedStep.LIST_TABLES,
                SqlmapGuidedStep.LIST_COLUMNS,
                SqlmapGuidedStep.DUMP_PREVIEW,
                -> database
            },
            selectedTable = when (step) {
                SqlmapGuidedStep.LIST_DATABASES,
                SqlmapGuidedStep.LIST_TABLES,
                -> null
                SqlmapGuidedStep.LIST_COLUMNS,
                SqlmapGuidedStep.DUMP_PREVIEW,
                -> table
            },
            activeStep = step,
            activeDisplayCommand = guidedArgv.joinToString(separator = " "),
        )
        launchStandardProcess(
            argv = guidedArgv,
            enableNmapSidecar = false,
            onFinished = { finalLines ->
                val parsed = SqlmapGuidedExplorerParser.parseLogLinesAsync(finalLines)
                sqlmapGuidedState = VisualExplorerUiPolicy.mergeSqlmapResult(
                    current = sqlmapGuidedState,
                    parsed = parsed,
                ).copy(activeStep = null)
            },
        )
    }

    fun startExecution() {
        try {
            ToolExecutionGuard.requireInstalled(manifest, isModuleInstalledCheck)
        } catch (exception: ModuleNotInstalledException) {
            scope.launch {
                snackbarHostState.showSnackbar(
                    exception.message ?: resources.getString(R.string.module_not_installed_banner)
                )
            }
            return
        }
        if (!isRootfsReady) {
            scope.launch {
                snackbarHostState.showSnackbar(resources.getString(R.string.form_runtime_required))
            }
            return
        }
        val runDecision = InteractiveExecutionPolicy.evaluate(
            manifest = manifest,
            formValues = formState.values,
            interactiveToggleEnabled = interactiveToggleEnabled,
        )
        val validatedArgv = try {
            // Re-validate strictly through SafeCommandBuilder (or NucleiCommandPolicy for offline templates) on every Run click.
            if (isNucleiJsonlExplorer) {
                NucleiCommandPolicy.buildArgv(
                    manifest = manifest,
                    values = formState.values,
                    executionMode = executionMode,
                    templatesInstalled = isNucleiTemplatesInstalled,
                )
            } else {
                SafeCommandBuilder.buildForInteractiveMode(
                    manifest = manifest,
                    values = formState.values,
                    executionMode = executionMode,
                    interactiveToggleEnabled = interactiveToggleEnabled,
                )
            }
        } catch (exception: CommandBuildException) {
            scope.launch {
                snackbarHostState.showSnackbar(
                    exception.message ?: resources.getString(R.string.form_runtime_required)
                )
            }
            return
        }

        if (runDecision.useInteractivePty && interactiveSessionManager != null) {
            if (isMariaDb && credentialPassword.isNotEmpty()) {
                if (runningJob?.isActive == true) return
                val pwSnapshot = credentialPassword
                var prepJob: Job? = null
                prepJob = scope.launch {
                    var credSidecar: MariaDbCredentialSidecar? = null
                    try {
                        credSidecar = withContext(Dispatchers.IO) {
                            MariaDbCredentialSidecar.create(rootfsDir, pwSnapshot)
                        }
                        val realArgv = credSidecar.injectIntoArgv(validatedArgv)
                        val displayCmd = MariaDbCredentialSidecar.formatPreviewArgv(validatedArgv)
                            .joinToString(" ")
                        val toClose = credSidecar
                        credSidecar = null
                        interactiveSessionManager.start(
                            manifest = manifest,
                            argv = realArgv,
                            displayCommand = displayCmd,
                            onSessionCleanup = {
                                withContext(NonCancellable + Dispatchers.IO) {
                                    toClose.cleanup()
                                }
                            },
                        )
                        lastRunWasInteractive = true
                    } catch (ce: CancellationException) {
                        credSidecar?.let { s ->
                            withContext(NonCancellable + Dispatchers.IO) { s.cleanup() }
                        }
                        throw ce
                    } catch (e: Exception) {
                        credSidecar?.let { s ->
                            withContext(NonCancellable + Dispatchers.IO) { s.cleanup() }
                        }
                        snackbarHostState.showSnackbar(
                            e.message ?: resources.getString(R.string.module_not_installed_banner)
                        )
                    } finally {
                        if (runningJob === prepJob) {
                            runningJob = null
                        }
                    }
                }
                runningJob = prepJob
                return
            }

            if (isPostgres && credentialPassword.isNotEmpty()) {
                if (runningJob?.isActive == true) return
                val pwSnapshot = credentialPassword
                val host = (formState.values["host"] as? String).orEmpty().trim()
                val port = (formState.values["port"] as? String)?.trim()?.toIntOrNull()
                val user = (formState.values["user"] as? String).orEmpty().trim()
                val dbName = (formState.values["database"] as? String)?.trim()?.takeIf { it.isNotEmpty() }
                var prepJob: Job? = null
                prepJob = scope.launch {
                    var pgPassSidecar: PgPassFileSidecar? = null
                    try {
                        pgPassSidecar = withContext(Dispatchers.IO) {
                            PgPassFileSidecar.create(
                                rootfsDir = rootfsDir,
                                host = host,
                                port = port,
                                database = dbName,
                                username = user,
                                password = pwSnapshot,
                            )
                        }
                        val baseDisplay = validatedArgv.joinToString(" ")
                        val displayCmd = PgPassFileSidecar.formatPreview(baseDisplay)
                        val toClose = pgPassSidecar
                        pgPassSidecar = null
                        interactiveSessionManager.start(
                            manifest = manifest,
                            argv = validatedArgv,
                            displayCommand = displayCmd,
                            extraEnvironment = mapOf("PGPASSFILE" to toClose.guestFilePath),
                            onSessionCleanup = {
                                withContext(NonCancellable + Dispatchers.IO) {
                                    toClose.cleanup()
                                }
                            },
                        )
                        lastRunWasInteractive = true
                    } catch (ce: CancellationException) {
                        pgPassSidecar?.let { s ->
                            withContext(NonCancellable + Dispatchers.IO) { s.cleanup() }
                        }
                        throw ce
                    } catch (e: Exception) {
                        pgPassSidecar?.let { s ->
                            withContext(NonCancellable + Dispatchers.IO) { s.cleanup() }
                        }
                        snackbarHostState.showSnackbar(
                            e.message ?: resources.getString(R.string.module_not_installed_banner)
                        )
                    } finally {
                        if (runningJob === prepJob) {
                            runningJob = null
                        }
                    }
                }
                runningJob = prepJob
                return
            }

            if (isRedisCli) {
                val extraEnv = try {
                    RedisClientPolicy.buildEnvironment(credentialPassword)
                } catch (e: Exception) {
                    scope.launch {
                        snackbarHostState.showSnackbar(
                            e.message ?: resources.getString(R.string.form_runtime_required)
                        )
                    }
                    return
                }
                val displayCmd = RedisClientPolicy.formatDisplayCommand(
                    argv = validatedArgv,
                    hasPassword = credentialPassword.isNotEmpty(),
                )
                try {
                    interactiveSessionManager.start(
                        manifest = manifest,
                        argv = validatedArgv,
                        displayCommand = displayCmd,
                        extraEnvironment = extraEnv,
                    )
                    lastRunWasInteractive = true
                } catch (exception: ModuleNotInstalledException) {
                    scope.launch {
                        snackbarHostState.showSnackbar(
                            exception.message ?: resources.getString(R.string.module_not_installed_banner)
                        )
                    }
                }
                return
            }

            if (isSmbClient) {
                if (runningJob?.isActive == true) return
                val share = smbShareName.trim()
                if (share.isEmpty() || !SmbPathValidator.isSafeShareName(share)) {
                    scope.launch {
                        snackbarHostState.showSnackbar(
                            resources.getString(R.string.credential_smb_share_required)
                        )
                    }
                    return
                }
                val host = (formState.values["list_host"] as? String).orEmpty().trim()
                val port = (formState.values["port"] as? String)?.trim()?.toIntOrNull()
                val user = (formState.values["user"] as? String)?.trim().orEmpty()
                val pwSnapshot = credentialPassword
                val domainSnapshot = smbDomain.trim()
                val noPassSnapshot = smbNoPass
                var prepJob: Job? = null
                prepJob = scope.launch {
                    var authSidecar: SmbAuthFileSidecar? = null
                    try {
                        if (!noPassSnapshot && user.isNotBlank() && (pwSnapshot.isNotEmpty() || domainSnapshot.isNotBlank())) {
                            authSidecar = withContext(Dispatchers.IO) {
                                SmbAuthFileSidecar.create(
                                    rootfsDir = rootfsDir,
                                    username = user,
                                    password = pwSnapshot,
                                    domain = domainSnapshot.ifBlank { null },
                                )
                            }
                        }
                        val realArgv = SmbClientActionBuilder.buildInteractiveConnectCommand(
                            host = host,
                            share = share,
                            port = port,
                            noPass = noPassSnapshot,
                            user = user.ifBlank { null },
                            authSidecar = authSidecar,
                        )
                        val displayCmd = SmbClientActionBuilder.formatDisplayCommand(realArgv, authSidecar)
                        val toClose = authSidecar
                        authSidecar = null
                        interactiveSessionManager.start(
                            manifest = manifest,
                            argv = realArgv,
                            displayCommand = displayCmd,
                            onSessionCleanup = toClose?.let { s ->
                                {
                                    withContext(NonCancellable + Dispatchers.IO) {
                                        s.cleanup()
                                    }
                                }
                            },
                        )
                        lastRunWasInteractive = true
                    } catch (ce: CancellationException) {
                        authSidecar?.let { s ->
                            withContext(NonCancellable + Dispatchers.IO) { s.cleanup() }
                        }
                        throw ce
                    } catch (e: Exception) {
                        authSidecar?.let { s ->
                            withContext(NonCancellable + Dispatchers.IO) { s.cleanup() }
                        }
                        snackbarHostState.showSnackbar(
                            e.message ?: resources.getString(R.string.module_not_installed_banner)
                        )
                    } finally {
                        if (runningJob === prepJob) {
                            runningJob = null
                        }
                    }
                }
                runningJob = prepJob
                return
            }

            val displayCommand = if (formState.suppressedParameterIds == runDecision.suppressedParameterIds) {
                (formState.preview as? CommandPreview.Ready)?.displayCommand
                    ?: validatedArgv.joinToString(separator = " ")
            } else {
                validatedArgv.joinToString(separator = " ")
            }
            try {
                interactiveSessionManager.start(
                    manifest = manifest,
                    argv = validatedArgv,
                    displayCommand = displayCommand,
                )
                lastRunWasInteractive = true
            } catch (exception: ModuleNotInstalledException) {
                scope.launch {
                    snackbarHostState.showSnackbar(
                        exception.message ?: resources.getString(R.string.module_not_installed_banner)
                    )
                }
            }
            return
        }

        if (isMariaDb && credentialPassword.isNotEmpty()) {
            if (runningJob?.isActive == true) return
            val pwSnapshot = credentialPassword
            lastRunWasInteractive = false
            var prepJob: Job? = null
            prepJob = scope.launch {
                var credSidecar: MariaDbCredentialSidecar? = null
                var handedOff = false
                try {
                    credSidecar = withContext(Dispatchers.IO) {
                        MariaDbCredentialSidecar.create(rootfsDir, pwSnapshot)
                    }
                    val realArgv = credSidecar.injectIntoArgv(validatedArgv)
                    val toClose = credSidecar
                    credSidecar = null
                    handedOff = true
                    if (runningJob === prepJob) {
                        runningJob = null
                    }
                    launchStandardProcess(
                        argv = realArgv,
                        enableNmapSidecar = false,
                        onCleanupSidecar = { toClose.cleanup() },
                    )
                } catch (ce: CancellationException) {
                    credSidecar?.let { s ->
                        withContext(NonCancellable + Dispatchers.IO) { s.cleanup() }
                    }
                    throw ce
                } catch (e: Exception) {
                    credSidecar?.let { s ->
                        withContext(NonCancellable + Dispatchers.IO) { s.cleanup() }
                    }
                    snackbarHostState.showSnackbar(
                        e.message ?: resources.getString(R.string.form_runtime_required)
                    )
                } finally {
                    if (!handedOff && runningJob === prepJob) {
                        runningJob = null
                    }
                }
            }
            runningJob = prepJob
            return
        }

        if (isPostgres && credentialPassword.isNotEmpty()) {
            if (runningJob?.isActive == true) return
            val pwSnapshot = credentialPassword
            val host = (formState.values["host"] as? String).orEmpty().trim()
            val port = (formState.values["port"] as? String)?.trim()?.toIntOrNull()
            val user = (formState.values["user"] as? String).orEmpty().trim()
            val dbName = (formState.values["database"] as? String)?.trim()?.takeIf { it.isNotEmpty() }
            lastRunWasInteractive = false
            var prepJob: Job? = null
            prepJob = scope.launch {
                var pgPassSidecar: PgPassFileSidecar? = null
                var handedOff = false
                try {
                    pgPassSidecar = withContext(Dispatchers.IO) {
                        PgPassFileSidecar.create(
                            rootfsDir = rootfsDir,
                            host = host,
                            port = port,
                            database = dbName,
                            username = user,
                            password = pwSnapshot,
                        )
                    }
                    val toClose = pgPassSidecar
                    pgPassSidecar = null
                    handedOff = true
                    if (runningJob === prepJob) {
                        runningJob = null
                    }
                    launchStandardProcess(
                        argv = validatedArgv,
                        enableNmapSidecar = false,
                        extraEnvironment = mapOf("PGPASSFILE" to toClose.guestFilePath),
                        onCleanupSidecar = { toClose.cleanup() },
                    )
                } catch (ce: CancellationException) {
                    pgPassSidecar?.let { s ->
                        withContext(NonCancellable + Dispatchers.IO) { s.cleanup() }
                    }
                    throw ce
                } catch (e: Exception) {
                    pgPassSidecar?.let { s ->
                        withContext(NonCancellable + Dispatchers.IO) { s.cleanup() }
                    }
                    snackbarHostState.showSnackbar(
                        e.message ?: resources.getString(R.string.form_runtime_required)
                    )
                } finally {
                    if (!handedOff && runningJob === prepJob) {
                        runningJob = null
                    }
                }
            }
            runningJob = prepJob
            return
        }

        if (isRedisCli) {
            val extraEnv = try {
                RedisClientPolicy.buildEnvironment(credentialPassword)
            } catch (e: Exception) {
                scope.launch {
                    snackbarHostState.showSnackbar(
                        e.message ?: resources.getString(R.string.form_runtime_required)
                    )
                }
                return
            }
            lastRunWasInteractive = false
            launchStandardProcess(
                argv = validatedArgv,
                enableNmapSidecar = false,
                extraEnvironment = extraEnv,
            )
            return
        }

        if (isSftp) {
            lastRunWasInteractive = false
            triggerSftpBrowse(pathSegments = fileExplorerState.currentPath)
            return
        }

        if (isSmbClient) {
            if (runningJob?.isActive == true) return
            val capturedConnectionKey = currentSmbConnectionKey
            val host = (formState.values["list_host"] as? String).orEmpty().trim()
            val port = (formState.values["port"] as? String)?.trim()?.toIntOrNull()
            val user = (formState.values["user"] as? String)?.trim().orEmpty()
            val pwSnapshot = credentialPassword
            val domainSnapshot = smbDomain.trim()
            val noPassSnapshot = smbNoPass
            lastRunWasInteractive = false
            var prepJob: Job? = null
            prepJob = scope.launch {
                var authSidecar: SmbAuthFileSidecar? = null
                var handedOff = false
                try {
                    if (!noPassSnapshot && user.isNotBlank() && (pwSnapshot.isNotEmpty() || domainSnapshot.isNotBlank())) {
                        authSidecar = withContext(Dispatchers.IO) {
                            SmbAuthFileSidecar.create(
                                rootfsDir = rootfsDir,
                                username = user,
                                password = pwSnapshot,
                                domain = domainSnapshot.ifBlank { null },
                            )
                        }
                    }
                    val realArgv = SmbClientActionBuilder.buildListSharesCommand(
                        host = host,
                        port = port,
                        noPass = noPassSnapshot,
                        user = user.ifBlank { null },
                        authSidecar = authSidecar,
                    )
                    val toClose = authSidecar
                    authSidecar = null
                    handedOff = true
                    if (runningJob === prepJob) {
                        runningJob = null
                    }
                    launchStandardProcess(
                        argv = realArgv,
                        enableNmapSidecar = false,
                        onCleanupSidecar = toClose?.let { s -> { s.cleanup() } },
                        isSameConnection = {
                            VisualExplorerUiPolicy.smbConnectionKey(formState.values, smbDomain) == capturedConnectionKey
                        },
                        onFinished = { finalLines ->
                            val shares = SmbClientParser.parseSharesFromLogLinesAsync(finalLines)
                            fileExplorerState = fileExplorerState.copy(shares = shares, activeOperation = null)
                        },
                    )
                } catch (ce: CancellationException) {
                    authSidecar?.let { s ->
                        withContext(NonCancellable + Dispatchers.IO) { s.cleanup() }
                    }
                    throw ce
                } catch (e: Exception) {
                    authSidecar?.let { s ->
                        withContext(NonCancellable + Dispatchers.IO) { s.cleanup() }
                    }
                    snackbarHostState.showSnackbar(
                        e.message ?: resources.getString(R.string.form_runtime_required)
                    )
                } finally {
                    if (!handedOff && runningJob === prepJob) {
                        runningJob = null
                    }
                }
            }
            runningJob = prepJob
            return
        }

        lastRunWasInteractive = false
        val isSqlmapGuided = manifest.explorerMode == ExplorerMode.GUIDED_DB
        launchStandardProcess(
            argv = validatedArgv,
            enableNmapSidecar = manifest.explorerMode == ExplorerMode.PORTS,
            onFinished = if (isSqlmapGuided) {
                { finalLines ->
                    val parsed = SqlmapGuidedExplorerParser.parseLogLinesAsync(finalLines)
                    sqlmapGuidedState = VisualExplorerUiPolicy.mergeSqlmapResult(
                        current = sqlmapGuidedState,
                        parsed = parsed,
                    )
                }
            } else {
                null
            },
        )
    }

    val activeOutputLines = if (isInteractiveRunning ||
        (lastRunWasInteractive && isMatchingInteractiveSession)
    ) {
        interactiveState.lines
    } else {
        outputLines
    }

    // Parse SearchSploit and Nuclei JSONL output strictly off Dispatchers.Main.
    LaunchedEffect(manifest.id, manifest.explorerMode, activeOutputLines) {
        if (manifest.explorerMode == ExplorerMode.CARDS) {
            searchSploitResult = if (activeOutputLines.isEmpty()) {
                SearchSploitExplorerResult(entries = emptyList(), totalReported = null, truncated = false)
            } else {
                SearchSploitExplorerParser.parseLogLinesAsync(activeOutputLines)
            }
        } else if (manifest.explorerMode == ExplorerMode.NUCLEI_JSONL) {
            nucleiParseSummary = if (activeOutputLines.isEmpty()) {
                NucleiParseSummary()
            } else {
                NucleiJsonlParser.parseLogLinesAsync(activeOutputLines)
            }
        }
    }

    val nucleiSeverityCounts = remember(nucleiParseSummary.findings) {
        NucleiJsonlExplorerUiPolicy.countBySeverity(nucleiParseSummary.findings)
    }
    val filteredNucleiFindings = remember(nucleiParseSummary.findings, nucleiFilterState) {
        NucleiJsonlExplorerUiPolicy.filterFindings(nucleiParseSummary.findings, nucleiFilterState)
    }

    val searchSploitAvailableTypes = remember(searchSploitResult.entries) {
        searchSploitResult.entries
            .map { it.type.trim() }
            .filter { it.isNotEmpty() }
            .distinct()
            .sorted()
    }
    val filteredSearchSploitEntries = remember(searchSploitResult.entries, searchSploitFilterState) {
        VisualExplorerUiPolicy.filterSearchSploitEntries(
            entries = searchSploitResult.entries,
            query = searchSploitFilterState.query,
            selectedType = searchSploitFilterState.selectedType,
        )
    }
    val filteredR2Sections = remember(radare2ExplorerState.sections, r2SearchQuery) {
        Radare2ExplorerUiPolicy.filterSections(
            entries = radare2ExplorerState.sections?.entries.orEmpty(),
            query = r2SearchQuery,
        )
    }
    val filteredR2Strings = remember(radare2ExplorerState.strings, r2SearchQuery) {
        Radare2ExplorerUiPolicy.filterStrings(
            entries = radare2ExplorerState.strings?.entries.orEmpty(),
            query = r2SearchQuery,
        )
    }
    val filteredR2Functions = remember(radare2ExplorerState.functions, r2SearchQuery) {
        Radare2ExplorerUiPolicy.filterFunctions(
            entries = radare2ExplorerState.functions?.entries.orEmpty(),
            query = r2SearchQuery,
        )
    }

    Scaffold(
        modifier = modifier.fillMaxSize(),
        contentWindowInsets = WindowInsets.systemBars,
        snackbarHost = {
            SnackbarHost(
                hostState = snackbarHostState,
                modifier = Modifier
                    .consumeWindowInsets(WindowInsets.navigationBars)
                    .imePadding(),
            )
        },
        topBar = {
            TopAppBar(
                title = {
                    Text(
                        text = manifest.name,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                },
                navigationIcon = {
                    IconButton(onClick = ::requestBack) {
                        Icon(
                            imageVector = Icons.AutoMirrored.Outlined.ArrowBack,
                            contentDescription = stringResource(R.string.action_back),
                        )
                    }
                },
            )
        },
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .consumeWindowInsets(innerPadding)
                .imePadding(),
        ) {
            val showInteractiveBadge = InteractiveSessionUiPolicy.shouldShowInteractiveBadge(manifest)
            val showRootBadge = manifest.requiresRootAny
            val showHighImpactBadge = when (manifest.resourceImpact) {
                ResourceImpact.HIGH -> true
                ResourceImpact.NORMAL -> false
                null -> manifest.parameters.any { it.resourceImpact == ResourceImpact.HIGH }
            }
            if (showInteractiveBadge || showRootBadge || showHighImpactBadge) {
                FlowRow(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp, vertical = 6.dp),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    if (showRootBadge) {
                        RootBadge(rootEnabled = executionMode == ExecutionMode.ROOT)
                    }
                    if (showInteractiveBadge) {
                        InteractiveBadge()
                    }
                    if (showHighImpactBadge) {
                        HighImpactBadge()
                    }
                }
            }

            PrimaryTabRow(selectedTabIndex = selectedTabIndex) {
                Tab(
                    selected = selectedTabIndex == 0,
                    onClick = { selectedTabIndex = 0 },
                    text = { Text(text = stringResource(R.string.tool_tab_run)) },
                )
                Tab(
                    selected = selectedTabIndex == 1,
                    onClick = { selectedTabIndex = 1 },
                    text = { Text(text = stringResource(R.string.tool_tab_guide)) },
                )
                Tab(
                    selected = selectedTabIndex == 2,
                    onClick = { selectedTabIndex = 2 },
                    text = { Text(text = stringResource(R.string.tool_tab_tips)) },
                )
            }

            when (selectedTabIndex) {
                0 -> {
                    // Single outer LazyColumn avoids nested vertical scroll crashes.
                    LazyColumn(
                        modifier = Modifier.fillMaxSize(),
                        contentPadding = PaddingValues(16.dp),
                        verticalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        if (busyOperation != null) {
                            item(key = "module_busy_progress", contentType = "busy_progress") {
                                OutlinedCard(modifier = Modifier.fillMaxWidth()) {
                                    BusyModuleProgressSlot(
                                        moduleId = manifest.id,
                                        busyOperation = busyOperation,
                                        installProgressFlow = installProgressFlow,
                                        modifier = Modifier.padding(14.dp),
                                    )
                                }
                            }
                        }

                        if (!isInstalled) {
                            item(key = "not_installed_banner") {
                                ModuleNotInstalledBannerCard(
                                    message = stringResource(R.string.module_not_installed_banner),
                                    onGoToStore = onGoToStore,
                                )
                            }
                        }

                        if (manifest.isHybridInteractive) {
                            item(key = "hybrid_interactive_mode") {
                                HybridInteractiveModeCard(
                                    checked = interactiveDecision.useInteractivePty,
                                    enabled = interactiveDecision.canEnableInteractiveMode,
                                    disabledReason = interactiveDecision.disabledReason,
                                    suppressionNote = if (interactiveDecision.useInteractivePty) {
                                        interactiveDecision.suppressionNote
                                    } else {
                                        null
                                    },
                                    onCheckedChange = { interactiveToggleEnabled = it },
                                )
                            }
                        }

                        if (showCredentialsCard) {
                            item(key = "session_credentials") {
                                val passwordLabel = when {
                                    isPostgres -> stringResource(R.string.credential_psql_password_label)
                                    isRedisCli -> stringResource(R.string.credential_redis_password_label)
                                    isSftp -> stringResource(R.string.credential_sftp_password_label)
                                    else -> stringResource(R.string.credential_password_label)
                                }
                                val transientNote = if (isSftp) {
                                    stringResource(R.string.credential_sftp_transient_note)
                                } else {
                                    stringResource(R.string.credential_transient_note)
                                }
                                SessionCredentialsCard(
                                    password = credentialPassword,
                                    onPasswordChange = { credentialPassword = it },
                                    showPassword = showPassword,
                                    onToggleShowPassword = { showPassword = !showPassword },
                                    showDomain = isSmbClient,
                                    domain = smbDomain,
                                    onDomainChange = { smbDomain = it },
                                    credentialsDisabled = isSmbClient && smbNoPass,
                                    showTargetShare = isSmbClient && interactiveDecision.useInteractivePty,
                                    targetShare = smbShareName,
                                    onTargetShareChange = { smbShareName = it },
                                    passwordLabel = passwordLabel,
                                    transientNote = transientNote,
                                )
                            }
                        }

                        item(key = "dynamic_form") {
                            DynamicManifestForm(
                                state = formState,
                                previewOverride = redactedPreview,
                                suppressedParameterNotes = interactiveDecision.suppressedParameterNotes,
                                isNucleiTemplatesInstalled = isNucleiTemplatesInstalled,
                                nucleiTemplateCategories = nucleiTemplateCategories,
                                onInstallNucleiTemplates = onInstallNucleiTemplates,
                                onToggleChanged = { paramId, enabled ->
                                    val result = reducer.onToggleChanged(formState, paramId, enabled)
                                    formState = result.state
                                    result.effects.forEach { effect ->
                                        if (effect is FormEffect.ShowRootRequiredSnackbar) {
                                            onLockedRootRowClick(effect.parameterLabel)
                                        }
                                    }
                                },
                                onTextChanged = { paramId, text ->
                                    val result = reducer.onTextChanged(formState, paramId, text)
                                    formState = result.state
                                    result.effects.forEach { effect ->
                                        if (effect is FormEffect.ShowRootRequiredSnackbar) {
                                            onLockedRootRowClick(effect.parameterLabel)
                                        }
                                    }
                                },
                                onSelectChanged = { paramId, option ->
                                    val result = reducer.onSelectChanged(formState, paramId, option)
                                    formState = result.state
                                    result.effects.forEach { effect ->
                                        if (effect is FormEffect.ShowRootRequiredSnackbar) {
                                            onLockedRootRowClick(effect.parameterLabel)
                                        }
                                    }
                                },
                                onLockedRootRowClick = onLockedRootRowClick,
                                onCopyCommand = { cmd ->
                                    scope.launch {
                                        clipboard.setClipEntry(
                                            ClipEntry(ClipData.newPlainText("PocketSec", cmd))
                                        )
                                        snackbarHostState.showSnackbar(
                                            resources.getString(R.string.form_command_copied)
                                        )
                                    }
                                },
                                managedWordlists = managedWordlists,
                                importingParameterId = importingParameterId,
                                onPickFileClick = { param ->
                                    val picker = param.filePicker ?: return@DynamicManifestForm
                                    if (!isRootfsReady) {
                                        scope.launch {
                                            snackbarHostState.showSnackbar(
                                                resources.getString(R.string.form_file_picker_runtime_required)
                                            )
                                        }
                                        return@DynamicManifestForm
                                    }
                                    if (importingParameterId != null) return@DynamicManifestForm
                                    pendingPickerParamId = param.id
                                    try {
                                        openDocumentLauncher.launch(picker.mimeTypes.toTypedArray())
                                    } catch (_: ActivityNotFoundException) {
                                        pendingPickerParamId = null
                                        scope.launch {
                                            snackbarHostState.showSnackbar(
                                                resources.getString(R.string.form_file_picker_unavailable)
                                            )
                                        }
                                    }
                                },
                                onSelectWordlist = { paramId, guestPath ->
                                    val result = reducer.onTextChanged(formState, paramId, guestPath)
                                    formState = result.state
                                },
                                onDeleteUserWordlist = { paramId, wordlist ->
                                    if (!wordlist.isDeletable) return@DynamicManifestForm
                                    scope.launch {
                                        try {
                                            val deleted = withContext(Dispatchers.IO) {
                                                workspaceFileRepository.deleteUserWordlist(wordlist.guestPath)
                                            }
                                            if (deleted) {
                                                if (formState.values[paramId] == wordlist.guestPath) {
                                                    formState = reducer.onTextChanged(formState, paramId, "").state
                                                }
                                                snackbarHostState.showSnackbar(
                                                    resources.getString(
                                                        R.string.form_wordlist_deleted_snackbar,
                                                        wordlist.name,
                                                    )
                                                )
                                            }
                                        } catch (ce: CancellationException) {
                                            throw ce
                                        } catch (e: Exception) {
                                            snackbarHostState.showSnackbar(
                                                resources.getString(
                                                    R.string.form_file_import_failed,
                                                    e.message ?: e::class.java.simpleName,
                                                )
                                            )
                                        }
                                    }
                                },
                            )
                        }

                        item(key = "run_controls") {
                            val isStandardRunning = runningJob?.isActive == true
                            val isAnyRunActive = InteractiveSessionUiPolicy.isAnyExecutionActive(
                                isInteractiveRunning = isInteractiveRunning,
                                isStandardJobActive = isStandardRunning,
                            )
                            val showInteractiveOutput = isInteractiveRunning ||
                                (lastRunWasInteractive && isMatchingInteractiveSession)
                            val displayedOutputLines = if (showInteractiveOutput) {
                                interactiveState.lines
                            } else {
                                outputLines
                            }
                            val canSaveLog = if (showInteractiveOutput) {
                                InteractiveSessionUiPolicy.canSaveInteractiveLog(interactiveState, manifest.id)
                            } else {
                                displayedOutputLines.isNotEmpty()
                            }
                            FlowRow(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                                verticalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                if (isAnyRunActive) {
                                    Button(
                                        onClick = {
                                            if (isInteractiveRunning && interactiveSessionManager != null) {
                                                scope.launch {
                                                    interactiveSessionManager.terminate()
                                                }
                                            }
                                            if (isStandardRunning) {
                                                runningJob?.cancel()
                                            }
                                        },
                                    ) {
                                        Icon(
                                            painter = painterResource(R.drawable.ic_stop),
                                            contentDescription = null,
                                            modifier = Modifier.size(18.dp),
                                        )
                                        Spacer(modifier = Modifier.width(6.dp))
                                        Text(text = stringResource(R.string.action_stop))
                                    }
                                } else {
                                    Button(
                                        onClick = { startExecution() },
                                        enabled = InteractiveSessionUiPolicy.canRunTool(
                                            isInstalled = isInstalled,
                                            isRunFormEnabled = formState.preview is CommandPreview.Ready,
                                            isAnyRunActive = isAnyRunActive,
                                        ),
                                    ) {
                                        Icon(
                                            imageVector = Icons.Outlined.PlayArrow,
                                            contentDescription = null,
                                            modifier = Modifier.size(18.dp),
                                        )
                                        Spacer(modifier = Modifier.width(6.dp))
                                        Text(text = stringResource(R.string.action_run))
                                    }
                                }

                                if (showOpenTerminalButton) {
                                    FilledTonalButton(
                                        enabled = canOpenTerminal,
                                        onClick = { onOpenInteractiveTerminal?.invoke(manifest) },
                                    ) {
                                        Icon(
                                            painter = painterResource(R.drawable.ic_terminal),
                                            contentDescription = null,
                                            modifier = Modifier.size(18.dp),
                                        )
                                        Spacer(modifier = Modifier.width(6.dp))
                                        Text(text = stringResource(R.string.action_open_terminal))
                                    }
                                }

                                if (canSaveLog) {
                                    OutlinedButton(
                                        onClick = {
                                            scope.launch {
                                                val savedFile = try {
                                                    if (showInteractiveOutput && interactiveSessionManager != null) {
                                                        interactiveSessionManager.saveLog()
                                                    } else {
                                                        val snapshot = displayedOutputLines
                                                        val fileName = "${manifest.id}_${System.currentTimeMillis()}"
                                                        withContext(Dispatchers.IO) {
                                                            outputArchiver.archiveLines(
                                                                baseName = fileName,
                                                                lines = snapshot,
                                                                format = LogArchiveFormat.TXT,
                                                            )
                                                        }
                                                    }
                                                } catch (ce: CancellationException) {
                                                    throw ce
                                                } catch (_: Exception) {
                                                    null
                                                }
                                                if (savedFile != null) {
                                                    onLogSaved()
                                                    snackbarHostState.showSnackbar(
                                                        resources.getString(
                                                            R.string.form_log_saved,
                                                            savedFile.name,
                                                        )
                                                    )
                                                } else {
                                                    snackbarHostState.showSnackbar(
                                                        resources.getString(R.string.form_log_save_failed)
                                                    )
                                                }
                                            }
                                        },
                                    ) {
                                        Icon(
                                            painter = painterResource(R.drawable.ic_save),
                                            contentDescription = null,
                                            modifier = Modifier.size(18.dp),
                                        )
                                        Spacer(modifier = Modifier.width(6.dp))
                                        Text(text = stringResource(R.string.action_save_log))
                                    }
                                }
                            }
                        }

                        item(key = "output_header") {
                            val showInteractiveStatus = (isInteractiveRunning ||
                                (lastRunWasInteractive && isMatchingInteractiveSession)) &&
                                interactiveState.readiness != TerminalReadiness.NOT_APPLICABLE
                            val statusText = if (showInteractiveStatus) {
                                when (interactiveState.readiness) {
                                    TerminalReadiness.CONNECTING ->
                                        stringResource(R.string.interactive_status_connecting)
                                    TerminalReadiness.READY -> {
                                        if (interactiveState.isRunning) {
                                            stringResource(R.string.interactive_status_ready)
                                        } else if (interactiveState.exitCode != null) {
                                            stringResource(
                                                R.string.interactive_status_exited,
                                                interactiveState.exitCode ?: 0,
                                            )
                                        } else {
                                            stringResource(R.string.interactive_status_exited_no_code)
                                        }
                                    }
                                    TerminalReadiness.ENDED -> {
                                        if (interactiveState.exitCode != null) {
                                            stringResource(
                                                R.string.interactive_status_exited,
                                                interactiveState.exitCode ?: 0,
                                            )
                                        } else {
                                            stringResource(R.string.interactive_status_exited_no_code)
                                        }
                                    }
                                    TerminalReadiness.NOT_APPLICABLE -> null
                                }
                            } else {
                                null
                            }
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Text(
                                    text = stringResource(R.string.form_output_label),
                                    style = MaterialTheme.typography.titleSmall,
                                    color = MaterialTheme.colorScheme.primary,
                                )
                                if (statusText != null) {
                                    val statusColor = when {
                                        interactiveState.readiness == TerminalReadiness.READY &&
                                            interactiveState.isRunning -> MaterialTheme.colorScheme.primary
                                        else -> MaterialTheme.colorScheme.onSurfaceVariant
                                    }
                                    Text(
                                        text = statusText,
                                        style = MaterialTheme.typography.labelSmall,
                                        color = statusColor,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                    )
                                }
                            }
                        }

                        val showExplorerToggle = VisualExplorerUiPolicy.shouldShowOutputModeSelector(manifest)
                        if (showExplorerToggle) {
                            item(key = "output_mode_selector") {
                                SingleChoiceSegmentedButtonRow(
                                    modifier = Modifier.fillMaxWidth(),
                                ) {
                                    SegmentedButton(
                                        selected = outputViewMode == OutputViewMode.EXPLORER,
                                        onClick = { outputViewMode = OutputViewMode.EXPLORER },
                                        shape = SegmentedButtonDefaults.itemShape(index = 0, count = 2),
                                    ) {
                                        Text(
                                            text = stringResource(R.string.explorer_mode_explorer),
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                        )
                                    }
                                    SegmentedButton(
                                        selected = outputViewMode == OutputViewMode.RAW_OUTPUT,
                                        onClick = { outputViewMode = OutputViewMode.RAW_OUTPUT },
                                        shape = SegmentedButtonDefaults.itemShape(index = 1, count = 2),
                                    ) {
                                        Text(
                                            text = stringResource(R.string.explorer_mode_raw_output),
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                        )
                                    }
                                }
                            }
                        }

                        if (showExplorerToggle && outputViewMode == OutputViewMode.EXPLORER) {
                            when (manifest.explorerMode) {
                                ExplorerMode.CARDS -> {
                                    searchSploitExplorerItems(
                                        result = searchSploitResult,
                                        filteredEntries = filteredSearchSploitEntries,
                                        availableTypes = searchSploitAvailableTypes,
                                        filterState = searchSploitFilterState,
                                        onFilterStateChange = { searchSploitFilterState = it },
                                        onCopyPath = { path ->
                                            scope.launch {
                                                clipboard.setClipEntry(
                                                    ClipEntry(ClipData.newPlainText("PocketSec", path))
                                                )
                                                snackbarHostState.showSnackbar(
                                                    resources.getString(R.string.explorer_copied_snackbar, path)
                                                )
                                            }
                                        },
                                        onCopyIdOrUrl = { value ->
                                            scope.launch {
                                                clipboard.setClipEntry(
                                                    ClipEntry(ClipData.newPlainText("PocketSec", value))
                                                )
                                                snackbarHostState.showSnackbar(
                                                    resources.getString(R.string.explorer_copied_snackbar, value)
                                                )
                                            }
                                        },
                                        onViewRawOutput = { outputViewMode = OutputViewMode.RAW_OUTPUT },
                                    )
                                }
                                ExplorerMode.PORTS -> {
                                    nmapPortsExplorerItems(
                                        summary = nmapSummary,
                                        onPortHandoff = onPortHandoff,
                                        onViewRawOutput = { outputViewMode = OutputViewMode.RAW_OUTPUT },
                                    )
                                }
                                ExplorerMode.GUIDED_DB -> {
                                    sqlmapGuidedExplorerItems(
                                        state = sqlmapGuidedState,
                                        hasTargetUrl = currentTargetUrl.isNotBlank(),
                                        isRunning = runningJob?.isActive == true,
                                        isInstalled = isInstalled,
                                        onTriggerStep = { step, db, table ->
                                            triggerSqlmapGuidedStep(step, db, table)
                                        },
                                        onNavigateDatabases = {
                                            sqlmapGuidedState = sqlmapGuidedState.copy(
                                                selectedDatabase = null,
                                                selectedTable = null,
                                            )
                                        },
                                        onNavigateTables = { db ->
                                            sqlmapGuidedState = sqlmapGuidedState.copy(
                                                selectedDatabase = db,
                                                selectedTable = null,
                                            )
                                        },
                                        onViewRawOutput = { outputViewMode = OutputViewMode.RAW_OUTPUT },
                                    )
                                }
                                ExplorerMode.DB_EXPLORER -> {
                                    val canConnectDb = when {
                                        isSqlite -> !(formState.values["db_file"] as? String).isNullOrBlank()
                                        else ->
                                            !(formState.values["host"] as? String).isNullOrBlank() &&
                                                !(formState.values["user"] as? String).isNullOrBlank()
                                    }
                                    dbExplorerItems(
                                        state = dbExplorerState,
                                        canConnect = canConnectDb,
                                        isRunning = runningJob?.isActive == true,
                                        isInstalled = isInstalled,
                                        onListDatabases = {
                                            when {
                                                isSqlite -> triggerSqliteExplorerStep(SqliteExplorerStep.LIST_DATABASES, null, null)
                                                isPostgres -> triggerPostgresExplorerStep(PostgresExplorerStep.LIST_DATABASES, null, null)
                                                else -> triggerDbExplorerStep(MariaDbExplorerStep.LIST_DATABASES, null, null)
                                            }
                                        },
                                        onSelectDatabase = { db ->
                                            when {
                                                isSqlite -> triggerSqliteExplorerStep(SqliteExplorerStep.LIST_TABLES, db, null)
                                                isPostgres -> triggerPostgresExplorerStep(PostgresExplorerStep.LIST_TABLES, db, null)
                                                else -> triggerDbExplorerStep(MariaDbExplorerStep.LIST_TABLES, db, null)
                                            }
                                        },
                                        onSelectTable = { db, table ->
                                            when {
                                                isSqlite -> triggerSqliteExplorerStep(SqliteExplorerStep.LIST_COLUMNS, db, table)
                                                isPostgres -> triggerPostgresExplorerStep(PostgresExplorerStep.LIST_COLUMNS, db, table)
                                                else -> triggerDbExplorerStep(MariaDbExplorerStep.LIST_COLUMNS, db, table)
                                            }
                                        },
                                        onPreviewTable = { db, table ->
                                            when {
                                                isSqlite -> triggerSqliteExplorerStep(SqliteExplorerStep.PREVIEW_TABLE, db, table)
                                                isPostgres -> triggerPostgresExplorerStep(PostgresExplorerStep.PREVIEW_TABLE, db, table)
                                                else -> triggerDbExplorerStep(MariaDbExplorerStep.PREVIEW_TABLE, db, table)
                                            }
                                        },
                                        onNavigateDatabases = {
                                            dbExplorerState = dbExplorerState.copy(
                                                selectedDatabase = null,
                                                selectedTable = null,
                                            )
                                        },
                                        onNavigateTables = { db ->
                                            dbExplorerState = dbExplorerState.copy(
                                                selectedDatabase = db,
                                                selectedTable = null,
                                            )
                                        },
                                        onViewRawOutput = { outputViewMode = OutputViewMode.RAW_OUTPUT },
                                        isInteractiveSessionRunning = isInteractiveRunning,
                                        canOpenInteractiveTerminal = canOpenTerminal,
                                        onOpenInteractiveTerminal = { onOpenInteractiveTerminal?.invoke(manifest) },
                                    )
                                }
                                ExplorerMode.FILE_EXPLORER -> {
                                    val canConnectFile = if (isSftp) {
                                        !(formState.values["host"] as? String).isNullOrBlank()
                                    } else {
                                        !(formState.values["list_host"] as? String).isNullOrBlank()
                                    }
                                    fileExplorerItems(
                                        state = fileExplorerState,
                                        canConnect = canConnectFile,
                                        isRunning = runningJob?.isActive == true,
                                        isInstalled = isInstalled,
                                        onListShares = {
                                            if (isSftp) {
                                                triggerSftpBrowse(pathSegments = fileExplorerState.currentPath)
                                            } else {
                                                val share = fileExplorerState.selectedShare
                                                if (share == null) {
                                                    triggerSmbBrowse(share = null, pathSegments = emptyList())
                                                } else {
                                                    triggerSmbBrowse(
                                                        share = share,
                                                        pathSegments = fileExplorerState.currentPath,
                                                    )
                                                }
                                            }
                                        },
                                        onUploadFile = {
                                            val skipShares =
                                                VisualExplorerUiPolicy.shouldSkipSharesForFileExplorer(manifest)
                                            if (!VisualExplorerUiPolicy.canTriggerFileExplorerUpload(
                                                    isRunning = runningJob?.isActive == true,
                                                    isInstalled = isInstalled,
                                                    canConnect = canConnectFile,
                                                    skipShares = skipShares,
                                                    selectedShare = fileExplorerState.selectedShare,
                                                    isInteractiveSessionRunning = isInteractiveRunning,
                                                )
                                            ) {
                                                return@fileExplorerItems
                                            }
                                            try {
                                                uploadDocumentLauncher.launch(arrayOf("*/*"))
                                            } catch (_: ActivityNotFoundException) {
                                                scope.launch {
                                                    snackbarHostState.showSnackbar(
                                                        resources.getString(R.string.form_file_picker_unavailable)
                                                    )
                                                }
                                            }
                                        },
                                        onDeleteEntry = { entry ->
                                            val skipShares =
                                                VisualExplorerUiPolicy.shouldSkipSharesForFileExplorer(manifest)
                                            if (!VisualExplorerUiPolicy.canTriggerFileExplorerDelete(
                                                    isRunning = runningJob?.isActive == true,
                                                    isInstalled = isInstalled,
                                                    canConnect = canConnectFile,
                                                    skipShares = skipShares,
                                                    selectedShare = fileExplorerState.selectedShare,
                                                    entry = entry,
                                                    isInteractiveSessionRunning = isInteractiveRunning,
                                                )
                                            ) {
                                                return@fileExplorerItems
                                            }
                                            pendingDeleteRequest = PendingFileDeleteRequest(
                                                entry = entry,
                                                remoteDisplayPath = VisualExplorerUiPolicy.formatRemoteDeletePath(
                                                    skipShares = skipShares,
                                                    selectedShare = fileExplorerState.selectedShare,
                                                    currentPath = fileExplorerState.currentPath,
                                                    entryName = entry.name,
                                                ),
                                                share = fileExplorerState.selectedShare,
                                                pathSegments = fileExplorerState.currentPath,
                                            )
                                        },
                                        onCreateDirectory = {
                                            val skipShares =
                                                VisualExplorerUiPolicy.shouldSkipSharesForFileExplorer(manifest)
                                            if (!VisualExplorerUiPolicy.canTriggerFileExplorerCreateDirectory(
                                                    isRunning = runningJob?.isActive == true,
                                                    isInstalled = isInstalled,
                                                    canConnect = canConnectFile,
                                                    skipShares = skipShares,
                                                    selectedShare = fileExplorerState.selectedShare,
                                                    isInteractiveSessionRunning = isInteractiveRunning,
                                                )
                                            ) {
                                                return@fileExplorerItems
                                            }
                                            createDirNameInput = ""
                                            pendingCreateDirContext = PendingCreateDirectoryContext(
                                                targetDisplayPath =
                                                    VisualExplorerUiPolicy.formatRemoteCurrentDirectoryPath(
                                                        skipShares = skipShares,
                                                        selectedShare = fileExplorerState.selectedShare,
                                                        currentPath = fileExplorerState.currentPath,
                                                    ),
                                                share = fileExplorerState.selectedShare,
                                                pathSegments = fileExplorerState.currentPath,
                                            )
                                        },
                                        onOpenShare = { share ->
                                            if (!isSftp) {
                                                triggerSmbBrowse(share = share, pathSegments = emptyList())
                                            }
                                        },
                                        onOpenDirectory = { entry ->
                                            if (isSftp) {
                                                triggerSftpBrowse(
                                                    pathSegments = fileExplorerState.currentPath + entry.name,
                                                )
                                            } else {
                                                val share = fileExplorerState.selectedShare ?: return@fileExplorerItems
                                                triggerSmbBrowse(
                                                    share = share,
                                                    pathSegments = fileExplorerState.currentPath + entry.name,
                                                )
                                            }
                                        },
                                        onDownloadFile = { entry ->
                                            if (!isInstalled || runningJob?.isActive == true || isInteractiveRunning) return@fileExplorerItems
                                            if (!entry.isSafeName) {
                                                scope.launch {
                                                    snackbarHostState.showSnackbar(
                                                        entry.unsafeReason
                                                            ?: resources.getString(R.string.explorer_files_unsafe_name)
                                                    )
                                                }
                                                return@fileExplorerItems
                                            }
                                            pendingDownloadEntry = entry
                                            try {
                                                createDocumentLauncher.launch(entry.name)
                                            } catch (_: ActivityNotFoundException) {
                                                pendingDownloadEntry = null
                                                scope.launch {
                                                    snackbarHostState.showSnackbar(
                                                        resources.getString(
                                                            R.string.explorer_files_download_picker_unavailable
                                                        )
                                                    )
                                                }
                                            }
                                        },
                                        onNavigateShares = {
                                            if (InteractiveSessionUiPolicy.isAnyExecutionActive(
                                                    isInteractiveRunning = isInteractiveRunning,
                                                    isStandardJobActive = runningJob?.isActive == true,
                                                )
                                            ) {
                                                return@fileExplorerItems
                                            }
                                            fileExplorerState = fileExplorerState.copy(
                                                selectedShare = null,
                                                currentPath = emptyList(),
                                            )
                                        },
                                        onNavigateUp = {
                                            if (InteractiveSessionUiPolicy.isAnyExecutionActive(
                                                    isInteractiveRunning = isInteractiveRunning,
                                                    isStandardJobActive = runningJob?.isActive == true,
                                                )
                                            ) {
                                                return@fileExplorerItems
                                            }
                                            val parent = fileExplorerState.currentPath.dropLast(1)
                                            if (isSftp) {
                                                triggerSftpBrowse(pathSegments = parent)
                                            } else {
                                                val share = fileExplorerState.selectedShare ?: return@fileExplorerItems
                                                triggerSmbBrowse(share = share, pathSegments = parent)
                                            }
                                        },
                                        onUnsafeEntryClick = { entry ->
                                            scope.launch {
                                                snackbarHostState.showSnackbar(
                                                    entry.unsafeReason
                                                        ?: resources.getString(R.string.explorer_files_unsafe_name)
                                                )
                                            }
                                        },
                                        onViewRawOutput = { outputViewMode = OutputViewMode.RAW_OUTPUT },
                                        skipShares = VisualExplorerUiPolicy.shouldSkipSharesForFileExplorer(manifest),
                                        authInteractiveHint = if (isSftp) sftpAuthInteractiveHint else null,
                                        isInteractiveSessionRunning = isInteractiveRunning,
                                        canOpenInteractiveTerminal = canOpenTerminal,
                                        onOpenInteractiveTerminal = { onOpenInteractiveTerminal?.invoke(manifest) },
                                    )
                                }
                                ExplorerMode.BINARY_JSON -> {
                                    radare2BinaryExplorerItems(
                                        state = radare2ExplorerState,
                                        filterQuery = r2SearchQuery,
                                        onFilterQueryChange = { r2SearchQuery = it },
                                        filteredSections = filteredR2Sections,
                                        filteredStrings = filteredR2Strings,
                                        filteredFunctions = filteredR2Functions,
                                        hasTargetPath = currentRadare2FilePath.isNotBlank(),
                                        isInteractiveMode = interactiveDecision.useInteractivePty,
                                        isAnyRunActive = InteractiveSessionUiPolicy.isAnyExecutionActive(
                                            isInteractiveRunning = isInteractiveRunning,
                                            isStandardJobActive = runningJob?.isActive == true,
                                        ),
                                        isInstalled = isInstalled,
                                        disasmHorizontalScrollState = r2DisasmHorizontalScroll,
                                        onSelectTab = { tab ->
                                            radare2ExplorerState = radare2ExplorerState.copy(
                                                activeTab = tab,
                                                errorMessage = null,
                                            )
                                        },
                                        onLoadTab = { tab -> triggerRadare2Inspector(tab) },
                                        onSelectFunction = { fn -> triggerRadare2Disassembly(fn) },
                                        onCloseDisassembly = {
                                            if (radare2ExplorerState.isBusy) {
                                                runningJob?.cancel()
                                                runningJob = null
                                            }
                                            radare2ExplorerState = radare2ExplorerState.copy(
                                                isBusy = false,
                                                activeOperation = null,
                                                selectedFunction = null,
                                                disassembly = null,
                                            )
                                        },
                                        onCopyText = { value ->
                                            scope.launch {
                                                clipboard.setClipEntry(
                                                    ClipEntry(ClipData.newPlainText("PocketSec", value))
                                                )
                                                snackbarHostState.showSnackbar(
                                                    resources.getString(R.string.explorer_copied_snackbar, value.take(64))
                                                )
                                            }
                                        },
                                        onViewRawOutput = { outputViewMode = OutputViewMode.RAW_OUTPUT },
                                    )
                                }
                                ExplorerMode.NUCLEI_JSONL -> {
                                    nucleiJsonlExplorerItems(
                                        summary = nucleiParseSummary,
                                        filteredFindings = filteredNucleiFindings,
                                        severityCounts = nucleiSeverityCounts,
                                        filterState = nucleiFilterState,
                                        isTemplatesInstalled = isNucleiTemplatesInstalled,
                                        onFilterStateChange = { nucleiFilterState = it },
                                        onCopyText = { value ->
                                            scope.launch {
                                                clipboard.setClipEntry(
                                                    ClipEntry(ClipData.newPlainText("PocketSec", value))
                                                )
                                                snackbarHostState.showSnackbar(
                                                    resources.getString(R.string.explorer_copied_snackbar, value.take(64))
                                                )
                                            }
                                        },
                                        onGoToStore = onInstallNucleiTemplates,
                                        onViewRawOutput = { outputViewMode = OutputViewMode.RAW_OUTPUT },
                                    )
                                }
                                ExplorerMode.NONE -> Unit
                            }
                        } else if (activeOutputLines.isEmpty()) {
                            item(key = "output_empty", contentType = "output_empty") {
                                Surface(
                                    modifier = Modifier.fillMaxWidth(),
                                    shape = MaterialTheme.shapes.small,
                                    color = MaterialTheme.colorScheme.surfaceVariant,
                                ) {
                                    Text(
                                        text = stringResource(R.string.form_output_empty),
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        modifier = Modifier.padding(12.dp),
                                    )
                                }
                            }
                        } else {
                            items(
                                items = activeOutputLines,
                                key = { line -> line.sequenceId },
                                contentType = { "raw_output_line" },
                            ) { line ->
                                RawOutputLineRow(text = line.text, stream = line.stream)
                            }
                        }
                    }
                }

                1 -> {
                    LazyColumn(
                        modifier = Modifier.fillMaxSize(),
                        contentPadding = PaddingValues(16.dp),
                        verticalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        if (manifest.presets.isNotEmpty()) {
                            item(key = "presets_header") {
                                Text(
                                    text = stringResource(R.string.guide_presets_title),
                                    style = MaterialTheme.typography.titleMedium,
                                )
                            }
                            items(manifest.presets, key = { it.id }) { preset ->
                                OutlinedCard(modifier = Modifier.fillMaxWidth()) {
                                    Column(
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .padding(16.dp),
                                        verticalArrangement = Arrangement.spacedBy(6.dp),
                                    ) {
                                        Text(
                                            text = preset.title,
                                            style = MaterialTheme.typography.titleSmall,
                                        )
                                        if (!preset.description.isNullOrBlank()) {
                                            Text(
                                                text = preset.description,
                                                style = MaterialTheme.typography.bodySmall,
                                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                            )
                                        }
                                        FilledTonalButton(
                                            onClick = {
                                                val result = reducer.onApplyPreset(formState, preset)
                                                formState = result.state
                                                selectedTabIndex = 0
                                                val firstRootEffect = result.effects
                                                    .filterIsInstance<FormEffect.ShowRootRequiredSnackbar>()
                                                    .firstOrNull()
                                                if (firstRootEffect != null) {
                                                    onLockedRootRowClick(firstRootEffect.parameterLabel)
                                                } else {
                                                    scope.launch {
                                                        snackbarHostState.showSnackbar(
                                                            resources.getString(
                                                                R.string.guide_preset_applied,
                                                                preset.title,
                                                            )
                                                        )
                                                    }
                                                }
                                            },
                                        ) {
                                            Text(text = stringResource(R.string.guide_apply_preset))
                                        }
                                    }
                                }
                            }
                        }

                        item(key = "guide_header") {
                            Text(
                                text = stringResource(R.string.guide_content_title),
                                style = MaterialTheme.typography.titleMedium,
                            )
                        }
                        item(key = "guide_body") {
                            LightweightMarkdownView(blocks = parsedGuideBlocks)
                        }
                        item(key = "guide_legal_footer") {
                            ToolLegalFooterCard(manifest = manifest)
                        }
                    }
                }

                else -> {
                    LazyColumn(
                        modifier = Modifier.fillMaxSize(),
                        contentPadding = PaddingValues(16.dp),
                        verticalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        if (manifest.outputTips.isEmpty()) {
                            item(key = "tips_empty", contentType = "tips_empty") {
                                Text(
                                    text = stringResource(R.string.tips_empty),
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        } else {
                            itemsIndexed(
                                items = manifest.outputTips,
                                key = { index, tip -> "${tip.token}_$index" },
                                contentType = { _, _ -> "output_tip_card" },
                            ) { _, tip ->
                                OutputTipCard(tip = tip)
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun RawOutputLineRow(
    text: String,
    stream: StreamType,
) {
    val lineColor = when (stream) {
        StreamType.STDERR -> MaterialTheme.colorScheme.error
        StreamType.SYSTEM -> MaterialTheme.colorScheme.primary
        StreamType.STDOUT -> MaterialTheme.colorScheme.onSurface
    }
    Text(
        text = text,
        style = MaterialTheme.typography.bodySmall.copy(
            fontFamily = FontFamily.Monospace,
        ),
        color = lineColor,
        modifier = Modifier.fillMaxWidth(),
    )
}

@Composable
private fun HybridInteractiveModeCard(
    checked: Boolean,
    enabled: Boolean,
    disabledReason: String?,
    suppressionNote: String?,
    onCheckedChange: (Boolean) -> Unit,
) {
    val helperText = when {
        !enabled && !disabledReason.isNullOrBlank() -> disabledReason
        suppressionNote != null -> suppressionNote
        else -> stringResource(R.string.interactive_mode_switch_subtitle)
    }
    val helperColor = if (!enabled || suppressionNote != null) {
        MaterialTheme.colorScheme.tertiary
    } else {
        MaterialTheme.colorScheme.onSurfaceVariant
    }

    OutlinedCard(modifier = Modifier.fillMaxWidth()) {
        ListItem(
            supportingContent = {
                Text(
                    text = helperText,
                    style = MaterialTheme.typography.bodySmall,
                    color = helperColor,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
            },
            trailingContent = {
                Switch(
                    checked = checked,
                    enabled = enabled,
                    onCheckedChange = onCheckedChange,
                )
            },
        ) {
            Text(
                text = stringResource(R.string.interactive_mode_switch_title),
                style = MaterialTheme.typography.titleSmall,
            )
        }
    }
}

@Composable
private fun OutputTipCard(tip: OutputTip) {
    val containerColor = when (tip.level) {
        OutputTipLevel.HIGHLIGHT -> MaterialTheme.colorScheme.primaryContainer
        OutputTipLevel.WARNING -> MaterialTheme.colorScheme.tertiaryContainer
        OutputTipLevel.INFO -> MaterialTheme.colorScheme.surfaceVariant
    }
    val contentColor = when (tip.level) {
        OutputTipLevel.HIGHLIGHT -> MaterialTheme.colorScheme.onPrimaryContainer
        OutputTipLevel.WARNING -> MaterialTheme.colorScheme.onTertiaryContainer
        OutputTipLevel.INFO -> MaterialTheme.colorScheme.onSurfaceVariant
    }

    OutlinedCard(modifier = Modifier.fillMaxWidth()) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            Surface(
                shape = MaterialTheme.shapes.small,
                color = containerColor,
                contentColor = contentColor,
            ) {
                Text(
                    text = tip.token,
                    style = MaterialTheme.typography.labelMedium.copy(
                        fontFamily = FontFamily.Monospace,
                    ),
                    modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
                )
            }
            Text(
                text = tip.meaning,
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

/**
 * Read-only 2-tab detail view (`Included Wordlists`, `Quick Guide`) for [ModuleType.RESOURCE]
 * packs. Renders zero execution controls, command previews, or Output Tips tabs.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun ResourcePackDetailScreen(
    manifest: ToolManifest,
    guideMarkdown: String,
    workspaceFileRepository: WorkspaceFileRepository,
    snackbarHostState: SnackbarHostState,
    onBack: () -> Unit,
    modifier: Modifier = Modifier,
    isInstalled: Boolean = true,
    onGoToStore: () -> Unit = onBack,
    busyOperation: ModuleBusyOperation? = null,
    installProgressFlow: StateFlow<Map<String, ModuleInstallProgress>> = EmptyInstallProgressFlow,
) {
    val resources = LocalResources.current
    var selectedTabIndex by remember(manifest.id) { mutableIntStateOf(0) }
    val allWordlists by workspaceFileRepository.wordlists.collectAsStateWithLifecycle()
    val packWordlists = remember(allWordlists, manifest.id) {
        allWordlists.filter { !it.isCustom && it.packId == manifest.id }
    }
    val parsedGuideBlocks = remember(guideMarkdown) {
        LightweightMarkdownParser.parse(guideMarkdown)
    }

    LaunchedEffect(manifest.id) {
        try {
            workspaceFileRepository.refreshWordlists()
        } catch (ce: CancellationException) {
            throw ce
        } catch (_: Exception) {
            // Keep previously loaded snapshot on transient storage error.
        }
    }

    Scaffold(
        modifier = modifier.fillMaxSize(),
        contentWindowInsets = WindowInsets.systemBars,
        snackbarHost = {
            SnackbarHost(
                hostState = snackbarHostState,
                modifier = Modifier
                    .consumeWindowInsets(WindowInsets.navigationBars)
                    .imePadding(),
            )
        },
        topBar = {
            TopAppBar(
                title = {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Text(
                            text = manifest.name,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.weight(1f, fill = false),
                        )
                        if (InteractiveSessionUiPolicy.shouldShowInteractiveBadge(manifest)) {
                            InteractiveBadge()
                        }
                    }
                },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(
                            imageVector = Icons.AutoMirrored.Outlined.ArrowBack,
                            contentDescription = stringResource(R.string.action_back),
                        )
                    }
                },
            )
        },
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .consumeWindowInsets(innerPadding)
                .imePadding(),
        ) {
            val isCustomResourceDir = manifest.resourceTargetDir != null
            PrimaryTabRow(selectedTabIndex = selectedTabIndex) {
                Tab(
                    selected = selectedTabIndex == 0,
                    onClick = { selectedTabIndex = 0 },
                    text = {
                        Text(
                            text = stringResource(
                                if (isCustomResourceDir) R.string.resource_tab_overview else R.string.resource_tab_wordlists
                            )
                        )
                    },
                )
                Tab(
                    selected = selectedTabIndex == 1,
                    onClick = { selectedTabIndex = 1 },
                    text = { Text(text = stringResource(R.string.tool_tab_guide)) },
                )
            }

            when (selectedTabIndex) {
                0 -> {
                    LazyColumn(
                        modifier = Modifier.fillMaxSize(),
                        contentPadding = PaddingValues(16.dp),
                        verticalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        if (busyOperation != null) {
                            item(key = "resource_busy_progress", contentType = "busy_progress") {
                                OutlinedCard(modifier = Modifier.fillMaxWidth()) {
                                    BusyModuleProgressSlot(
                                        moduleId = manifest.id,
                                        busyOperation = busyOperation,
                                        installProgressFlow = installProgressFlow,
                                        modifier = Modifier.padding(14.dp),
                                    )
                                }
                            }
                        }

                        if (!isInstalled) {
                            item(key = "resource_not_installed_banner") {
                                ModuleNotInstalledBannerCard(
                                    message = stringResource(R.string.resource_not_installed_banner),
                                    onGoToStore = onGoToStore,
                                )
                            }
                        }

                        if (isCustomResourceDir) {
                            val targetDir = manifest.resourceTargetDir.orEmpty().let {
                                if (it.startsWith("/")) it else "/$it"
                            }
                            item(key = "resource_dir_summary", contentType = "resource_summary") {
                                OutlinedCard(modifier = Modifier.fillMaxWidth()) {
                                    Column(
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .padding(14.dp),
                                        verticalArrangement = Arrangement.spacedBy(6.dp),
                                    ) {
                                        Text(
                                            text = stringResource(R.string.resource_install_path_label),
                                            style = MaterialTheme.typography.labelMedium,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        )
                                        Text(
                                            text = targetDir,
                                            style = MaterialTheme.typography.bodyMedium.copy(
                                                fontFamily = FontFamily.Monospace,
                                            ),
                                            color = MaterialTheme.colorScheme.onSurface,
                                        )
                                        Text(
                                            text = stringResource(
                                                if (isInstalled) {
                                                    R.string.resource_status_installed
                                                } else {
                                                    R.string.resource_status_not_installed
                                                }
                                            ),
                                            style = MaterialTheme.typography.bodySmall,
                                            color = if (isInstalled) {
                                                MaterialTheme.colorScheme.primary
                                            } else {
                                                MaterialTheme.colorScheme.onSurfaceVariant
                                            },
                                        )
                                    }
                                }
                            }
                        } else {
                            item(key = "resource_hint") {
                                OutlinedCard(modifier = Modifier.fillMaxWidth()) {
                                    Column(
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .padding(14.dp),
                                        verticalArrangement = Arrangement.spacedBy(6.dp),
                                    ) {
                                        Text(
                                            text = stringResource(R.string.resource_wordlists_hint),
                                            style = MaterialTheme.typography.bodySmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        )
                                        if (packWordlists.isNotEmpty()) {
                                            Text(
                                                text = stringResource(
                                                    R.string.resource_wordlists_count,
                                                    packWordlists.size,
                                                ),
                                                style = MaterialTheme.typography.labelMedium,
                                                color = MaterialTheme.colorScheme.primary,
                                            )
                                        }
                                    }
                                }
                            }

                            if (packWordlists.isEmpty()) {
                                item(key = "resource_empty", contentType = "resource_empty") {
                                    Text(
                                        text = stringResource(R.string.resource_wordlists_empty),
                                        style = MaterialTheme.typography.bodyMedium,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        modifier = Modifier.padding(top = 8.dp),
                                    )
                                }
                            } else {
                                items(
                                    items = packWordlists,
                                    key = { it.containerPath },
                                    contentType = { "resource_wordlist_row" },
                                ) { wordlist ->
                                    OutlinedCard(modifier = Modifier.fillMaxWidth()) {
                                        Row(
                                            modifier = Modifier
                                                .fillMaxWidth()
                                                .padding(horizontal = 14.dp, vertical = 12.dp),
                                            horizontalArrangement = Arrangement.SpaceBetween,
                                            verticalAlignment = Alignment.CenterVertically,
                                        ) {
                                            Text(
                                                text = wordlist.displayName,
                                                style = MaterialTheme.typography.bodySmall.copy(
                                                    fontFamily = FontFamily.Monospace,
                                                ),
                                                color = MaterialTheme.colorScheme.onSurface,
                                                maxLines = 1,
                                                overflow = TextOverflow.Ellipsis,
                                                modifier = Modifier
                                                    .weight(1f)
                                                    .padding(end = 12.dp),
                                            )
                                            Text(
                                                text = formatResourceFileSize(resources, wordlist.sizeBytes),
                                                style = MaterialTheme.typography.labelSmall,
                                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                            )
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                else -> {
                    LazyColumn(
                        modifier = Modifier.fillMaxSize(),
                        contentPadding = PaddingValues(16.dp),
                        verticalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        item(key = "guide_header") {
                            Text(
                                text = stringResource(R.string.guide_content_title),
                                style = MaterialTheme.typography.titleMedium,
                            )
                        }
                        item(key = "guide_body") {
                            LightweightMarkdownView(blocks = parsedGuideBlocks)
                        }
                        item(key = "guide_legal_footer") {
                            ToolLegalFooterCard(manifest = manifest)
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun ToolLegalFooterCard(manifest: ToolManifest) {
    OutlinedCard(modifier = Modifier.fillMaxWidth()) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = stringResource(R.string.tool_legal_header),
                    style = MaterialTheme.typography.titleSmall,
                    modifier = Modifier.weight(1f),
                )
                Surface(
                    shape = MaterialTheme.shapes.extraSmall,
                    color = MaterialTheme.colorScheme.secondaryContainer,
                ) {
                    Text(
                        text = manifest.legal.licenseSpdx,
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSecondaryContainer,
                        modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
                    )
                }
            }
            Text(
                text = manifest.legal.upstreamUrl,
                style = MaterialTheme.typography.bodySmall.copy(
                    fontFamily = FontFamily.Monospace,
                ),
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            if (!manifest.legal.attribution.isNullOrBlank()) {
                Text(
                    text = manifest.legal.attribution,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            if (!manifest.legal.licenseNotes.isNullOrBlank()) {
                Text(
                    text = manifest.legal.licenseNotes,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            Text(
                text = stringResource(R.string.tool_legal_runtime_note),
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

private fun formatResourceFileSize(resources: android.content.res.Resources, bytes: Long): String {
    val mb = bytes / (1024.0 * 1024.0)
    return if (mb >= 1.0) {
        String.format(Locale.US, resources.getString(R.string.format_size_mb), mb)
    } else {
        val kb = bytes / 1024.0
        String.format(Locale.US, resources.getString(R.string.format_size_kb), kb)
    }
}

@Composable
private fun ModuleNotInstalledBannerCard(
    message: String,
    onGoToStore: () -> Unit,
    modifier: Modifier = Modifier,
) {
    OutlinedCard(modifier = modifier.fillMaxWidth()) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Text(
                text = message,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.error,
            )
            FilledTonalButton(onClick = onGoToStore) {
                Text(text = stringResource(R.string.module_go_to_store))
            }
        }
    }
}

@Composable
private fun SessionCredentialsCard(
    password: String,
    onPasswordChange: (String) -> Unit,
    showPassword: Boolean,
    onToggleShowPassword: () -> Unit,
    showDomain: Boolean,
    domain: String,
    onDomainChange: (String) -> Unit,
    credentialsDisabled: Boolean,
    showTargetShare: Boolean,
    targetShare: String,
    onTargetShareChange: (String) -> Unit,
    modifier: Modifier = Modifier,
    passwordLabel: String = stringResource(R.string.credential_password_label),
    transientNote: String = stringResource(R.string.credential_transient_note),
) {
    OutlinedCard(modifier = modifier.fillMaxWidth()) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Text(
                text = stringResource(R.string.credential_card_title),
                style = MaterialTheme.typography.titleSmall,
            )
            Text(
                text = transientNote,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            androidx.compose.material3.OutlinedTextField(
                value = password,
                onValueChange = onPasswordChange,
                enabled = !credentialsDisabled,
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
                label = { Text(text = passwordLabel) },
                visualTransformation = if (showPassword) {
                    VisualTransformation.None
                } else {
                    PasswordVisualTransformation()
                },
                keyboardOptions = KeyboardOptions(
                    autoCorrectEnabled = false,
                    keyboardType = KeyboardType.Password,
                ),
                trailingIcon = {
                    TextButton(
                        enabled = !credentialsDisabled,
                        onClick = onToggleShowPassword,
                    ) {
                        Text(
                            text = if (showPassword) {
                                stringResource(R.string.credential_password_hide)
                            } else {
                                stringResource(R.string.credential_password_show)
                            }
                        )
                    }
                },
            )
            if (showDomain) {
                androidx.compose.material3.OutlinedTextField(
                    value = domain,
                    onValueChange = onDomainChange,
                    enabled = !credentialsDisabled,
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text(text = stringResource(R.string.credential_domain_label)) },
                )
            }
            if (credentialsDisabled) {
                Text(
                    text = stringResource(R.string.credential_smb_no_pass_note),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.tertiary,
                )
            }
            if (showTargetShare) {
                androidx.compose.material3.OutlinedTextField(
                    value = targetShare,
                    onValueChange = onTargetShareChange,
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text(text = stringResource(R.string.credential_smb_share_label)) },
                    placeholder = { Text(text = stringResource(R.string.credential_smb_share_placeholder)) },
                )
            }
        }
    }
}

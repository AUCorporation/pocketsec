package com.aucorp.pocketsec.ui.screens.terminal

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.ime
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBars
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.systemBars
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.material.icons.automirrored.outlined.Send
import androidx.compose.material.icons.outlined.Clear
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalIconButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.SuggestionChip
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.runtime.snapshotFlow
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalResources
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.TextRange
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.TextFieldValue
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.aucorp.pocketsec.R
import com.aucorp.pocketsec.core.ExecutionMode
import com.aucorp.pocketsec.core.execution.InteractiveControlKey
import com.aucorp.pocketsec.core.execution.InteractiveSessionUiState
import com.aucorp.pocketsec.core.execution.InteractiveToolSessionManager
import com.aucorp.pocketsec.core.execution.TerminalReadiness
import com.aucorp.pocketsec.domain.InteractiveExecutionPolicy
import com.aucorp.pocketsec.domain.InteractiveModeDecision
import com.aucorp.pocketsec.domain.model.InteractiveQuickCommand
import com.aucorp.pocketsec.domain.model.ModuleType
import com.aucorp.pocketsec.domain.model.ToolExecutionMode
import com.aucorp.pocketsec.domain.model.ToolManifest
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch

/**
 * Action chosen when the user presses Back or the TopAppBar navigation icon in an interactive
 * PTY tool session.
 */
enum class InteractiveBackAction {
    SHOW_TERMINATE_CONFIRM,
    EXIT_IMMEDIATELY,
}

/**
 * Pure JVM-testable routing and masking policy shared by [InteractiveToolSessionScreen] and
 * `ToolDetailScreen`.
 */
object InteractiveSessionUiPolicy {

    const val STATUS_CONNECTING: String = "Connecting…"
    const val STATUS_READY: String = "Terminal ready"
    const val STATUS_EXITED: String = "Exited"

    fun shouldShowInteractiveBadge(manifest: ToolManifest): Boolean {
        return manifest.isInteractiveCapable
    }

    fun shouldLaunchInteractiveSession(manifest: ToolManifest): Boolean {
        return manifest.moduleType == ModuleType.TOOL &&
            manifest.executionMode == ToolExecutionMode.INTERACTIVE
    }

    fun resolveExecutionDecision(
        manifest: ToolManifest,
        formValues: Map<String, Any?>,
        interactiveToggleEnabled: Boolean,
    ): InteractiveModeDecision {
        return InteractiveExecutionPolicy.evaluate(
            manifest = manifest,
            formValues = formValues,
            interactiveToggleEnabled = interactiveToggleEnabled,
        )
    }

    fun isMatchingInteractiveSession(
        state: InteractiveSessionUiState,
        toolId: String,
    ): Boolean {
        return state.toolId == toolId &&
            (state.isRunning ||
                state.readiness == TerminalReadiness.ENDED ||
                state.lines.isNotEmpty() ||
                state.exitCode != null ||
                state.errorMessage != null)
    }

    /**
     * Restores the Interactive Terminal Mode switch ON when returning to a hybrid tool that
     * already owns an active or ended interactive session (e.g., after Detach/Back).
     */
    fun initialInteractiveToggleEnabled(
        manifest: ToolManifest,
        state: InteractiveSessionUiState,
    ): Boolean {
        return manifest.isHybridInteractive && isMatchingInteractiveSession(state, manifest.id)
    }

    /**
     * Restores interactive output/status/Save Log binding when returning to a tool that is
     * always interactive or already owns an active or ended interactive session.
     */
    fun initialLastRunWasInteractive(
        manifest: ToolManifest,
        state: InteractiveSessionUiState,
    ): Boolean {
        return manifest.executionMode == ToolExecutionMode.INTERACTIVE ||
            isMatchingInteractiveSession(state, manifest.id)
    }

    fun shouldShowOpenTerminalButton(
        useInteractivePty: Boolean,
        state: InteractiveSessionUiState,
        toolId: String,
    ): Boolean {
        return useInteractivePty || isMatchingInteractiveSession(state, toolId)
    }

    fun canRunTool(
        isInstalled: Boolean,
        isRunFormEnabled: Boolean,
        isAnyRunActive: Boolean,
    ): Boolean {
        return isInstalled && isRunFormEnabled && !isAnyRunActive
    }

    fun isAnyExecutionActive(
        isInteractiveRunning: Boolean,
        isStandardJobActive: Boolean,
    ): Boolean {
        return isInteractiveRunning || isStandardJobActive
    }

    /**
     * Strict readiness gate: Open Terminal is enabled ONLY when this tool is installed, owns the
     * active session, and the PTY session is alive and confirmed ready for terminal input.
     */
    fun canOpenInteractiveTerminal(
        state: InteractiveSessionUiState,
        toolId: String,
        isInstalled: Boolean = true,
    ): Boolean {
        return isInstalled && state.toolId == toolId && state.canOpenTerminal
    }

    /**
     * Pure JVM-testable single-line status label for an interactive PTY session.
     */
    fun formatStatusLabel(state: InteractiveSessionUiState): String? = when (state.readiness) {
        TerminalReadiness.NOT_APPLICABLE -> null
        TerminalReadiness.CONNECTING -> STATUS_CONNECTING
        TerminalReadiness.READY -> {
            if (state.isRunning) {
                STATUS_READY
            } else if (state.exitCode != null) {
                "$STATUS_EXITED (${state.exitCode})"
            } else {
                STATUS_EXITED
            }
        }
        TerminalReadiness.ENDED -> {
            if (state.exitCode != null) {
                "$STATUS_EXITED (${state.exitCode})"
            } else {
                STATUS_EXITED
            }
        }
    }

    fun canSaveInteractiveLog(
        state: InteractiveSessionUiState,
        toolId: String? = null,
    ): Boolean {
        return (toolId == null || state.toolId == toolId) && state.lines.isNotEmpty()
    }

    fun resolveInteractiveBackAction(isRunning: Boolean): InteractiveBackAction {
        return if (isRunning) {
            InteractiveBackAction.SHOW_TERMINATE_CONFIRM
        } else {
            InteractiveBackAction.EXIT_IMMEDIATELY
        }
    }

    fun isSecretInputMasked(
        isEchoDisabled: Boolean,
        manualMaskEnabled: Boolean,
        isPasswordPromptActive: Boolean = false,
    ): Boolean {
        return isEchoDisabled || isPasswordPromptActive || manualMaskEnabled
    }

    fun shouldShowF12ControlKey(toolId: String?): Boolean {
        return toolId == "penelope"
    }

    fun isF12ControlKeyEnabled(
        isRunning: Boolean,
        effectiveMasked: Boolean,
    ): Boolean {
        return isRunning && !effectiveMasked
    }
}

/**
 * Pure JVM-testable auto-scroll, jump-to-bottom pill, and log preview line key policy shared by
 * [InteractiveToolSessionScreen], [TerminalScreen], and `LogsAndSystemScreen`.
 */
object TerminalAutoScrollPolicy {

    const val NEAR_BOTTOM_THRESHOLD: Int = 3

    fun isNearBottom(
        lastVisibleIndex: Int?,
        totalItemCount: Int,
        threshold: Int = NEAR_BOTTOM_THRESHOLD,
    ): Boolean {
        if (totalItemCount == 0 || lastVisibleIndex == null) return true
        return lastVisibleIndex >= (totalItemCount - 1 - threshold).coerceAtLeast(0)
    }

    fun shouldShowJumpToBottom(
        isPinnedToBottom: Boolean,
        totalItemCount: Int,
    ): Boolean {
        return !isPinnedToBottom && totalItemCount > 0
    }

    data class AutoScrollUpdate(
        val autoScrollEnabled: Boolean,
        val wasUserScrolling: Boolean,
    )

    /**
     * Resolves the next `(autoScrollEnabled, wasUserScrolling)` pair from a `LazyListState`
     * snapshot. Updates `autoScrollEnabled` ONLY on user-driven scrolls or empty-list resets,
     * ignoring line-burst growth when the user is not scrolling.
     */
    fun resolveAutoScrollOnScrollEvent(
        isScrollInProgress: Boolean,
        wasUserScrolling: Boolean,
        isProgrammaticScroll: Boolean,
        lastVisibleIndex: Int?,
        totalItemCount: Int,
        currentAutoScrollEnabled: Boolean,
        threshold: Int = NEAR_BOTTOM_THRESHOLD,
    ): AutoScrollUpdate {
        if (totalItemCount == 0) {
            return AutoScrollUpdate(autoScrollEnabled = true, wasUserScrolling = false)
        }
        val nearBottom = isNearBottom(
            lastVisibleIndex = lastVisibleIndex,
            totalItemCount = totalItemCount,
            threshold = threshold,
        )
        return when {
            isProgrammaticScroll -> AutoScrollUpdate(
                autoScrollEnabled = currentAutoScrollEnabled,
                wasUserScrolling = false,
            )
            isScrollInProgress -> AutoScrollUpdate(
                autoScrollEnabled = nearBottom,
                wasUserScrolling = true,
            )
            wasUserScrolling -> AutoScrollUpdate(
                autoScrollEnabled = nearBottom,
                wasUserScrolling = false,
            )
            else -> AutoScrollUpdate(
                autoScrollEnabled = currentAutoScrollEnabled,
                wasUserScrolling = false,
            )
        }
    }

    fun savedLogPreviewLineKey(index: Int): String = "log_preview_line_$index"
}

/**
 * Pure JVM-testable policy governing the collapsible Quick command bar inside
 * [InteractiveToolSessionScreen].
 */
object InteractiveQuickCommandsPolicy {

    const val HIDDEN_PROMPT_NOTE: String = "Quick commands disabled during hidden password prompt"

    sealed interface ClickAction {
        data class Send(val command: String) : ClickAction
        data class Prefill(val textFieldValue: TextFieldValue) : ClickAction
        data object Ignored : ClickAction
    }

    fun shouldShowQuickToggle(quickCommands: List<InteractiveQuickCommand>): Boolean {
        return quickCommands.isNotEmpty()
    }

    fun areQuickChipsEnabled(isRunning: Boolean, isEchoDisabled: Boolean): Boolean {
        return isRunning && !isEchoDisabled
    }

    fun formatChipLabel(command: InteractiveQuickCommand): String {
        return if (command.autoSend) command.label else "${command.label} …"
    }

    fun resolveClick(
        command: InteractiveQuickCommand,
        isRunning: Boolean,
        isEchoDisabled: Boolean,
    ): ClickAction {
        if (!areQuickChipsEnabled(isRunning = isRunning, isEchoDisabled = isEchoDisabled)) {
            return ClickAction.Ignored
        }
        return if (command.autoSend) {
            ClickAction.Send(command.command)
        } else {
            ClickAction.Prefill(
                TextFieldValue(
                    text = command.command,
                    selection = TextRange(command.command.length),
                )
            )
        }
    }
}

/**
 * Dedicated full-screen Material 3 POSIX PTY session view for interactive tools (such as SSH).
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun InteractiveToolSessionScreen(
    toolName: String,
    sessionManager: InteractiveToolSessionManager,
    snackbarHostState: SnackbarHostState,
    onLogSaved: () -> Unit,
    onExit: () -> Unit,
    modifier: Modifier = Modifier,
    quickCommands: List<InteractiveQuickCommand> = emptyList(),
) {
    val resources = LocalResources.current
    val scope = rememberCoroutineScope()
    val state by sessionManager.state.collectAsStateWithLifecycle()
    val listState = rememberLazyListState()

    var inputValue by remember { mutableStateOf(TextFieldValue("")) }
    var manualMaskEnabled by remember { mutableStateOf(false) }
    var showTerminateDialog by remember { mutableStateOf(false) }
    var isTerminating by remember { mutableStateOf(false) }
    var quickDrawerExpanded by remember(quickCommands) { mutableStateOf(false) }

    val effectiveMasked = InteractiveSessionUiPolicy.isSecretInputMasked(
        isEchoDisabled = state.isEchoDisabled,
        manualMaskEnabled = manualMaskEnabled,
        isPasswordPromptActive = state.isPasswordPromptActive,
    )

    fun requestExit() {
        if (isTerminating) return
        when (InteractiveSessionUiPolicy.resolveInteractiveBackAction(state.isRunning)) {
            InteractiveBackAction.SHOW_TERMINATE_CONFIRM -> showTerminateDialog = true
            InteractiveBackAction.EXIT_IMMEDIATELY -> onExit()
        }
    }

    BackHandler(onBack = ::requestExit)

    var autoScrollEnabled by remember { mutableStateOf(true) }
    var isProgrammaticScroll by remember { mutableStateOf(false) }

    // Track user-driven scroll state only; ignore burst-growth layout updates so auto-scroll
    // stays pinned when >= 4 lines arrive before the scroll effect runs.
    LaunchedEffect(listState) {
        var wasUserScrolling = false
        snapshotFlow {
            Triple(
                listState.isScrollInProgress,
                listState.layoutInfo.visibleItemsInfo.lastOrNull()?.index,
                listState.layoutInfo.totalItemsCount,
            )
        }.collect { (scrolling, lastVisible, total) ->
            val update = TerminalAutoScrollPolicy.resolveAutoScrollOnScrollEvent(
                isScrollInProgress = scrolling,
                wasUserScrolling = wasUserScrolling,
                isProgrammaticScroll = isProgrammaticScroll,
                lastVisibleIndex = lastVisible,
                totalItemCount = total,
                currentAutoScrollEnabled = autoScrollEnabled,
            )
            autoScrollEnabled = update.autoScrollEnabled
            wasUserScrolling = update.wasUserScrolling
        }
    }

    // Auto-scroll to bottom when new lines arrive ONLY while auto-scroll is enabled.
    LaunchedEffect(state.lines.lastOrNull()?.sequenceId) {
        if (state.lines.isNotEmpty() && autoScrollEnabled) {
            isProgrammaticScroll = true
            try {
                listState.scrollToItem(state.lines.lastIndex)
            } finally {
                isProgrammaticScroll = false
            }
        }
    }

    // Keep the latest line visible right above the input bar only when the soft keyboard opens
    // and auto-scroll is enabled.
    val imeInsets = WindowInsets.ime
    val density = LocalDensity.current
    val currentLineCount by rememberUpdatedState(state.lines.size)
    LaunchedEffect(imeInsets, density) {
        var previousBottomPx = 0
        snapshotFlow { imeInsets.getBottom(density) }.collect { bottomPx ->
            if (bottomPx > previousBottomPx && currentLineCount > 0 && autoScrollEnabled) {
                isProgrammaticScroll = true
                try {
                    listState.scrollToItem(currentLineCount - 1)
                } finally {
                    isProgrammaticScroll = false
                }
            }
            previousBottomPx = bottomPx
        }
    }

    fun appendToInput(token: String) {
        val next = inputValue.text + token
        inputValue = TextFieldValue(text = next, selection = TextRange(next.length))
    }

    fun submitInput() {
        if (!state.isRunning) return
        val text = inputValue.text
        inputValue = TextFieldValue("")
        sessionManager.sendInputLine(text, masked = effectiveMasked)
        if (manualMaskEnabled) {
            manualMaskEnabled = false
        }
    }

    if (showTerminateDialog) {
        AlertDialog(
            onDismissRequest = { if (!isTerminating) showTerminateDialog = false },
            title = { Text(text = stringResource(R.string.interactive_terminate_title)) },
            text = { Text(text = stringResource(R.string.interactive_terminate_body)) },
            confirmButton = {
                Button(
                    enabled = !isTerminating,
                    onClick = {
                        if (isTerminating) return@Button
                        isTerminating = true
                        showTerminateDialog = false
                        scope.launch {
                            try {
                                sessionManager.terminate()
                                onExit()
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
                Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                    TextButton(
                        enabled = !isTerminating,
                        onClick = {
                            showTerminateDialog = false
                            onExit()
                        },
                    ) {
                        Text(text = stringResource(R.string.interactive_session_detach))
                    }
                    TextButton(
                        enabled = !isTerminating,
                        onClick = { showTerminateDialog = false },
                    ) {
                        Text(text = stringResource(R.string.interactive_terminate_stay))
                    }
                }
            },
        )
    }

    val modeLabel = when (state.executionMode) {
        ExecutionMode.PROOT -> stringResource(R.string.terminal_mode_proot)
        ExecutionMode.ROOT -> stringResource(R.string.terminal_mode_root)
    }
    val statusText = when (state.readiness) {
        TerminalReadiness.CONNECTING -> stringResource(R.string.interactive_status_connecting)
        TerminalReadiness.READY -> {
            if (state.isRunning) {
                stringResource(R.string.interactive_status_ready)
            } else if (state.exitCode != null) {
                stringResource(R.string.interactive_status_exited, state.exitCode ?: 0)
            } else {
                stringResource(R.string.interactive_status_exited_no_code)
            }
        }
        TerminalReadiness.ENDED -> {
            if (state.exitCode != null) {
                stringResource(R.string.interactive_status_exited, state.exitCode ?: 0)
            } else {
                stringResource(R.string.interactive_status_exited_no_code)
            }
        }
        TerminalReadiness.NOT_APPLICABLE -> when {
            state.isRunning -> stringResource(R.string.terminal_status_running, modeLabel)
            state.exitCode != null -> stringResource(R.string.interactive_status_exited, state.exitCode ?: 0)
            else -> stringResource(R.string.terminal_status_stopped, modeLabel)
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
            InteractiveSessionTopBar(
                toolName = toolName,
                statusText = statusText,
                isRunning = state.isRunning,
                canSaveLog = InteractiveSessionUiPolicy.canSaveInteractiveLog(state),
                onRequestExit = ::requestExit,
                onTerminate = {
                    scope.launch {
                        sessionManager.terminate()
                    }
                },
                onClearOutput = { sessionManager.clearOutput() },
                onSaveLog = {
                    scope.launch {
                        try {
                            val saved = sessionManager.saveLog()
                            onLogSaved()
                            snackbarHostState.showSnackbar(
                                resources.getString(R.string.form_log_saved, saved.name)
                            )
                        } catch (ce: CancellationException) {
                            throw ce
                        } catch (_: Exception) {
                            snackbarHostState.showSnackbar(
                                resources.getString(R.string.form_log_save_failed)
                            )
                        }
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
                .imePadding()
                .padding(horizontal = 12.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            if (state.displayCommand.isNotBlank()) {
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = MaterialTheme.shapes.small,
                    color = MaterialTheme.colorScheme.surfaceVariant,
                ) {
                    Text(
                        text = state.displayCommand,
                        style = MaterialTheme.typography.bodySmall.copy(
                            fontFamily = FontFamily.Monospace,
                        ),
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                    )
                }
            }

            if (state.totalDroppedLines > 0L) {
                Text(
                    text = stringResource(R.string.terminal_dropped_lines, state.totalDroppedLines),
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }

            // Bounded output viewport with smart auto-scroll & Jump-to-Bottom overlay
            TerminalOutputViewport(
                lines = state.lines,
                listState = listState,
                isPinnedToBottom = autoScrollEnabled,
                emptyText = stringResource(R.string.interactive_empty_output),
                onJumpToBottom = {
                    autoScrollEnabled = true
                    if (state.lines.isNotEmpty()) {
                        scope.launch {
                            isProgrammaticScroll = true
                            try {
                                listState.animateScrollToItem(state.lines.lastIndex)
                            } finally {
                                isProgrammaticScroll = false
                            }
                        }
                    }
                },
                modifier = Modifier
                    .fillMaxWidth()
                    .weight(1f),
            )

            val hasQuickCommands = InteractiveQuickCommandsPolicy.shouldShowQuickToggle(quickCommands)
            if (hasQuickCommands && quickDrawerExpanded) {
                InteractiveQuickCommandDrawer(
                    quickCommands = quickCommands,
                    isRunning = state.isRunning,
                    effectiveMasked = effectiveMasked,
                    onSendCommand = { cmd ->
                        sessionManager.sendInputLine(cmd, masked = false)
                    },
                    onPrefill = { textFieldValue ->
                        inputValue = textFieldValue
                    },
                )
            }

            // Single-row quick-key strip
            val showF12Key = InteractiveSessionUiPolicy.shouldShowF12ControlKey(state.toolId)
            InteractiveControlKeyStrip(
                hasQuickCommands = hasQuickCommands,
                quickDrawerExpanded = quickDrawerExpanded,
                showF12Key = showF12Key,
                f12Enabled = InteractiveSessionUiPolicy.isF12ControlKeyEnabled(
                    isRunning = state.isRunning,
                    effectiveMasked = effectiveMasked,
                ),
                isRunning = state.isRunning,
                onToggleQuickDrawer = { quickDrawerExpanded = !quickDrawerExpanded },
                onF12 = {
                    sessionManager.sendControlKey(
                        InteractiveControlKey.F12,
                        masked = effectiveMasked,
                    )
                },
                onCtrlC = { sessionManager.sendControlC() },
                onCtrlD = { sessionManager.sendControlD() },
                onTab = { sessionManager.sendTab() },
                onEsc = { sessionManager.sendEscape() },
                onTildeDot = {
                    sessionManager.sendRawBytes(
                        byteArrayOf('\r'.code.toByte(), '~'.code.toByte(), '.'.code.toByte())
                    )
                },
                onAppendToken = ::appendToInput,
                onHistoryUp = {
                    val prev = sessionManager.navigateHistoryUp(inputValue.text)
                    inputValue = TextFieldValue(text = prev, selection = TextRange(prev.length))
                },
                onHistoryDown = {
                    val next = sessionManager.navigateHistoryDown()
                    inputValue = TextFieldValue(text = next, selection = TextRange(next.length))
                },
            )

            if (effectiveMasked) {
                Text(
                    text = stringResource(R.string.interactive_password_mode_hint),
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.primary,
                )
            }

            // Single-line input bar with automatic termios ECHO masking + manual lock toggle
            InteractiveInputBar(
                inputValue = inputValue,
                isRunning = state.isRunning,
                effectiveMasked = effectiveMasked,
                onValueChange = { inputValue = it },
                onToggleManualMask = { manualMaskEnabled = !manualMaskEnabled },
                onSubmit = ::submitInput,
            )
            Spacer(modifier = Modifier.width(0.dp))
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun InteractiveSessionTopBar(
    toolName: String,
    statusText: String,
    isRunning: Boolean,
    canSaveLog: Boolean,
    onRequestExit: () -> Unit,
    onTerminate: () -> Unit,
    onClearOutput: () -> Unit,
    onSaveLog: () -> Unit,
) {
    TopAppBar(
        title = {
            Column {
                Text(
                    text = stringResource(R.string.interactive_session_title, toolName),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Text(
                    text = statusText,
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        },
        navigationIcon = {
            IconButton(onClick = onRequestExit) {
                Icon(
                    imageVector = Icons.AutoMirrored.Outlined.ArrowBack,
                    contentDescription = stringResource(R.string.action_back),
                )
            }
        },
        actions = {
            if (isRunning) {
                IconButton(onClick = onTerminate) {
                    Icon(
                        painter = painterResource(R.drawable.ic_stop),
                        contentDescription = stringResource(R.string.action_stop),
                        tint = MaterialTheme.colorScheme.error,
                    )
                }
            }
            IconButton(onClick = onClearOutput) {
                Icon(
                    imageVector = Icons.Outlined.Clear,
                    contentDescription = stringResource(R.string.action_clear),
                )
            }
            IconButton(
                enabled = canSaveLog,
                onClick = onSaveLog,
            ) {
                Icon(
                    painter = painterResource(R.drawable.ic_save),
                    contentDescription = stringResource(R.string.action_save_log),
                )
            }
        },
    )
}

@Composable
private fun InteractiveQuickCommandDrawer(
    quickCommands: List<InteractiveQuickCommand>,
    isRunning: Boolean,
    effectiveMasked: Boolean,
    onSendCommand: (String) -> Unit,
    onPrefill: (TextFieldValue) -> Unit,
) {
    if (effectiveMasked) {
        Text(
            text = stringResource(R.string.interactive_quick_disabled_secret),
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.error,
        )
    }
    val chipsEnabled = InteractiveQuickCommandsPolicy.areQuickChipsEnabled(
        isRunning = isRunning,
        isEchoDisabled = effectiveMasked,
    )
    LazyRow(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(6.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        itemsIndexed(
            items = quickCommands,
            key = { index, cmd -> "quick:$index:${cmd.label.length}:${cmd.label}:${cmd.command}" },
            contentType = { _, _ -> "quick_command_chip" },
        ) { _, cmd ->
            AssistChip(
                enabled = chipsEnabled,
                onClick = {
                    when (
                        val action = InteractiveQuickCommandsPolicy.resolveClick(
                            command = cmd,
                            isRunning = isRunning,
                            isEchoDisabled = effectiveMasked,
                        )
                    ) {
                        is InteractiveQuickCommandsPolicy.ClickAction.Send -> {
                            onSendCommand(action.command)
                        }
                        is InteractiveQuickCommandsPolicy.ClickAction.Prefill -> {
                            onPrefill(action.textFieldValue)
                        }
                        InteractiveQuickCommandsPolicy.ClickAction.Ignored -> Unit
                    }
                },
                label = {
                    Text(
                        text = InteractiveQuickCommandsPolicy.formatChipLabel(cmd),
                        style = MaterialTheme.typography.labelSmall.copy(
                            fontFamily = FontFamily.Monospace,
                        ),
                    )
                },
            )
        }
    }
}

@Composable
private fun InteractiveControlKeyStrip(
    hasQuickCommands: Boolean,
    quickDrawerExpanded: Boolean,
    showF12Key: Boolean,
    f12Enabled: Boolean,
    isRunning: Boolean,
    onToggleQuickDrawer: () -> Unit,
    onF12: () -> Unit,
    onCtrlC: () -> Unit,
    onCtrlD: () -> Unit,
    onTab: () -> Unit,
    onEsc: () -> Unit,
    onTildeDot: () -> Unit,
    onAppendToken: (String) -> Unit,
    onHistoryUp: () -> Unit,
    onHistoryDown: () -> Unit,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .horizontalScroll(rememberScrollState()),
        horizontalArrangement = Arrangement.spacedBy(6.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        if (hasQuickCommands) {
            FilterChip(
                selected = quickDrawerExpanded,
                onClick = onToggleQuickDrawer,
                label = {
                    Text(
                        text = stringResource(R.string.interactive_quick_toggle),
                        style = MaterialTheme.typography.labelSmall,
                    )
                },
            )
        }
        if (showF12Key) {
            InteractiveQuickKeyChip(
                label = stringResource(R.string.interactive_key_f12),
                enabled = f12Enabled,
                onClick = onF12,
            )
        }
        InteractiveQuickKeyChip(
            label = stringResource(R.string.terminal_key_ctrl_c),
            enabled = isRunning,
            onClick = onCtrlC,
        )
        InteractiveQuickKeyChip(
            label = stringResource(R.string.terminal_key_ctrl_d),
            enabled = isRunning,
            onClick = onCtrlD,
        )
        InteractiveQuickKeyChip(
            label = stringResource(R.string.terminal_key_tab),
            enabled = isRunning,
            onClick = onTab,
        )
        InteractiveQuickKeyChip(
            label = stringResource(R.string.terminal_key_esc),
            enabled = isRunning,
            onClick = onEsc,
        )
        InteractiveQuickKeyChip(
            label = stringResource(R.string.interactive_key_tilde_dot),
            enabled = isRunning,
            onClick = onTildeDot,
        )
        InteractiveQuickKeyChip(
            label = stringResource(R.string.terminal_key_pipe),
            enabled = isRunning,
            onClick = { onAppendToken("|") },
        )
        InteractiveQuickKeyChip(
            label = stringResource(R.string.terminal_key_dash),
            enabled = isRunning,
            onClick = { onAppendToken("-") },
        )
        InteractiveQuickKeyChip(
            label = stringResource(R.string.terminal_key_slash),
            enabled = isRunning,
            onClick = { onAppendToken("/") },
        )
        InteractiveQuickKeyChip(
            label = stringResource(R.string.terminal_key_up),
            enabled = isRunning,
            onClick = onHistoryUp,
        )
        InteractiveQuickKeyChip(
            label = stringResource(R.string.terminal_key_down),
            enabled = isRunning,
            onClick = onHistoryDown,
        )
    }
}

@Composable
private fun InteractiveInputBar(
    inputValue: TextFieldValue,
    isRunning: Boolean,
    effectiveMasked: Boolean,
    onValueChange: (TextFieldValue) -> Unit,
    onToggleManualMask: () -> Unit,
    onSubmit: () -> Unit,
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        OutlinedTextField(
            value = inputValue,
            onValueChange = onValueChange,
            enabled = isRunning,
            modifier = Modifier.weight(1f),
            singleLine = true,
            visualTransformation = if (effectiveMasked) {
                PasswordVisualTransformation()
            } else {
                VisualTransformation.None
            },
            textStyle = MaterialTheme.typography.bodyMedium.copy(
                fontFamily = FontFamily.Monospace,
            ),
            placeholder = {
                Text(
                    text = if (isRunning) {
                        stringResource(R.string.interactive_input_placeholder)
                    } else {
                        stringResource(R.string.interactive_input_ended_placeholder)
                    },
                    style = MaterialTheme.typography.bodyMedium.copy(
                        fontFamily = FontFamily.Monospace,
                    ),
                )
            },
            trailingIcon = {
                IconButton(
                    enabled = isRunning,
                    onClick = onToggleManualMask,
                ) {
                    Icon(
                        imageVector = Icons.Outlined.Lock,
                        contentDescription = stringResource(R.string.interactive_toggle_mask_cd),
                        tint = if (effectiveMasked) {
                            MaterialTheme.colorScheme.primary
                        } else {
                            MaterialTheme.colorScheme.onSurfaceVariant
                        },
                    )
                }
            },
            keyboardOptions = if (effectiveMasked) {
                KeyboardOptions(
                    autoCorrectEnabled = false,
                    keyboardType = KeyboardType.Password,
                    imeAction = ImeAction.Send,
                )
            } else {
                KeyboardOptions(
                    autoCorrectEnabled = false,
                    imeAction = ImeAction.Send,
                )
            },
            keyboardActions = KeyboardActions(onSend = { onSubmit() }),
        )
        FilledTonalIconButton(
            enabled = isRunning,
            onClick = onSubmit,
        ) {
            Icon(
                imageVector = Icons.AutoMirrored.Outlined.Send,
                contentDescription = stringResource(R.string.action_send),
            )
        }
    }
}

@Composable
private fun InteractiveQuickKeyChip(
    label: String,
    enabled: Boolean,
    onClick: () -> Unit,
) {
    SuggestionChip(
        enabled = enabled,
        onClick = onClick,
        label = {
            Text(
                text = label,
                style = MaterialTheme.typography.labelSmall.copy(
                    fontFamily = FontFamily.Monospace,
                ),
            )
        },
    )
}

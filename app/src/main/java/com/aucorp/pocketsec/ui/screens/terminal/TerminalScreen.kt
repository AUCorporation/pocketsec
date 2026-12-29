package com.aucorp.pocketsec.ui.screens.terminal

import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.ime
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.Send
import androidx.compose.material.icons.outlined.Clear
import androidx.compose.material.icons.outlined.KeyboardArrowDown
import androidx.compose.material.icons.outlined.Refresh
import androidx.compose.material3.AssistChip
import androidx.compose.material3.AssistChipDefaults
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilledTonalIconButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedCard
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.SuggestionChip
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.runtime.snapshotFlow
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalResources
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.aucorp.pocketsec.R
import com.aucorp.pocketsec.core.ExecutionMode
import com.aucorp.pocketsec.core.execution.LogLine
import com.aucorp.pocketsec.core.execution.StreamType
import com.aucorp.pocketsec.core.execution.TerminalSessionManager
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch

/**
 * Interactive Alpine `/bin/sh` terminal backed by a bounded ring buffer and quick-key bar.
 */
@Composable
fun TerminalScreen(
    terminalSessionManager: TerminalSessionManager,
    isRootfsReady: Boolean,
    snackbarHostState: SnackbarHostState,
    onInstallAlpine: () -> Unit,
    onOpenLogsAndSystem: () -> Unit,
    modifier: Modifier = Modifier,
    listState: LazyListState = rememberLazyListState(),
) {
    if (!isRootfsReady) {
        Column(
            modifier = modifier
                .fillMaxSize()
                .padding(24.dp),
            verticalArrangement = Arrangement.Center,
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Icon(
                painter = painterResource(R.drawable.ic_terminal),
                contentDescription = null,
                modifier = Modifier.size(48.dp),
                tint = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Spacer(modifier = Modifier.height(16.dp))
            OutlinedCard(modifier = Modifier.fillMaxWidth()) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(20.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                ) {
                    Text(
                        text = stringResource(R.string.terminal_setup_title),
                        style = MaterialTheme.typography.titleLarge,
                        textAlign = TextAlign.Center,
                    )
                    Text(
                        text = stringResource(R.string.terminal_setup_body),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        textAlign = TextAlign.Center,
                    )
                    Button(onClick = onInstallAlpine) {
                        Text(text = stringResource(R.string.alpine_install_button))
                    }
                    OutlinedButton(onClick = onOpenLogsAndSystem) {
                        Text(text = stringResource(R.string.terminal_open_system_button))
                    }
                }
            }
        }
        return
    }

    val resources = LocalResources.current
    val scope = rememberCoroutineScope()
    val state by terminalSessionManager.state.collectAsStateWithLifecycle()

    var inputText by rememberSaveable { mutableStateOf("") }
    var ctrlActive by rememberSaveable { mutableStateOf(false) }

    LaunchedEffect(isRootfsReady) {
        if (isRootfsReady) {
            terminalSessionManager.startIfNeeded()
        }
    }

    var autoScrollEnabled by rememberSaveable { mutableStateOf(true) }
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

    fun submitInput() {
        val raw = inputText
        if (ctrlActive && raw.length == 1) {
            ctrlActive = false
            inputText = ""
            when (raw.lowercase()) {
                "c" -> terminalSessionManager.sendControlC()
                "d" -> terminalSessionManager.sendEof()
                "l" -> terminalSessionManager.clearOutput()
                else -> terminalSessionManager.sendCommand(raw)
            }
            return
        }
        ctrlActive = false
        inputText = ""
        terminalSessionManager.sendCommand(raw)
    }

    val modeLabel = when (state.executionMode) {
        ExecutionMode.PROOT -> stringResource(R.string.terminal_mode_proot)
        ExecutionMode.ROOT -> stringResource(R.string.terminal_mode_root)
    }
    val statusText = if (state.isRunning) {
        stringResource(R.string.terminal_status_running, modeLabel)
    } else {
        stringResource(R.string.terminal_status_stopped, modeLabel)
    }

    Column(
        modifier = modifier
            .fillMaxSize()
            .imePadding()
            .padding(horizontal = 12.dp, vertical = 8.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        // Compact status + session actions header
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Surface(
                shape = MaterialTheme.shapes.small,
                color = if (state.isRunning) {
                    MaterialTheme.colorScheme.secondaryContainer
                } else {
                    MaterialTheme.colorScheme.surfaceVariant
                },
                contentColor = if (state.isRunning) {
                    MaterialTheme.colorScheme.onSecondaryContainer
                } else {
                    MaterialTheme.colorScheme.onSurfaceVariant
                },
            ) {
                Text(
                    text = statusText,
                    style = MaterialTheme.typography.labelMedium,
                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
                )
            }

            Row(
                horizontalArrangement = Arrangement.spacedBy(4.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                IconButton(onClick = { terminalSessionManager.restart() }) {
                    Icon(
                        imageVector = Icons.Outlined.Refresh,
                        contentDescription = stringResource(R.string.action_restart),
                    )
                }
                IconButton(onClick = { terminalSessionManager.clearOutput() }) {
                    Icon(
                        imageVector = Icons.Outlined.Clear,
                        contentDescription = stringResource(R.string.action_clear),
                    )
                }
                IconButton(
                    enabled = state.lines.isNotEmpty(),
                    onClick = {
                        scope.launch {
                            try {
                                val saved = terminalSessionManager.saveLog()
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
                ) {
                    Icon(
                        painter = painterResource(R.drawable.ic_save),
                        contentDescription = stringResource(R.string.action_save_log),
                    )
                }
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
            emptyText = stringResource(R.string.terminal_empty_output),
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

        // Single-row quick-key bar
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(6.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            FilterChip(
                selected = ctrlActive,
                onClick = { ctrlActive = !ctrlActive },
                label = {
                    Text(
                        text = stringResource(R.string.terminal_key_ctrl),
                        style = MaterialTheme.typography.labelSmall,
                    )
                },
            )
            if (ctrlActive) {
                SuggestionChip(
                    onClick = {
                        ctrlActive = false
                        terminalSessionManager.sendControlC()
                    },
                    label = { Text(stringResource(R.string.terminal_key_ctrl_c)) },
                )
                SuggestionChip(
                    onClick = {
                        ctrlActive = false
                        terminalSessionManager.sendEof()
                    },
                    label = { Text(stringResource(R.string.terminal_key_ctrl_d)) },
                )
                SuggestionChip(
                    onClick = {
                        ctrlActive = false
                        terminalSessionManager.clearOutput()
                    },
                    label = { Text(stringResource(R.string.terminal_key_ctrl_l)) },
                )
            }
            QuickKeyChip(
                label = stringResource(R.string.terminal_key_tab),
                onClick = { inputText += "\t" },
            )
            QuickKeyChip(
                label = stringResource(R.string.terminal_key_pipe),
                onClick = { inputText += "|" },
            )
            QuickKeyChip(
                label = stringResource(R.string.terminal_key_dash),
                onClick = { inputText += "-" },
            )
            QuickKeyChip(
                label = stringResource(R.string.terminal_key_slash),
                onClick = { inputText += "/" },
            )
            QuickKeyChip(
                label = stringResource(R.string.terminal_key_esc),
                onClick = { ctrlActive = false },
            )
            QuickKeyChip(
                label = stringResource(R.string.terminal_key_up),
                onClick = { inputText = terminalSessionManager.navigateHistoryUp(inputText) },
            )
            QuickKeyChip(
                label = stringResource(R.string.terminal_key_down),
                onClick = { inputText = terminalSessionManager.navigateHistoryDown() },
            )
        }

        // Single-line command input row
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            OutlinedTextField(
                value = inputText,
                onValueChange = { updated ->
                    if (ctrlActive && updated.length == 1) {
                        val lower = updated.lowercase()
                        when (lower) {
                            "c" -> {
                                ctrlActive = false
                                inputText = ""
                                terminalSessionManager.sendControlC()
                                return@OutlinedTextField
                            }
                            "d" -> {
                                ctrlActive = false
                                inputText = ""
                                terminalSessionManager.sendEof()
                                return@OutlinedTextField
                            }
                            "l" -> {
                                ctrlActive = false
                                inputText = ""
                                terminalSessionManager.clearOutput()
                                return@OutlinedTextField
                            }
                        }
                    }
                    inputText = updated
                },
                modifier = Modifier.weight(1f),
                singleLine = true,
                textStyle = MaterialTheme.typography.bodyMedium.copy(
                    fontFamily = FontFamily.Monospace,
                ),
                placeholder = {
                    Text(
                        text = stringResource(R.string.terminal_input_placeholder),
                        style = MaterialTheme.typography.bodyMedium.copy(
                            fontFamily = FontFamily.Monospace,
                        ),
                    )
                },
                keyboardOptions = KeyboardOptions(imeAction = ImeAction.Send),
                keyboardActions = KeyboardActions(onSend = { submitInput() }),
            )
            FilledTonalIconButton(onClick = { submitInput() }) {
                Icon(
                    imageVector = Icons.AutoMirrored.Outlined.Send,
                    contentDescription = stringResource(R.string.action_send),
                )
            }
        }
        Spacer(modifier = Modifier.width(0.dp))
    }
}

@Composable
internal fun TerminalOutputViewport(
    lines: List<LogLine>,
    listState: LazyListState,
    isPinnedToBottom: Boolean,
    emptyText: String,
    onJumpToBottom: () -> Unit,
    modifier: Modifier = Modifier,
) {
    Surface(
        modifier = modifier,
        shape = MaterialTheme.shapes.small,
        tonalElevation = 1.dp,
        color = MaterialTheme.colorScheme.surfaceContainerLowest,
    ) {
        Box(modifier = Modifier.fillMaxSize()) {
            if (lines.isEmpty()) {
                Text(
                    text = emptyText,
                    style = MaterialTheme.typography.bodySmall.copy(
                        fontFamily = FontFamily.Monospace,
                    ),
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(12.dp),
                )
            } else {
                LazyColumn(
                    state = listState,
                    modifier = Modifier.fillMaxSize(),
                    contentPadding = PaddingValues(10.dp),
                    verticalArrangement = Arrangement.spacedBy(2.dp),
                ) {
                    items(
                        items = lines,
                        key = { line -> line.sequenceId },
                        contentType = { "terminal_line" },
                    ) { line ->
                        TerminalLineRow(line = line)
                    }
                }
            }

            if (TerminalAutoScrollPolicy.shouldShowJumpToBottom(
                    isPinnedToBottom = isPinnedToBottom,
                    totalItemCount = lines.size,
                )
            ) {
                AssistChip(
                    onClick = onJumpToBottom,
                    label = {
                        Text(
                            text = stringResource(R.string.terminal_jump_to_bottom),
                            style = MaterialTheme.typography.labelSmall,
                        )
                    },
                    leadingIcon = {
                        Icon(
                            imageVector = Icons.Outlined.KeyboardArrowDown,
                            contentDescription = stringResource(R.string.terminal_jump_to_bottom_cd),
                            modifier = Modifier.size(16.dp),
                        )
                    },
                    colors = AssistChipDefaults.assistChipColors(
                        containerColor = MaterialTheme.colorScheme.secondaryContainer,
                        labelColor = MaterialTheme.colorScheme.onSecondaryContainer,
                        leadingIconContentColor = MaterialTheme.colorScheme.onSecondaryContainer,
                    ),
                    modifier = Modifier
                        .align(Alignment.BottomEnd)
                        .padding(end = 8.dp, bottom = 6.dp),
                )
            }
        }
    }
}

@Composable
internal fun TerminalLineRow(
    line: LogLine,
) {
    val color = when (line.stream) {
        StreamType.STDERR -> MaterialTheme.colorScheme.error
        StreamType.SYSTEM -> MaterialTheme.colorScheme.primary
        StreamType.STDOUT -> MaterialTheme.colorScheme.onSurface
    }
    Text(
        text = line.text,
        style = MaterialTheme.typography.bodySmall.copy(
            fontFamily = FontFamily.Monospace,
        ),
        color = color,
        modifier = Modifier.fillMaxWidth(),
    )
}

@Composable
private fun QuickKeyChip(
    label: String,
    onClick: () -> Unit,
) {
    SuggestionChip(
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

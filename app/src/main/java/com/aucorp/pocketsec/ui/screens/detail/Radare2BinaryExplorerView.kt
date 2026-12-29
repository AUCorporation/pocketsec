package com.aucorp.pocketsec.ui.screens.detail

import androidx.compose.foundation.ScrollState
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.material.icons.outlined.Close
import androidx.compose.material.icons.outlined.Info
import androidx.compose.material.icons.outlined.Refresh
import androidx.compose.material.icons.outlined.Search
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedCard
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.PrimaryTabRow
import androidx.compose.material3.Surface
import androidx.compose.material3.Tab
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.aucorp.pocketsec.R
import com.aucorp.pocketsec.core.explorer.ExplorerVirtualizationKeys
import com.aucorp.pocketsec.core.explorer.Radare2DisassemblyResult
import com.aucorp.pocketsec.core.explorer.Radare2ExplorerState
import com.aucorp.pocketsec.core.explorer.Radare2ExplorerTab
import com.aucorp.pocketsec.core.explorer.Radare2FunctionEntry
import com.aucorp.pocketsec.core.explorer.Radare2SectionEntry
import com.aucorp.pocketsec.core.explorer.Radare2StringEntry

/**
 * Pure JVM-testable policy helpers for the `radare2` (`BINARY_JSON`) Visual Binary Explorer.
 */
object Radare2ExplorerUiPolicy {

    fun canRunInspectorAction(
        isInstalled: Boolean,
        isBusy: Boolean,
        isAnyRunActive: Boolean,
        isInteractiveMode: Boolean,
        hasTargetPath: Boolean,
    ): Boolean {
        return isInstalled && !isBusy && !isAnyRunActive && !isInteractiveMode && hasTargetPath
    }

    fun resolveNextStateForTarget(
        current: Radare2ExplorerState,
        currentTargetPath: String?,
    ): Radare2ExplorerState {
        val normalized = currentTargetPath?.trim()?.takeIf { it.isNotEmpty() }
        return if (current.targetBinaryPath == normalized) {
            current
        } else {
            Radare2ExplorerState(
                targetBinaryPath = normalized,
                activeTab = current.activeTab,
            )
        }
    }

    fun shouldFallbackToLinearDisasm(result: Radare2DisassemblyResult): Boolean {
        return result.lines.isEmpty()
    }

    fun filterSections(
        entries: List<Radare2SectionEntry>,
        query: String,
    ): List<Radare2SectionEntry> {
        val q = query.trim().lowercase()
        if (q.isEmpty()) return entries
        return entries.filter { entry ->
            entry.name.lowercase().contains(q) ||
                entry.vaddrHex.lowercase().contains(q) ||
                entry.perm.lowercase().contains(q)
        }
    }

    fun filterStrings(
        entries: List<Radare2StringEntry>,
        query: String,
    ): List<Radare2StringEntry> {
        val q = query.trim().lowercase()
        if (q.isEmpty()) return entries
        return entries.filter { entry ->
            entry.value.lowercase().contains(q) ||
                entry.section.lowercase().contains(q) ||
                entry.vaddrHex.lowercase().contains(q)
        }
    }

    fun filterFunctions(
        entries: List<Radare2FunctionEntry>,
        query: String,
    ): List<Radare2FunctionEntry> {
        val q = query.trim().lowercase()
        if (q.isEmpty()) return entries
        return entries.filter { entry ->
            entry.name.lowercase().contains(q) ||
                entry.offsetHex.lowercase().contains(q)
        }
    }
}

/**
 * Pure Material 3 Visual Binary Explorer for `radare2` (`ExplorerMode.BINARY_JSON`).
 * Rendered as a flat `Column` to remain safe inside the outer `LazyColumn`.
 */
@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun Radare2BinaryExplorerView(
    state: Radare2ExplorerState,
    hasTargetPath: Boolean,
    isInteractiveMode: Boolean,
    isAnyRunActive: Boolean,
    isInstalled: Boolean,
    onSelectTab: (Radare2ExplorerTab) -> Unit,
    onLoadTab: (Radare2ExplorerTab) -> Unit,
    onSelectFunction: (Radare2FunctionEntry) -> Unit,
    onCloseDisassembly: () -> Unit,
    onCopyText: (String) -> Unit,
    onViewRawOutput: () -> Unit,
    modifier: Modifier = Modifier,
) {
    var filterQuery by remember(state.activeTab, state.targetBinaryPath) { mutableStateOf("") }
    val actionsEnabled = Radare2ExplorerUiPolicy.canRunInspectorAction(
        isInstalled = isInstalled,
        isBusy = state.isBusy,
        isAnyRunActive = isAnyRunActive,
        isInteractiveMode = isInteractiveMode,
        hasTargetPath = hasTargetPath,
    )

    Column(
        modifier = modifier.fillMaxWidth(),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        if (isInteractiveMode) {
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = MaterialTheme.shapes.small,
                color = MaterialTheme.colorScheme.secondaryContainer,
                contentColor = MaterialTheme.colorScheme.onSecondaryContainer,
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(12.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Icon(
                        imageVector = Icons.Outlined.Info,
                        contentDescription = null,
                        modifier = Modifier.size(18.dp),
                    )
                    Text(
                        text = stringResource(R.string.explorer_r2_interactive_precedence),
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
            }
        }

        val tabs = listOf(
            Radare2ExplorerTab.SECTIONS to R.string.explorer_r2_tab_sections,
            Radare2ExplorerTab.STRINGS to R.string.explorer_r2_tab_strings,
            Radare2ExplorerTab.FUNCTIONS to R.string.explorer_r2_tab_functions,
        )
        val selectedIndex = tabs.indexOfFirst { it.first == state.activeTab }.coerceAtLeast(0)

        PrimaryTabRow(selectedTabIndex = selectedIndex) {
            tabs.forEachIndexed { index, (tab, labelRes) ->
                Tab(
                    selected = index == selectedIndex,
                    onClick = { onSelectTab(tab) },
                    text = {
                        Text(
                            text = stringResource(labelRes),
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    },
                )
            }
        }

        if (state.isBusy || isAnyRunActive) {
            LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
            if (!state.activeOperation.isNullOrBlank()) {
                Text(
                    text = state.activeOperation,
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        }

        if (!state.errorMessage.isNullOrBlank()) {
            Text(
                text = state.errorMessage,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.error,
            )
        }

        val showFilterField = !(state.activeTab == Radare2ExplorerTab.FUNCTIONS && state.selectedFunction != null)
        if (showFilterField) {
            FlowRow(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                FilledTonalButton(
                    enabled = actionsEnabled,
                    onClick = { onLoadTab(state.activeTab) },
                ) {
                    Icon(
                        imageVector = Icons.Outlined.Refresh,
                        contentDescription = null,
                        modifier = Modifier.size(16.dp),
                    )
                    Spacer(modifier = Modifier.width(6.dp))
                    Text(text = stringResource(R.string.explorer_r2_load_refresh))
                }
            }

            OutlinedTextField(
                value = filterQuery,
                onValueChange = { filterQuery = it },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
                placeholder = { Text(stringResource(R.string.explorer_r2_filter_hint)) },
                leadingIcon = {
                    Icon(
                        imageVector = Icons.Outlined.Search,
                        contentDescription = stringResource(R.string.action_search),
                    )
                },
                trailingIcon = {
                    if (filterQuery.isNotEmpty()) {
                        IconButton(onClick = { filterQuery = "" }) {
                            Icon(
                                imageVector = Icons.Outlined.Close,
                                contentDescription = stringResource(R.string.action_clear),
                            )
                        }
                    }
                },
            )
        }

        when (state.activeTab) {
            Radare2ExplorerTab.SECTIONS -> {
                val result = state.sections
                if (result == null) {
                    ExplorerEmptyStateCard(
                        message = stringResource(R.string.explorer_r2_empty_sections),
                        onViewRawOutput = onViewRawOutput,
                    )
                } else if (!result.parseError.isNullOrBlank()) {
                    ExplorerEmptyStateCard(
                        message = result.parseError,
                        onViewRawOutput = onViewRawOutput,
                    )
                } else {
                    if (result.truncated) {
                        Text(
                            text = stringResource(R.string.explorer_r2_truncated),
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.tertiary,
                        )
                    }
                    val filtered = remember(result.entries, filterQuery) {
                        Radare2ExplorerUiPolicy.filterSections(result.entries, filterQuery)
                    }
                    if (filtered.isEmpty()) {
                        ExplorerEmptyStateCard(
                            message = stringResource(R.string.explorer_r2_no_matches),
                            onViewRawOutput = onViewRawOutput,
                        )
                    } else {
                        for (section in filtered) {
                            OutlinedCard(modifier = Modifier.fillMaxWidth()) {
                                Column(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(12.dp),
                                    verticalArrangement = Arrangement.spacedBy(6.dp),
                                ) {
                                    FlowRow(
                                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                                        verticalArrangement = Arrangement.spacedBy(4.dp),
                                    ) {
                                        Text(
                                            text = section.name,
                                            style = MaterialTheme.typography.bodyMedium.copy(
                                                fontFamily = FontFamily.Monospace,
                                            ),
                                            fontWeight = FontWeight.SemiBold,
                                            modifier = Modifier.align(Alignment.CenterVertically),
                                        )
                                        if (section.perm.isNotBlank()) {
                                            R2Badge(
                                                text = section.perm,
                                                containerColor = MaterialTheme.colorScheme.secondaryContainer,
                                                contentColor = MaterialTheme.colorScheme.onSecondaryContainer,
                                            )
                                        }
                                    }
                                    FlowRow(
                                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                                        verticalArrangement = Arrangement.spacedBy(4.dp),
                                    ) {
                                        Text(
                                            text = section.vaddrHex,
                                            style = MaterialTheme.typography.labelSmall.copy(
                                                fontFamily = FontFamily.Monospace,
                                            ),
                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        )
                                        Text(
                                            text = "${section.size} B",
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

            Radare2ExplorerTab.STRINGS -> {
                val result = state.strings
                if (result == null) {
                    ExplorerEmptyStateCard(
                        message = stringResource(R.string.explorer_r2_empty_strings),
                        onViewRawOutput = onViewRawOutput,
                    )
                } else if (!result.parseError.isNullOrBlank()) {
                    ExplorerEmptyStateCard(
                        message = result.parseError,
                        onViewRawOutput = onViewRawOutput,
                    )
                } else {
                    if (result.truncated) {
                        Text(
                            text = stringResource(R.string.explorer_r2_truncated),
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.tertiary,
                        )
                    }
                    val filtered = remember(result.entries, filterQuery) {
                        Radare2ExplorerUiPolicy.filterStrings(result.entries, filterQuery)
                    }
                    if (filtered.isEmpty()) {
                        ExplorerEmptyStateCard(
                            message = stringResource(R.string.explorer_r2_no_matches),
                            onViewRawOutput = onViewRawOutput,
                        )
                    } else {
                        for (entry in filtered) {
                            OutlinedCard(modifier = Modifier.fillMaxWidth()) {
                                Column(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(12.dp),
                                    verticalArrangement = Arrangement.spacedBy(6.dp),
                                ) {
                                    FlowRow(
                                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                                        verticalArrangement = Arrangement.spacedBy(4.dp),
                                    ) {
                                        R2Badge(
                                            text = entry.vaddrHex,
                                            containerColor = MaterialTheme.colorScheme.primaryContainer,
                                            contentColor = MaterialTheme.colorScheme.onPrimaryContainer,
                                        )
                                        if (entry.section.isNotBlank()) {
                                            R2Badge(
                                                text = entry.section,
                                                containerColor = MaterialTheme.colorScheme.surfaceVariant,
                                                contentColor = MaterialTheme.colorScheme.onSurfaceVariant,
                                            )
                                        }
                                    }
                                    Text(
                                        text = entry.value,
                                        style = MaterialTheme.typography.bodySmall.copy(
                                            fontFamily = FontFamily.Monospace,
                                        ),
                                        maxLines = 4,
                                        overflow = TextOverflow.Ellipsis,
                                    )
                                    OutlinedButton(onClick = { onCopyText(entry.value) }) {
                                        Icon(
                                            painter = painterResource(R.drawable.ic_copy),
                                            contentDescription = null,
                                            modifier = Modifier.size(15.dp),
                                        )
                                        Spacer(modifier = Modifier.width(6.dp))
                                        Text(text = stringResource(R.string.action_copy))
                                    }
                                }
                            }
                        }
                    }
                }
            }

            Radare2ExplorerTab.FUNCTIONS -> {
                val selectedFn = state.selectedFunction
                val disasm = state.disassembly
                if (selectedFn != null) {
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        TextButton(onClick = onCloseDisassembly) {
                            Icon(
                                imageVector = Icons.AutoMirrored.Outlined.ArrowBack,
                                contentDescription = stringResource(R.string.action_back),
                                modifier = Modifier.size(16.dp),
                            )
                            Spacer(modifier = Modifier.width(4.dp))
                            Text(text = stringResource(R.string.action_close))
                        }
                        if (disasm != null && disasm.lines.isNotEmpty()) {
                            OutlinedButton(
                                onClick = { onCopyText(disasm.lines.joinToString("\n")) },
                            ) {
                                Icon(
                                    painter = painterResource(R.drawable.ic_copy),
                                    contentDescription = null,
                                    modifier = Modifier.size(15.dp),
                                )
                                Spacer(modifier = Modifier.width(6.dp))
                                Text(text = stringResource(R.string.action_copy))
                            }
                        }
                    }

                    OutlinedCard(modifier = Modifier.fillMaxWidth()) {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(12.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            FlowRow(
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                                verticalArrangement = Arrangement.spacedBy(4.dp),
                            ) {
                                Text(
                                    text = selectedFn.name,
                                    style = MaterialTheme.typography.titleSmall.copy(
                                        fontFamily = FontFamily.Monospace,
                                    ),
                                    fontWeight = FontWeight.SemiBold,
                                    modifier = Modifier.align(Alignment.CenterVertically),
                                )
                                R2Badge(
                                    text = selectedFn.offsetHex,
                                    containerColor = MaterialTheme.colorScheme.primaryContainer,
                                    contentColor = MaterialTheme.colorScheme.onPrimaryContainer,
                                )
                            }
                            HorizontalDivider()
                            if (disasm == null) {
                                Text(
                                    text = if (state.isBusy) {
                                        stringResource(R.string.explorer_r2_loading_disasm)
                                    } else {
                                        stringResource(R.string.explorer_r2_empty_disasm)
                                    },
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            } else if (disasm.lines.isEmpty()) {
                                Text(
                                    text = stringResource(R.string.explorer_r2_empty_disasm),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            } else {
                                Column(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .horizontalScroll(rememberScrollState()),
                                    verticalArrangement = Arrangement.spacedBy(2.dp),
                                ) {
                                    for (line in disasm.lines) {
                                        Text(
                                            text = line,
                                            style = MaterialTheme.typography.bodySmall.copy(
                                                fontFamily = FontFamily.Monospace,
                                            ),
                                            softWrap = false,
                                        )
                                    }
                                }
                                if (disasm.truncated) {
                                    Text(
                                        text = stringResource(R.string.explorer_r2_truncated),
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.tertiary,
                                    )
                                }
                            }
                        }
                    }
                } else {
                    val result = state.functions
                    if (result == null) {
                        ExplorerEmptyStateCard(
                            message = stringResource(R.string.explorer_r2_empty_functions),
                            onViewRawOutput = onViewRawOutput,
                        )
                    } else if (!result.parseError.isNullOrBlank()) {
                        ExplorerEmptyStateCard(
                            message = result.parseError,
                            onViewRawOutput = onViewRawOutput,
                        )
                    } else {
                        if (result.truncated) {
                            Text(
                                text = stringResource(R.string.explorer_r2_truncated),
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.tertiary,
                            )
                        }
                        val filtered = remember(result.entries, filterQuery) {
                            Radare2ExplorerUiPolicy.filterFunctions(result.entries, filterQuery)
                        }
                        if (filtered.isEmpty()) {
                            ExplorerEmptyStateCard(
                                message = stringResource(R.string.explorer_r2_no_matches),
                                onViewRawOutput = onViewRawOutput,
                            )
                        } else {
                            for (fn in filtered) {
                                OutlinedCard(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .then(
                                            if (actionsEnabled) {
                                                Modifier.clickable { onSelectFunction(fn) }
                                            } else {
                                                Modifier
                                            }
                                        ),
                                ) {
                                    Column(
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .padding(12.dp),
                                        verticalArrangement = Arrangement.spacedBy(4.dp),
                                    ) {
                                        Text(
                                            text = fn.name,
                                            style = MaterialTheme.typography.bodyMedium.copy(
                                                fontFamily = FontFamily.Monospace,
                                            ),
                                            fontWeight = FontWeight.Medium,
                                        )
                                        FlowRow(
                                            horizontalArrangement = Arrangement.spacedBy(12.dp),
                                            verticalArrangement = Arrangement.spacedBy(4.dp),
                                        ) {
                                            Text(
                                                text = fn.offsetHex,
                                                style = MaterialTheme.typography.labelSmall.copy(
                                                    fontFamily = FontFamily.Monospace,
                                                ),
                                                color = MaterialTheme.colorScheme.primary,
                                            )
                                            Text(
                                                text = "${fn.size} B",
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
            }
        }
    }
}

@Composable
private fun R2Badge(
    text: String,
    containerColor: androidx.compose.ui.graphics.Color,
    contentColor: androidx.compose.ui.graphics.Color,
) {
    Surface(
        shape = RoundedCornerShape(6.dp),
        color = containerColor,
        contentColor = contentColor,
    ) {
        Text(
            text = text,
            style = MaterialTheme.typography.labelSmall.copy(fontFamily = FontFamily.Monospace),
            fontWeight = FontWeight.SemiBold,
            modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
        )
    }
}

/**
 * Direct `LazyListScope` virtualization for the `radare2` (`BINARY_JSON`) Visual Binary Explorer.
 */
fun LazyListScope.radare2BinaryExplorerItems(
    state: Radare2ExplorerState,
    filterQuery: String,
    onFilterQueryChange: (String) -> Unit,
    filteredSections: List<Radare2SectionEntry>,
    filteredStrings: List<Radare2StringEntry>,
    filteredFunctions: List<Radare2FunctionEntry>,
    hasTargetPath: Boolean,
    isInteractiveMode: Boolean,
    isAnyRunActive: Boolean,
    isInstalled: Boolean,
    disasmHorizontalScrollState: ScrollState,
    onSelectTab: (Radare2ExplorerTab) -> Unit,
    onLoadTab: (Radare2ExplorerTab) -> Unit,
    onSelectFunction: (Radare2FunctionEntry) -> Unit,
    onCloseDisassembly: () -> Unit,
    onCopyText: (String) -> Unit,
    onViewRawOutput: () -> Unit,
) {
    val actionsEnabled = Radare2ExplorerUiPolicy.canRunInspectorAction(
        isInstalled = isInstalled,
        isBusy = state.isBusy,
        isAnyRunActive = isAnyRunActive,
        isInteractiveMode = isInteractiveMode,
        hasTargetPath = hasTargetPath,
    )

    item(key = "r2_header", contentType = "r2_header") {
        Radare2ExplorerHeader(
            state = state,
            filterQuery = filterQuery,
            onFilterQueryChange = onFilterQueryChange,
            actionsEnabled = actionsEnabled,
            isInteractiveMode = isInteractiveMode,
            isAnyRunActive = isAnyRunActive,
            onSelectTab = onSelectTab,
            onLoadTab = onLoadTab,
        )
    }

    when (state.activeTab) {
        Radare2ExplorerTab.SECTIONS -> {
            val result = state.sections
            when {
                result == null -> item(key = "r2_sec_empty", contentType = "r2_empty") {
                    ExplorerEmptyStateCard(
                        message = stringResource(R.string.explorer_r2_empty_sections),
                        onViewRawOutput = onViewRawOutput,
                    )
                }
                !result.parseError.isNullOrBlank() -> item(key = "r2_sec_err", contentType = "r2_empty") {
                    ExplorerEmptyStateCard(message = result.parseError, onViewRawOutput = onViewRawOutput)
                }
                else -> {
                    if (result.truncated) {
                        item(key = "r2_sec_trunc", contentType = "r2_notice") {
                            Text(
                                text = stringResource(R.string.explorer_r2_truncated),
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.tertiary,
                            )
                        }
                    }
                    if (filteredSections.isEmpty()) {
                        item(key = "r2_sec_nomatch", contentType = "r2_empty") {
                            ExplorerEmptyStateCard(
                                message = stringResource(R.string.explorer_r2_no_matches),
                                onViewRawOutput = onViewRawOutput,
                            )
                        }
                    } else {
                        itemsIndexed(
                            items = filteredSections,
                            key = ExplorerVirtualizationKeys::radare2SectionKey,
                            contentType = { _, _ -> "r2_section_item" },
                        ) { _, section ->
                            OutlinedCard(modifier = Modifier.fillMaxWidth()) {
                                Column(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(12.dp),
                                    verticalArrangement = Arrangement.spacedBy(6.dp),
                                ) {
                                    Row(
                                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                                        verticalAlignment = Alignment.CenterVertically,
                                    ) {
                                        Text(
                                            text = section.name,
                                            style = MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace),
                                            fontWeight = FontWeight.SemiBold,
                                        )
                                        if (section.perm.isNotBlank()) {
                                            R2Badge(
                                                text = section.perm,
                                                containerColor = MaterialTheme.colorScheme.secondaryContainer,
                                                contentColor = MaterialTheme.colorScheme.onSecondaryContainer,
                                            )
                                        }
                                    }
                                    Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                                        Text(
                                            text = section.vaddrHex,
                                            style = MaterialTheme.typography.labelSmall.copy(fontFamily = FontFamily.Monospace),
                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        )
                                        Text(
                                            text = "${section.size} B",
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
        }

        Radare2ExplorerTab.STRINGS -> {
            val result = state.strings
            when {
                result == null -> item(key = "r2_str_empty", contentType = "r2_empty") {
                    ExplorerEmptyStateCard(
                        message = stringResource(R.string.explorer_r2_empty_strings),
                        onViewRawOutput = onViewRawOutput,
                    )
                }
                !result.parseError.isNullOrBlank() -> item(key = "r2_str_err", contentType = "r2_empty") {
                    ExplorerEmptyStateCard(message = result.parseError, onViewRawOutput = onViewRawOutput)
                }
                else -> {
                    if (result.truncated) {
                        item(key = "r2_str_trunc", contentType = "r2_notice") {
                            Text(
                                text = stringResource(R.string.explorer_r2_truncated),
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.tertiary,
                            )
                        }
                    }
                    if (filteredStrings.isEmpty()) {
                        item(key = "r2_str_nomatch", contentType = "r2_empty") {
                            ExplorerEmptyStateCard(
                                message = stringResource(R.string.explorer_r2_no_matches),
                                onViewRawOutput = onViewRawOutput,
                            )
                        }
                    } else {
                        itemsIndexed(
                            items = filteredStrings,
                            key = ExplorerVirtualizationKeys::radare2StringKey,
                            contentType = { _, _ -> "r2_string_item" },
                        ) { _, entry ->
                            OutlinedCard(modifier = Modifier.fillMaxWidth()) {
                                Column(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(12.dp),
                                    verticalArrangement = Arrangement.spacedBy(6.dp),
                                ) {
                                    Row(
                                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                                        verticalAlignment = Alignment.CenterVertically,
                                    ) {
                                        R2Badge(
                                            text = entry.vaddrHex,
                                            containerColor = MaterialTheme.colorScheme.primaryContainer,
                                            contentColor = MaterialTheme.colorScheme.onPrimaryContainer,
                                        )
                                        if (entry.section.isNotBlank()) {
                                            R2Badge(
                                                text = entry.section,
                                                containerColor = MaterialTheme.colorScheme.surfaceVariant,
                                                contentColor = MaterialTheme.colorScheme.onSurfaceVariant,
                                            )
                                        }
                                    }
                                    Text(
                                        text = entry.value,
                                        style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                                        maxLines = 4,
                                        overflow = TextOverflow.Ellipsis,
                                    )
                                    OutlinedButton(onClick = { onCopyText(entry.value) }) {
                                        Icon(
                                            painter = painterResource(R.drawable.ic_copy),
                                            contentDescription = null,
                                            modifier = Modifier.size(15.dp),
                                        )
                                        Spacer(modifier = Modifier.width(6.dp))
                                        Text(text = stringResource(R.string.action_copy))
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        Radare2ExplorerTab.FUNCTIONS -> {
            val selectedFn = state.selectedFunction
            val disasm = state.disassembly
            if (selectedFn != null) {
                item(key = "r2_disasm_header", contentType = "r2_disasm_header") {
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            TextButton(onClick = onCloseDisassembly) {
                                Icon(
                                    imageVector = Icons.AutoMirrored.Outlined.ArrowBack,
                                    contentDescription = stringResource(R.string.action_back),
                                    modifier = Modifier.size(16.dp),
                                )
                                Spacer(modifier = Modifier.width(4.dp))
                                Text(text = stringResource(R.string.action_close))
                            }
                            if (disasm != null && disasm.lines.isNotEmpty()) {
                                OutlinedButton(onClick = { onCopyText(disasm.lines.joinToString("\n")) }) {
                                    Icon(
                                        painter = painterResource(R.drawable.ic_copy),
                                        contentDescription = null,
                                        modifier = Modifier.size(15.dp),
                                    )
                                    Spacer(modifier = Modifier.width(6.dp))
                                    Text(text = stringResource(R.string.action_copy))
                                }
                            }
                        }
                        OutlinedCard(modifier = Modifier.fillMaxWidth()) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(12.dp),
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Text(
                                    text = selectedFn.name,
                                    style = MaterialTheme.typography.titleSmall.copy(fontFamily = FontFamily.Monospace),
                                    fontWeight = FontWeight.SemiBold,
                                )
                                R2Badge(
                                    text = selectedFn.offsetHex,
                                    containerColor = MaterialTheme.colorScheme.primaryContainer,
                                    contentColor = MaterialTheme.colorScheme.onPrimaryContainer,
                                )
                            }
                        }
                    }
                }
                if (disasm == null || disasm.lines.isEmpty()) {
                    item(key = "r2_disasm_empty", contentType = "r2_empty") {
                        Text(
                            text = if (state.isBusy) {
                                stringResource(R.string.explorer_r2_loading_disasm)
                            } else {
                                stringResource(R.string.explorer_r2_empty_disasm)
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                } else {
                    itemsIndexed(
                        items = disasm.lines,
                        key = { idx, _ -> ExplorerVirtualizationKeys.radare2DisassemblyLineKey(selectedFn.offsetHex, idx) },
                        contentType = { _, _ -> "r2_disasm_line" },
                    ) { _, line ->
                        Text(
                            text = line,
                            style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                            modifier = Modifier
                                .fillMaxWidth()
                                .horizontalScroll(disasmHorizontalScrollState),
                            softWrap = false,
                        )
                    }
                    if (disasm.truncated) {
                        item(key = "r2_disasm_trunc", contentType = "r2_notice") {
                            Text(
                                text = stringResource(R.string.explorer_r2_truncated),
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.tertiary,
                            )
                        }
                    }
                }
            } else {
                val result = state.functions
                when {
                    result == null -> item(key = "r2_fn_empty", contentType = "r2_empty") {
                        ExplorerEmptyStateCard(
                            message = stringResource(R.string.explorer_r2_empty_functions),
                            onViewRawOutput = onViewRawOutput,
                        )
                    }
                    !result.parseError.isNullOrBlank() -> item(key = "r2_fn_err", contentType = "r2_empty") {
                        ExplorerEmptyStateCard(message = result.parseError, onViewRawOutput = onViewRawOutput)
                    }
                    else -> {
                        if (result.truncated) {
                            item(key = "r2_fn_trunc", contentType = "r2_notice") {
                                Text(
                                    text = stringResource(R.string.explorer_r2_truncated),
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.tertiary,
                                )
                            }
                        }
                        if (filteredFunctions.isEmpty()) {
                            item(key = "r2_fn_nomatch", contentType = "r2_empty") {
                                ExplorerEmptyStateCard(
                                    message = stringResource(R.string.explorer_r2_no_matches),
                                    onViewRawOutput = onViewRawOutput,
                                )
                            }
                        } else {
                            itemsIndexed(
                                items = filteredFunctions,
                                key = ExplorerVirtualizationKeys::radare2FunctionKey,
                                contentType = { _, _ -> "r2_function_item" },
                            ) { _, fn ->
                                OutlinedCard(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .then(if (actionsEnabled) Modifier.clickable { onSelectFunction(fn) } else Modifier),
                                ) {
                                    Column(
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .padding(12.dp),
                                        verticalArrangement = Arrangement.spacedBy(4.dp),
                                    ) {
                                        Text(
                                            text = fn.name,
                                            style = MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace),
                                            fontWeight = FontWeight.Medium,
                                        )
                                        Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                                            Text(
                                                text = fn.offsetHex,
                                                style = MaterialTheme.typography.labelSmall.copy(fontFamily = FontFamily.Monospace),
                                                color = MaterialTheme.colorScheme.primary,
                                            )
                                            Text(
                                                text = "${fn.size} B",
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
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
private fun Radare2ExplorerHeader(
    state: Radare2ExplorerState,
    filterQuery: String,
    onFilterQueryChange: (String) -> Unit,
    actionsEnabled: Boolean,
    isInteractiveMode: Boolean,
    isAnyRunActive: Boolean,
    onSelectTab: (Radare2ExplorerTab) -> Unit,
    onLoadTab: (Radare2ExplorerTab) -> Unit,
) {
    Column(
        modifier = Modifier.fillMaxWidth(),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        if (isInteractiveMode) {
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = MaterialTheme.shapes.small,
                color = MaterialTheme.colorScheme.secondaryContainer,
                contentColor = MaterialTheme.colorScheme.onSecondaryContainer,
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(12.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Icon(
                        imageVector = Icons.Outlined.Info,
                        contentDescription = null,
                        modifier = Modifier.size(18.dp),
                    )
                    Text(
                        text = stringResource(R.string.explorer_r2_interactive_precedence),
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
            }
        }

        val tabs = listOf(
            Radare2ExplorerTab.SECTIONS to R.string.explorer_r2_tab_sections,
            Radare2ExplorerTab.STRINGS to R.string.explorer_r2_tab_strings,
            Radare2ExplorerTab.FUNCTIONS to R.string.explorer_r2_tab_functions,
        )
        val selectedIndex = tabs.indexOfFirst { it.first == state.activeTab }.coerceAtLeast(0)

        PrimaryTabRow(selectedTabIndex = selectedIndex) {
            tabs.forEachIndexed { index, (tab, labelRes) ->
                Tab(
                    selected = index == selectedIndex,
                    onClick = { onSelectTab(tab) },
                    text = {
                        Text(
                            text = stringResource(labelRes),
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    },
                )
            }
        }

        if (state.isBusy || isAnyRunActive) {
            LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
            if (!state.activeOperation.isNullOrBlank()) {
                Text(
                    text = state.activeOperation,
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        }

        if (!state.errorMessage.isNullOrBlank()) {
            Text(
                text = state.errorMessage,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.error,
            )
        }

        val showFilterField = !(state.activeTab == Radare2ExplorerTab.FUNCTIONS && state.selectedFunction != null)
        if (showFilterField) {
            FilledTonalButton(
                enabled = actionsEnabled,
                onClick = { onLoadTab(state.activeTab) },
            ) {
                Icon(
                    imageVector = Icons.Outlined.Refresh,
                    contentDescription = null,
                    modifier = Modifier.size(16.dp),
                )
                Spacer(modifier = Modifier.width(6.dp))
                Text(text = stringResource(R.string.explorer_r2_load_refresh))
            }
            OutlinedTextField(
                value = filterQuery,
                onValueChange = onFilterQueryChange,
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
                placeholder = { Text(stringResource(R.string.explorer_r2_filter_hint)) },
                leadingIcon = {
                    Icon(
                        imageVector = Icons.Outlined.Search,
                        contentDescription = stringResource(R.string.action_search),
                    )
                },
                trailingIcon = {
                    if (filterQuery.isNotEmpty()) {
                        IconButton(onClick = { onFilterQueryChange("") }) {
                            Icon(
                                imageVector = Icons.Outlined.Close,
                                contentDescription = stringResource(R.string.action_clear),
                            )
                        }
                    }
                },
            )
        }
    }
}

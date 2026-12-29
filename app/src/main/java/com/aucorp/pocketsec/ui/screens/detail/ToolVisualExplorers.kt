package com.aucorp.pocketsec.ui.screens.detail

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
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.material.icons.outlined.Check
import androidx.compose.material.icons.outlined.Close
import androidx.compose.material.icons.outlined.Info
import androidx.compose.material.icons.outlined.Search
import androidx.compose.material3.AssistChip
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedCard
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.Immutable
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
import com.aucorp.pocketsec.core.explorer.MariaDbCredentialSidecar
import com.aucorp.pocketsec.core.explorer.MariaDbExplorerStep
import com.aucorp.pocketsec.core.explorer.MariaDbIdentifierValidator
import com.aucorp.pocketsec.core.explorer.NmapHostResult
import com.aucorp.pocketsec.core.explorer.NmapPortResult
import com.aucorp.pocketsec.core.explorer.NmapScanSummary
import com.aucorp.pocketsec.core.explorer.PortHandoffPlanner
import com.aucorp.pocketsec.core.explorer.PortHandoffTarget
import com.aucorp.pocketsec.core.explorer.RemoteFileEntry
import com.aucorp.pocketsec.core.explorer.SearchSploitEntry
import com.aucorp.pocketsec.core.explorer.SearchSploitExplorerResult
import com.aucorp.pocketsec.core.explorer.SmbAuthFileSidecar
import com.aucorp.pocketsec.core.explorer.SqlmapColumn
import com.aucorp.pocketsec.core.explorer.SqlmapDumpTable
import com.aucorp.pocketsec.core.explorer.SqlmapGuidedExplorerParser
import com.aucorp.pocketsec.core.explorer.SqlmapGuidedParseResult
import com.aucorp.pocketsec.core.explorer.SqlmapGuidedStep
import com.aucorp.pocketsec.core.explorer.SqlmapGuidedValidator
import com.aucorp.pocketsec.domain.model.ExplorerMode
import com.aucorp.pocketsec.domain.model.ToolManifest
import com.aucorp.pocketsec.ui.form.CommandPreview

/**
 * Toggleable output rendering modes for tools declaring a structured [ExplorerMode].
 */
enum class OutputViewMode {
    EXPLORER,
    RAW_OUTPUT,
}

/**
 * One-shot cross-tool navigation request carrying prefilled parameter values from an Explorer card.
 */
data class ToolHandoffRequest(
    val token: Long,
    val toolId: String,
    val prefillValues: Map<String, String>,
)

/**
 * Outcome of resolving a [PortHandoffTarget] against the user's installed modules.
 */
sealed interface HandoffResolution {
    data class OpenTool(
        val toolId: String,
        val prefillValues: Map<String, String>,
    ) : HandoffResolution

    data class NotInstalled(
        val toolId: String,
        val displayName: String,
    ) : HandoffResolution
}

/**
 * Accumulated UI state backing the guided sqlmap database explorer.
 */
data class SqlmapGuidedUiState(
    val databases: List<String> = emptyList(),
    val tablesByDb: Map<String, List<String>> = emptyMap(),
    val columnsByTable: Map<String, List<SqlmapColumn>> = emptyMap(),
    val dumpTable: SqlmapDumpTable? = null,
    val selectedDatabase: String? = null,
    val selectedTable: String? = null,
    val activeStep: SqlmapGuidedStep? = null,
    val activeDisplayCommand: String? = null,
)

/**
 * Pure JVM-testable policy governing Explorer ↔ Raw Output selection, handoff resolution,
 * SearchSploit filtering, and sqlmap guided step concurrency locks.
 */
object VisualExplorerUiPolicy {

    fun defaultOutputViewMode(manifest: ToolManifest): OutputViewMode {
        return if (shouldShowOutputModeSelector(manifest)) {
            OutputViewMode.EXPLORER
        } else {
            OutputViewMode.RAW_OUTPUT
        }
    }

    fun shouldShowOutputModeSelector(manifest: ToolManifest): Boolean {
        return manifest.explorerMode != ExplorerMode.NONE
    }

    /**
     * Save Log remains available whenever raw output exists, regardless of active view mode.
     */
    fun canSaveLog(viewMode: OutputViewMode, rawLinesCount: Int): Boolean {
        return rawLinesCount > 0 && (viewMode == OutputViewMode.EXPLORER || viewMode == OutputViewMode.RAW_OUTPUT)
    }

    fun shouldShowExplorerEmptyState(hasStructuredData: Boolean): Boolean {
        return !hasStructuredData
    }

    fun resolveHandoffTarget(
        target: PortHandoffTarget,
        installedModuleIds: Set<String>,
        catalogNames: Map<String, String> = emptyMap(),
    ): HandoffResolution {
        return if (target.toolId in installedModuleIds) {
            HandoffResolution.OpenTool(
                toolId = target.toolId,
                prefillValues = target.prefillValues,
            )
        } else {
            HandoffResolution.NotInstalled(
                toolId = target.toolId,
                displayName = catalogNames[target.toolId] ?: target.toolId,
            )
        }
    }

    fun canTriggerGuidedStep(
        isRunning: Boolean,
        step: SqlmapGuidedStep,
        database: String? = null,
        table: String? = null,
        isInstalled: Boolean = true,
    ): Boolean {
        if (!isInstalled || isRunning) return false
        return when (step) {
            SqlmapGuidedStep.LIST_DATABASES -> true
            SqlmapGuidedStep.LIST_TABLES ->
                database != null && SqlmapGuidedValidator.isValidIdentifier(database)
            SqlmapGuidedStep.LIST_COLUMNS,
            SqlmapGuidedStep.DUMP_PREVIEW,
            -> database != null &&
                table != null &&
                SqlmapGuidedValidator.isValidIdentifier(database) &&
                SqlmapGuidedValidator.isValidIdentifier(table)
        }
    }

    fun canTriggerDbExplorerStep(
        isRunning: Boolean,
        step: MariaDbExplorerStep,
        database: String? = null,
        table: String? = null,
        isInstalled: Boolean = true,
    ): Boolean {
        if (!isInstalled || isRunning) return false
        return when (step) {
            MariaDbExplorerStep.LIST_DATABASES -> true
            MariaDbExplorerStep.LIST_TABLES ->
                database != null && MariaDbIdentifierValidator.isValidIdentifier(database)
            MariaDbExplorerStep.LIST_COLUMNS,
            MariaDbExplorerStep.PREVIEW_TABLE,
            -> database != null &&
                table != null &&
                MariaDbIdentifierValidator.isValidIdentifier(database) &&
                MariaDbIdentifierValidator.isValidIdentifier(table)
        }
    }

    fun canTriggerFileExplorerAction(
        isRunning: Boolean,
        isInstalled: Boolean = true,
        entry: RemoteFileEntry? = null,
    ): Boolean {
        if (!isInstalled || isRunning) return false
        if (entry != null && !entry.isSafeName) return false
        return true
    }

    fun dbConnectionKey(values: Map<String, Any?>): String {
        val host = (values["host"] as? String).orEmpty().trim()
        val port = (values["port"] as? String).orEmpty().trim()
        val user = (values["user"] as? String).orEmpty().trim()
        val skipSsl = (values["skip_ssl"] as? Boolean == true).toString()
        return "$host|$port|$user|$skipSsl"
    }

    fun smbConnectionKey(values: Map<String, Any?>, domain: String): String {
        val host = (values["list_host"] as? String).orEmpty().trim()
        val port = (values["port"] as? String).orEmpty().trim()
        val noPass = (values["no_pass"] as? Boolean == true).toString()
        val user = (values["user"] as? String).orEmpty().trim()
        val trimmedDomain = domain.trim()
        return "$host|$port|$noPass|$user|$trimmedDomain"
    }

    /**
     * Produces a redacted [CommandPreview] inserting placeholder sidecar flags without exposing
     * credentials or modifying the underlying form state.
     */
    fun redactCommandPreview(
        manifest: ToolManifest,
        basePreview: CommandPreview,
        hasPassword: Boolean,
        hasDomain: Boolean,
        noPass: Boolean,
        user: String = "",
    ): CommandPreview {
        if (basePreview !is CommandPreview.Ready) return basePreview
        return when (manifest.explorerMode) {
            ExplorerMode.DB_EXPLORER -> {
                if (!hasPassword) {
                    basePreview
                } else {
                    val redactedArgv = MariaDbCredentialSidecar.formatPreviewArgv(basePreview.argv)
                    CommandPreview.Ready(
                        argv = redactedArgv,
                        displayCommand = redactedArgv.joinToString(" "),
                    )
                }
            }
            ExplorerMode.FILE_EXPLORER -> {
                if (noPass || user.isBlank() || (!hasPassword && !hasDomain)) {
                    basePreview
                } else {
                    val filtered = ArrayList<String>(basePreview.argv.size + 2)
                    var i = 0
                    while (i < basePreview.argv.size) {
                        val token = basePreview.argv[i]
                        if (token == "-U" && i + 1 < basePreview.argv.size) {
                            i += 2
                            continue
                        }
                        filtered.add(token)
                        i += 1
                    }
                    filtered.add("-A")
                    filtered.add(SmbAuthFileSidecar.REDACTED_AUTH_PATH)
                    CommandPreview.Ready(
                        argv = filtered,
                        displayCommand = filtered.joinToString(" "),
                    )
                }
            }
            else -> basePreview
        }
    }

    fun mergeSqlmapResult(
        current: SqlmapGuidedUiState,
        parsed: SqlmapGuidedParseResult,
    ): SqlmapGuidedUiState {
        val mergedDbs = LinkedHashSet<String>(current.databases)
        mergedDbs.addAll(parsed.databases)

        val mergedTables = LinkedHashMap<String, List<String>>(current.tablesByDb)
        for ((db, tables) in parsed.tablesByDb) {
            val combined = LinkedHashSet<String>(mergedTables[db].orEmpty())
            combined.addAll(tables)
            mergedTables[db] = combined.toList()
        }

        val mergedColumns = LinkedHashMap<String, List<SqlmapColumn>>(current.columnsByTable)
        for ((table, cols) in parsed.columnsByTable) {
            mergedColumns[table] = cols
        }

        return current.copy(
            databases = mergedDbs.toList(),
            tablesByDb = mergedTables,
            columnsByTable = mergedColumns,
            dumpTable = parsed.dumpTable ?: current.dumpTable,
        )
    }

    fun filterSearchSploitEntries(
        entries: List<SearchSploitEntry>,
        query: String,
        selectedType: String? = null,
    ): List<SearchSploitEntry> {
        val normalizedQuery = query.trim().lowercase()
        return entries.filter { entry ->
            if (!selectedType.isNullOrBlank() && !entry.type.equals(selectedType, ignoreCase = true)) {
                return@filter false
            }
            if (normalizedQuery.isNotEmpty()) {
                val matchesTitle = entry.title.lowercase().contains(normalizedQuery)
                val matchesId = entry.id.lowercase().contains(normalizedQuery)
                val matchesPlatform = entry.platform.lowercase().contains(normalizedQuery)
                val matchesCodes = entry.codes.lowercase().contains(normalizedQuery)
                if (!matchesTitle && !matchesId && !matchesPlatform && !matchesCodes) {
                    return@filter false
                }
            }
            true
        }
    }
}

/**
 * Clean Material 3 empty-state card displayed when Explorer mode has no structured results yet.
 */
@Composable
fun ExplorerEmptyStateCard(
    message: String,
    onViewRawOutput: () -> Unit,
    modifier: Modifier = Modifier,
) {
    Surface(
        modifier = modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.small,
        color = MaterialTheme.colorScheme.surfaceVariant,
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
            horizontalAlignment = Alignment.Start,
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Icon(
                    imageVector = Icons.Outlined.Info,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.size(18.dp),
                )
                Text(
                    text = message,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            OutlinedButton(onClick = onViewRawOutput) {
                Text(text = stringResource(R.string.explorer_view_raw_output))
            }
        }
    }
}

/**
 * Structured Material 3 card explorer for `pocketsec-searchsploit` output.
 * Rendered as a flat `Column` to remain safe inside the outer `LazyColumn`.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun SearchSploitExplorerView(
    result: SearchSploitExplorerResult,
    onCopyPath: (String) -> Unit,
    onCopyIdOrUrl: (String) -> Unit,
    onViewRawOutput: () -> Unit,
    modifier: Modifier = Modifier,
) {
    if (VisualExplorerUiPolicy.shouldShowExplorerEmptyState(result.entries.isNotEmpty())) {
        ExplorerEmptyStateCard(
            message = stringResource(R.string.explorer_searchsploit_empty),
            onViewRawOutput = onViewRawOutput,
            modifier = modifier,
        )
        return
    }

    var filterQuery by remember { mutableStateOf("") }
    var selectedType by remember { mutableStateOf<String?>(null) }

    val availableTypes = remember(result.entries) {
        result.entries
            .map { it.type.trim() }
            .filter { it.isNotEmpty() }
            .distinct()
            .sorted()
    }
    val filteredEntries = remember(result.entries, filterQuery, selectedType) {
        VisualExplorerUiPolicy.filterSearchSploitEntries(
            entries = result.entries,
            query = filterQuery,
            selectedType = selectedType,
        )
    }

    Column(
        modifier = modifier.fillMaxWidth(),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        OutlinedTextField(
            value = filterQuery,
            onValueChange = { filterQuery = it },
            modifier = Modifier.fillMaxWidth(),
            singleLine = true,
            placeholder = { Text(stringResource(R.string.explorer_searchsploit_filter_hint)) },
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

        if (availableTypes.size > 1) {
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                FilterChip(
                    selected = selectedType == null,
                    onClick = { selectedType = null },
                    label = { Text(stringResource(R.string.store_category_all)) },
                )
                for (type in availableTypes) {
                    FilterChip(
                        selected = selectedType.equals(type, ignoreCase = true),
                        onClick = {
                            selectedType = if (selectedType.equals(type, ignoreCase = true)) null else type
                        },
                        label = { Text(type) },
                    )
                }
            }
        }

        if (result.truncated) {
            Text(
                text = stringResource(R.string.explorer_searchsploit_truncated, result.entries.size),
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.tertiary,
            )
        }

        if (filteredEntries.isEmpty()) {
            ExplorerEmptyStateCard(
                message = stringResource(R.string.explorer_searchsploit_no_matches),
                onViewRawOutput = onViewRawOutput,
            )
        } else {
            for (entry in filteredEntries) {
                SearchSploitEntryCard(
                    entry = entry,
                    onCopyPath = onCopyPath,
                    onCopyIdOrUrl = onCopyIdOrUrl,
                )
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun SearchSploitEntryCard(
    entry: SearchSploitEntry,
    onCopyPath: (String) -> Unit,
    onCopyIdOrUrl: (String) -> Unit,
) {
    OutlinedCard(modifier = Modifier.fillMaxWidth()) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Text(
                text = entry.title.ifBlank { "EDB-${entry.id}" },
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.Medium,
            )

            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                ExplorerBadge(
                    text = "EDB-${entry.id}",
                    containerColor = MaterialTheme.colorScheme.primaryContainer,
                    contentColor = MaterialTheme.colorScheme.onPrimaryContainer,
                    monospace = true,
                )
                if (entry.platform.isNotBlank()) {
                    ExplorerBadge(
                        text = entry.platform,
                        containerColor = MaterialTheme.colorScheme.secondaryContainer,
                        contentColor = MaterialTheme.colorScheme.onSecondaryContainer,
                    )
                }
                if (entry.type.isNotBlank()) {
                    ExplorerBadge(
                        text = entry.type,
                        containerColor = MaterialTheme.colorScheme.surfaceVariant,
                        contentColor = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                if (entry.verified) {
                    Surface(
                        shape = RoundedCornerShape(6.dp),
                        color = MaterialTheme.colorScheme.tertiaryContainer,
                        contentColor = MaterialTheme.colorScheme.onTertiaryContainer,
                    ) {
                        Row(
                            modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(3.dp),
                        ) {
                            Icon(
                                imageVector = Icons.Outlined.Check,
                                contentDescription = null,
                                modifier = Modifier.size(12.dp),
                            )
                            Text(
                                text = stringResource(R.string.explorer_badge_verified),
                                style = MaterialTheme.typography.labelSmall,
                                fontWeight = FontWeight.SemiBold,
                            )
                        }
                    }
                }
                if (entry.datePublished.isNotBlank()) {
                    Text(
                        text = entry.datePublished,
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.align(Alignment.CenterVertically),
                    )
                }
            }

            if (entry.codes.isNotBlank()) {
                Text(
                    text = entry.codes,
                    style = MaterialTheme.typography.labelSmall.copy(fontFamily = FontFamily.Monospace),
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
            }

            if (entry.relativePath.isNotBlank()) {
                Text(
                    text = entry.relativePath,
                    style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }

            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                if (entry.relativePath.isNotBlank()) {
                    OutlinedButton(onClick = { onCopyPath(entry.relativePath) }) {
                        Icon(
                            painter = painterResource(R.drawable.ic_copy),
                            contentDescription = null,
                            modifier = Modifier.size(15.dp),
                        )
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(text = stringResource(R.string.explorer_copy_path))
                    }
                }
                FilledTonalButton(
                    onClick = { onCopyIdOrUrl(entry.exploitDbUrl ?: "EDB-${entry.id}") },
                ) {
                    Icon(
                        painter = painterResource(R.drawable.ic_copy),
                        contentDescription = null,
                        modifier = Modifier.size(15.dp),
                    )
                    Spacer(modifier = Modifier.width(6.dp))
                    Text(
                        text = if (entry.exploitDbUrl != null) {
                            stringResource(R.string.explorer_copy_url)
                        } else {
                            stringResource(R.string.explorer_copy_edb_id)
                        }
                    )
                }
            }
        }
    }
}

/**
 * Structured Material 3 ports explorer for Nmap XML sidecar summaries, with one-tap cross-tool
 * handoff chips on open ports. Rendered as a flat `Column` to stay safe inside `LazyColumn`.
 */
@Composable
fun NmapPortsExplorerView(
    summary: NmapScanSummary?,
    onPortHandoff: (PortHandoffTarget) -> Unit,
    onViewRawOutput: () -> Unit,
    modifier: Modifier = Modifier,
) {
    if (summary == null || summary.hosts.isEmpty()) {
        val message = summary?.parseError?.takeIf { it.isNotBlank() }
            ?: stringResource(R.string.explorer_nmap_empty)
        ExplorerEmptyStateCard(
            message = message,
            onViewRawOutput = onViewRawOutput,
            modifier = modifier,
        )
        return
    }

    Column(
        modifier = modifier.fillMaxWidth(),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        if (summary.truncated) {
            Text(
                text = stringResource(R.string.explorer_nmap_truncated),
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.tertiary,
            )
        }
        if (!summary.parseError.isNullOrBlank()) {
            Text(
                text = summary.parseError,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.error,
            )
        }

        for (host in summary.hosts) {
            NmapHostCard(
                host = host,
                onPortHandoff = onPortHandoff,
            )
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun NmapHostCard(
    host: NmapHostResult,
    onPortHandoff: (PortHandoffTarget) -> Unit,
) {
    OutlinedCard(modifier = Modifier.fillMaxWidth()) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = host.address,
                        style = MaterialTheme.typography.titleSmall.copy(
                            fontFamily = FontFamily.Monospace,
                        ),
                        fontWeight = FontWeight.SemiBold,
                    )
                    if (!host.hostname.isNullOrBlank()) {
                        Text(
                            text = host.hostname,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                }
                ExplorerBadge(
                    text = host.status.uppercase(),
                    containerColor = if (host.status.equals("up", ignoreCase = true)) {
                        MaterialTheme.colorScheme.secondaryContainer
                    } else {
                        MaterialTheme.colorScheme.surfaceVariant
                    },
                    contentColor = if (host.status.equals("up", ignoreCase = true)) {
                        MaterialTheme.colorScheme.onSecondaryContainer
                    } else {
                        MaterialTheme.colorScheme.onSurfaceVariant
                    },
                )
            }

            if (host.ports.isEmpty()) {
                Text(
                    text = stringResource(R.string.explorer_nmap_no_ports),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            } else {
                host.ports.forEachIndexed { index, port ->
                    if (index > 0) {
                        HorizontalDivider()
                    }
                    NmapPortRow(
                        host = host,
                        port = port,
                        onPortHandoff = onPortHandoff,
                    )
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun NmapPortRow(
    host: NmapHostResult,
    port: NmapPortResult,
    onPortHandoff: (PortHandoffTarget) -> Unit,
) {
    val handoffs = remember(host, port) {
        if (port.isOpen) PortHandoffPlanner.planHandoffs(host, port) else emptyList()
    }

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 4.dp),
        verticalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        FlowRow(
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp),
        ) {
            Text(
                text = "${port.port}/${port.protocol}",
                style = MaterialTheme.typography.labelLarge.copy(
                    fontFamily = FontFamily.Monospace,
                ),
                fontWeight = FontWeight.SemiBold,
                modifier = Modifier.align(Alignment.CenterVertically),
            )
            ExplorerBadge(
                text = port.state,
                containerColor = if (port.isOpen) {
                    MaterialTheme.colorScheme.primaryContainer
                } else {
                    MaterialTheme.colorScheme.surfaceVariant
                },
                contentColor = if (port.isOpen) {
                    MaterialTheme.colorScheme.onPrimaryContainer
                } else {
                    MaterialTheme.colorScheme.onSurfaceVariant
                },
            )
            if (port.serviceSummary.isNotBlank()) {
                Text(
                    text = port.serviceSummary,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.align(Alignment.CenterVertically),
                )
            }
        }

        if (handoffs.isNotEmpty()) {
            Text(
                text = stringResource(R.string.explorer_nmap_send_to),
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                for (target in handoffs) {
                    AssistChip(
                        onClick = { onPortHandoff(target) },
                        label = {
                            Text(
                                text = target.label,
                                style = MaterialTheme.typography.labelSmall,
                            )
                        },
                    )
                }
            }
        }
    }
}

/**
 * Guided Material 3 database explorer for `sqlmap` (`--dbs` -> `--tables` -> `--columns` / 20-row preview).
 * Rendered as a flat `Column` to remain safe inside the outer `LazyColumn`.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun SqlmapGuidedExplorerView(
    state: SqlmapGuidedUiState,
    hasTargetUrl: Boolean,
    isRunning: Boolean,
    onTriggerStep: (SqlmapGuidedStep, database: String?, table: String?) -> Unit,
    onNavigateDatabases: () -> Unit,
    onNavigateTables: (String) -> Unit,
    onViewRawOutput: () -> Unit,
    modifier: Modifier = Modifier,
    isInstalled: Boolean = true,
) {
    val selectedDb = state.selectedDatabase
    val selectedTable = state.selectedTable

    Column(
        modifier = modifier.fillMaxWidth(),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        // Breadcrumb row
        FlowRow(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(4.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp),
        ) {
            if (selectedDb != null) {
                TextButton(
                    onClick = {
                        if (selectedTable != null) {
                            onNavigateTables(selectedDb)
                        } else {
                            onNavigateDatabases()
                        }
                    },
                ) {
                    Icon(
                        imageVector = Icons.AutoMirrored.Outlined.ArrowBack,
                        contentDescription = stringResource(R.string.action_back),
                        modifier = Modifier.size(16.dp),
                    )
                    Spacer(modifier = Modifier.width(4.dp))
                    Text(text = stringResource(R.string.action_back))
                }
            }
            Text(
                text = buildString {
                    append(stringResource(R.string.explorer_sqlmap_databases))
                    if (selectedDb != null) {
                        append(" › ")
                        append(selectedDb)
                    }
                    if (selectedTable != null) {
                        append(" › ")
                        append(selectedTable)
                    }
                },
                style = MaterialTheme.typography.titleSmall,
                color = MaterialTheme.colorScheme.primary,
                modifier = Modifier.align(Alignment.CenterVertically),
            )
        }

        if (isRunning) {
            LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
            if (!state.activeDisplayCommand.isNullOrBlank()) {
                Text(
                    text = state.activeDisplayCommand,
                    style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        }

        when {
            selectedDb == null -> {
                if (state.databases.isEmpty()) {
                    ExplorerEmptyStateCard(
                        message = stringResource(R.string.explorer_sqlmap_empty_dbs),
                        onViewRawOutput = onViewRawOutput,
                    )
                }
                FilledTonalButton(
                    enabled = VisualExplorerUiPolicy.canTriggerGuidedStep(
                        isRunning = isRunning,
                        step = SqlmapGuidedStep.LIST_DATABASES,
                        isInstalled = isInstalled,
                    ) && hasTargetUrl,
                    onClick = { onTriggerStep(SqlmapGuidedStep.LIST_DATABASES, null, null) },
                ) {
                    Text(text = stringResource(R.string.explorer_sqlmap_list_dbs))
                }
                for (db in state.databases) {
                    val canTap = VisualExplorerUiPolicy.canTriggerGuidedStep(
                        isRunning = isRunning,
                        step = SqlmapGuidedStep.LIST_TABLES,
                        database = db,
                        isInstalled = isInstalled,
                    ) && hasTargetUrl
                    OutlinedCard(
                        modifier = Modifier
                            .fillMaxWidth()
                            .then(
                                if (canTap) {
                                    Modifier.clickable {
                                        onTriggerStep(SqlmapGuidedStep.LIST_TABLES, db, null)
                                    }
                                } else {
                                    Modifier
                                }
                            ),
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 14.dp, vertical = 12.dp),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(
                                text = db,
                                style = MaterialTheme.typography.bodyMedium.copy(
                                    fontFamily = FontFamily.Monospace,
                                ),
                                fontWeight = FontWeight.Medium,
                                modifier = Modifier.weight(1f),
                            )
                            Text(
                                text = stringResource(R.string.explorer_sqlmap_tables),
                                style = MaterialTheme.typography.labelSmall,
                                color = if (canTap) {
                                    MaterialTheme.colorScheme.primary
                                } else {
                                    MaterialTheme.colorScheme.onSurfaceVariant
                                },
                            )
                        }
                    }
                }
            }

            selectedTable == null -> {
                val tables = state.tablesByDb[selectedDb].orEmpty()
                if (tables.isEmpty()) {
                    ExplorerEmptyStateCard(
                        message = stringResource(R.string.explorer_sqlmap_empty_tables),
                        onViewRawOutput = onViewRawOutput,
                    )
                }
                for (table in tables) {
                    val canColumns = VisualExplorerUiPolicy.canTriggerGuidedStep(
                        isRunning = isRunning,
                        step = SqlmapGuidedStep.LIST_COLUMNS,
                        database = selectedDb,
                        table = table,
                        isInstalled = isInstalled,
                    ) && hasTargetUrl
                    val canPreview = VisualExplorerUiPolicy.canTriggerGuidedStep(
                        isRunning = isRunning,
                        step = SqlmapGuidedStep.DUMP_PREVIEW,
                        database = selectedDb,
                        table = table,
                        isInstalled = isInstalled,
                    ) && hasTargetUrl
                    OutlinedCard(
                        modifier = Modifier
                            .fillMaxWidth()
                            .then(
                                if (canColumns) {
                                    Modifier.clickable {
                                        onTriggerStep(SqlmapGuidedStep.LIST_COLUMNS, selectedDb, table)
                                    }
                                } else {
                                    Modifier
                                }
                            ),
                    ) {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(14.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Text(
                                text = table,
                                style = MaterialTheme.typography.bodyMedium.copy(
                                    fontFamily = FontFamily.Monospace,
                                ),
                                fontWeight = FontWeight.Medium,
                            )
                            FlowRow(
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                                verticalArrangement = Arrangement.spacedBy(6.dp),
                            ) {
                                OutlinedButton(
                                    enabled = canColumns,
                                    onClick = {
                                        onTriggerStep(SqlmapGuidedStep.LIST_COLUMNS, selectedDb, table)
                                    },
                                ) {
                                    Text(text = stringResource(R.string.explorer_sqlmap_columns))
                                }
                                FilledTonalButton(
                                    enabled = canPreview,
                                    onClick = {
                                        onTriggerStep(SqlmapGuidedStep.DUMP_PREVIEW, selectedDb, table)
                                    },
                                ) {
                                    Text(text = stringResource(R.string.explorer_sqlmap_preview_rows))
                                }
                            }
                        }
                    }
                }
            }

            else -> {
                val columnKey = SqlmapGuidedExplorerParser.tableKey(selectedDb, selectedTable)
                val columns = state.columnsByTable[columnKey]
                    ?: state.columnsByTable[selectedTable].orEmpty()
                val dump = state.dumpTable?.takeIf {
                    it.table == selectedTable && (it.database == null || it.database == selectedDb)
                }

                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    OutlinedButton(
                        enabled = VisualExplorerUiPolicy.canTriggerGuidedStep(
                            isRunning = isRunning,
                            step = SqlmapGuidedStep.LIST_COLUMNS,
                            database = selectedDb,
                            table = selectedTable,
                            isInstalled = isInstalled,
                        ) && hasTargetUrl,
                        onClick = {
                            onTriggerStep(SqlmapGuidedStep.LIST_COLUMNS, selectedDb, selectedTable)
                        },
                    ) {
                        Text(text = stringResource(R.string.explorer_sqlmap_columns))
                    }
                    FilledTonalButton(
                        enabled = VisualExplorerUiPolicy.canTriggerGuidedStep(
                            isRunning = isRunning,
                            step = SqlmapGuidedStep.DUMP_PREVIEW,
                            database = selectedDb,
                            table = selectedTable,
                            isInstalled = isInstalled,
                        ) && hasTargetUrl,
                        onClick = {
                            onTriggerStep(SqlmapGuidedStep.DUMP_PREVIEW, selectedDb, selectedTable)
                        },
                    ) {
                        Text(text = stringResource(R.string.explorer_sqlmap_preview_rows))
                    }
                }

                if (columns.isNotEmpty()) {
                    OutlinedCard(modifier = Modifier.fillMaxWidth()) {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(12.dp),
                            verticalArrangement = Arrangement.spacedBy(4.dp),
                        ) {
                            Text(
                                text = stringResource(R.string.explorer_sqlmap_columns),
                                style = MaterialTheme.typography.titleSmall,
                            )
                            HorizontalDivider()
                            for (column in columns) {
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(vertical = 2.dp),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                ) {
                                    Text(
                                        text = column.name,
                                        style = MaterialTheme.typography.bodySmall.copy(
                                            fontFamily = FontFamily.Monospace,
                                        ),
                                        modifier = Modifier.weight(1f),
                                    )
                                    Text(
                                        text = column.type,
                                        style = MaterialTheme.typography.labelSmall.copy(
                                            fontFamily = FontFamily.Monospace,
                                        ),
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                            }
                        }
                    }
                }

                if (dump != null && dump.headers.isNotEmpty()) {
                    OutlinedCard(modifier = Modifier.fillMaxWidth()) {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(12.dp),
                            verticalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            Text(
                                text = stringResource(R.string.explorer_sqlmap_preview_title),
                                style = MaterialTheme.typography.titleSmall,
                            )
                            Column(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .horizontalScroll(rememberScrollState()),
                            ) {
                                Row(
                                    modifier = Modifier.padding(vertical = 4.dp),
                                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                                ) {
                                    for (header in dump.headers) {
                                        Text(
                                            text = header,
                                            style = MaterialTheme.typography.labelMedium.copy(
                                                fontFamily = FontFamily.Monospace,
                                            ),
                                            fontWeight = FontWeight.SemiBold,
                                            modifier = Modifier.widthIn(min = 80.dp),
                                        )
                                    }
                                }
                                HorizontalDivider()
                                for (row in dump.rows) {
                                    Row(
                                        modifier = Modifier.padding(vertical = 3.dp),
                                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                                    ) {
                                        dump.headers.indices.forEach { colIdx ->
                                            Text(
                                                text = row.getOrNull(colIdx).orEmpty(),
                                                style = MaterialTheme.typography.bodySmall.copy(
                                                    fontFamily = FontFamily.Monospace,
                                                ),
                                                modifier = Modifier.widthIn(min = 80.dp),
                                            )
                                        }
                                    }
                                    HorizontalDivider()
                                }
                            }
                            if (dump.truncated) {
                                Text(
                                    text = stringResource(R.string.explorer_sqlmap_preview_truncated),
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.tertiary,
                                )
                            }
                        }
                    }
                }

                if (columns.isEmpty() && dump == null) {
                    ExplorerEmptyStateCard(
                        message = stringResource(R.string.explorer_sqlmap_empty_table_detail),
                        onViewRawOutput = onViewRawOutput,
                    )
                }
            }
        }
    }
}

@Composable
private fun ExplorerBadge(
    text: String,
    containerColor: androidx.compose.ui.graphics.Color,
    contentColor: androidx.compose.ui.graphics.Color,
    monospace: Boolean = false,
) {
    Surface(
        shape = RoundedCornerShape(6.dp),
        color = containerColor,
        contentColor = contentColor,
    ) {
        Text(
            text = text,
            style = if (monospace) {
                MaterialTheme.typography.labelSmall.copy(fontFamily = FontFamily.Monospace)
            } else {
                MaterialTheme.typography.labelSmall
            },
            fontWeight = FontWeight.SemiBold,
            modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
        )
    }
}

/**
 * Immutable UI-layer holder for precomputed table column widths (in dp).
 */
@Immutable
data class TableColumnLayout(
    val columnWidthsDp: List<Float> = emptyList(),
)

/**
 * Pure JVM-testable column width computation capped cleanly for horizontal table scrolling.
 */
fun computeTableColumnLayout(
    headers: List<String>,
    rows: List<List<String>>,
    minWidthDp: Float = 80f,
    maxWidthDp: Float = 220f,
    charWidthDp: Float = 7.5f,
    paddingDp: Float = 16f,
): TableColumnLayout {
    if (headers.isEmpty()) return TableColumnLayout(emptyList())
    val widths = List(headers.size) { colIdx ->
        var maxChars = headers[colIdx].length
        for (row in rows) {
            val len = row.getOrNull(colIdx)?.length ?: 0
            if (len > maxChars) maxChars = len
        }
        val estimated = maxChars * charWidthDp + paddingDp
        estimated.coerceIn(minWidthDp, maxWidthDp)
    }
    return TableColumnLayout(columnWidthsDp = widths)
}

/**
 * Immutable UI-layer filter state hoisted above the outer `LazyColumn` for SearchSploit.
 */
@Immutable
data class SearchSploitFilterState(
    val query: String = "",
    val selectedType: String? = null,
)

/**
 * Direct `LazyListScope` virtualization for SearchSploit exploit cards.
 */
@OptIn(ExperimentalLayoutApi::class)
fun LazyListScope.searchSploitExplorerItems(
    result: SearchSploitExplorerResult,
    filteredEntries: List<SearchSploitEntry>,
    availableTypes: List<String>,
    filterState: SearchSploitFilterState,
    onFilterStateChange: (SearchSploitFilterState) -> Unit,
    onCopyPath: (String) -> Unit,
    onCopyIdOrUrl: (String) -> Unit,
    onViewRawOutput: () -> Unit,
) {
    if (VisualExplorerUiPolicy.shouldShowExplorerEmptyState(result.entries.isNotEmpty())) {
        item(key = "ss_empty", contentType = "searchsploit_empty") {
            ExplorerEmptyStateCard(
                message = stringResource(R.string.explorer_searchsploit_empty),
                onViewRawOutput = onViewRawOutput,
            )
        }
        return
    }

    item(key = "ss_header", contentType = "searchsploit_header") {
        Column(
            modifier = Modifier.fillMaxWidth(),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            OutlinedTextField(
                value = filterState.query,
                onValueChange = { onFilterStateChange(filterState.copy(query = it)) },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
                placeholder = { Text(stringResource(R.string.explorer_searchsploit_filter_hint)) },
                leadingIcon = {
                    Icon(
                        imageVector = Icons.Outlined.Search,
                        contentDescription = stringResource(R.string.action_search),
                    )
                },
                trailingIcon = {
                    if (filterState.query.isNotEmpty()) {
                        IconButton(onClick = { onFilterStateChange(filterState.copy(query = "")) }) {
                            Icon(
                                imageVector = Icons.Outlined.Close,
                                contentDescription = stringResource(R.string.action_clear),
                            )
                        }
                    }
                },
            )
            if (availableTypes.size > 1) {
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    FilterChip(
                        selected = filterState.selectedType == null,
                        onClick = { onFilterStateChange(filterState.copy(selectedType = null)) },
                        label = { Text(stringResource(R.string.store_category_all)) },
                    )
                    for (type in availableTypes) {
                        val isSelected = filterState.selectedType.equals(type, ignoreCase = true)
                        FilterChip(
                            selected = isSelected,
                            onClick = {
                                onFilterStateChange(filterState.copy(selectedType = if (isSelected) null else type))
                            },
                            label = { Text(type) },
                        )
                    }
                }
            }
            if (result.truncated) {
                Text(
                    text = stringResource(R.string.explorer_searchsploit_truncated, result.entries.size),
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.tertiary,
                )
            }
        }
    }

    if (filteredEntries.isEmpty()) {
        item(key = "ss_no_matches", contentType = "searchsploit_empty") {
            ExplorerEmptyStateCard(
                message = stringResource(R.string.explorer_searchsploit_no_matches),
                onViewRawOutput = onViewRawOutput,
            )
        }
    } else {
        itemsIndexed(
            items = filteredEntries,
            key = { index, entry -> ExplorerVirtualizationKeys.searchSploitCardKey(index, entry) },
            contentType = { _, _ -> "searchsploit_card" },
        ) { _, entry ->
            SearchSploitEntryCard(
                entry = entry,
                onCopyPath = onCopyPath,
                onCopyIdOrUrl = onCopyIdOrUrl,
            )
        }
    }
}

/**
 * Direct `LazyListScope` virtualization for Nmap hosts and individual port rows.
 */
@OptIn(ExperimentalLayoutApi::class)
fun LazyListScope.nmapPortsExplorerItems(
    summary: NmapScanSummary?,
    onPortHandoff: (PortHandoffTarget) -> Unit,
    onViewRawOutput: () -> Unit,
) {
    if (summary == null || summary.hosts.isEmpty()) {
        item(key = "nmap_empty", contentType = "nmap_empty") {
            val message = summary?.parseError?.takeIf { it.isNotBlank() }
                ?: stringResource(R.string.explorer_nmap_empty)
            ExplorerEmptyStateCard(
                message = message,
                onViewRawOutput = onViewRawOutput,
            )
        }
        return
    }

    if (summary.truncated || !summary.parseError.isNullOrBlank()) {
        item(key = "nmap_header", contentType = "nmap_header") {
            Column(
                modifier = Modifier.fillMaxWidth(),
                verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                if (summary.truncated) {
                    Text(
                        text = stringResource(R.string.explorer_nmap_truncated),
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.tertiary,
                    )
                }
                if (!summary.parseError.isNullOrBlank()) {
                    Text(
                        text = summary.parseError,
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.error,
                    )
                }
            }
        }
    }

    summary.hosts.forEachIndexed { hostIndex, host ->
        item(
            key = ExplorerVirtualizationKeys.nmapHostKey(hostIndex, host),
            contentType = "nmap_host_header",
        ) {
            OutlinedCard(modifier = Modifier.fillMaxWidth()) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(14.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = host.address,
                            style = MaterialTheme.typography.titleSmall.copy(
                                fontFamily = FontFamily.Monospace,
                            ),
                            fontWeight = FontWeight.SemiBold,
                        )
                        if (!host.hostname.isNullOrBlank()) {
                            Text(
                                text = host.hostname,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                    }
                    ExplorerBadge(
                        text = host.status.uppercase(),
                        containerColor = if (host.status.equals("up", ignoreCase = true)) {
                            MaterialTheme.colorScheme.secondaryContainer
                        } else {
                            MaterialTheme.colorScheme.surfaceVariant
                        },
                        contentColor = if (host.status.equals("up", ignoreCase = true)) {
                            MaterialTheme.colorScheme.onSecondaryContainer
                        } else {
                            MaterialTheme.colorScheme.onSurfaceVariant
                        },
                    )
                }
            }
        }

        if (host.ports.isEmpty()) {
            item(
                key = "nmap_no_ports:$hostIndex",
                contentType = "nmap_empty",
            ) {
                Text(
                    text = stringResource(R.string.explorer_nmap_no_ports),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(horizontal = 4.dp),
                )
            }
        } else {
            itemsIndexed(
                items = host.ports,
                key = { portIndex, port -> ExplorerVirtualizationKeys.nmapPortKey(hostIndex, portIndex, port) },
                contentType = { _, _ -> "nmap_port_row" },
            ) { _, port ->
                OutlinedCard(modifier = Modifier.fillMaxWidth()) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 14.dp, vertical = 8.dp),
                    ) {
                        NmapPortRow(
                            host = host,
                            port = port,
                            onPortHandoff = onPortHandoff,
                        )
                    }
                }
            }
        }
    }
}

/**
 * Direct `LazyListScope` virtualization for the guided sqlmap database explorer.
 */
@OptIn(ExperimentalLayoutApi::class)
fun LazyListScope.sqlmapGuidedExplorerItems(
    state: SqlmapGuidedUiState,
    hasTargetUrl: Boolean,
    isRunning: Boolean,
    isInstalled: Boolean,
    onTriggerStep: (SqlmapGuidedStep, database: String?, table: String?) -> Unit,
    onNavigateDatabases: () -> Unit,
    onNavigateTables: (String) -> Unit,
    onViewRawOutput: () -> Unit,
) {
    val selectedDb = state.selectedDatabase
    val selectedTable = state.selectedTable

    item(key = "sqlmap_header", contentType = "sqlmap_header") {
        Column(
            modifier = Modifier.fillMaxWidth(),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            FlowRow(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(4.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                if (selectedDb != null) {
                    TextButton(
                        onClick = {
                            if (selectedTable != null) {
                                onNavigateTables(selectedDb)
                            } else {
                                onNavigateDatabases()
                            }
                        },
                    ) {
                        Icon(
                            imageVector = Icons.AutoMirrored.Outlined.ArrowBack,
                            contentDescription = stringResource(R.string.action_back),
                            modifier = Modifier.size(16.dp),
                        )
                        Spacer(modifier = Modifier.width(4.dp))
                        Text(text = stringResource(R.string.action_back))
                    }
                }
                Text(
                    text = buildString {
                        append(stringResource(R.string.explorer_sqlmap_databases))
                        if (selectedDb != null) {
                            append(" › ")
                            append(selectedDb)
                        }
                        if (selectedTable != null) {
                            append(" › ")
                            append(selectedTable)
                        }
                    },
                    style = MaterialTheme.typography.titleSmall,
                    color = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.align(Alignment.CenterVertically),
                )
            }
            if (isRunning) {
                LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                if (!state.activeDisplayCommand.isNullOrBlank()) {
                    Text(
                        text = state.activeDisplayCommand,
                        style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
            }
        }
    }

    when {
        selectedDb == null -> {
            item(key = "sqlmap_list_dbs_btn", contentType = "sqlmap_actions") {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    if (state.databases.isEmpty()) {
                        ExplorerEmptyStateCard(
                            message = stringResource(R.string.explorer_sqlmap_empty_dbs),
                            onViewRawOutput = onViewRawOutput,
                        )
                    }
                    FilledTonalButton(
                        enabled = VisualExplorerUiPolicy.canTriggerGuidedStep(
                            isRunning = isRunning,
                            step = SqlmapGuidedStep.LIST_DATABASES,
                            isInstalled = isInstalled,
                        ) && hasTargetUrl,
                        onClick = { onTriggerStep(SqlmapGuidedStep.LIST_DATABASES, null, null) },
                    ) {
                        Text(text = stringResource(R.string.explorer_sqlmap_list_dbs))
                    }
                }
            }
            itemsIndexed(
                items = state.databases,
                key = { idx, db -> ExplorerVirtualizationKeys.sqlmapDatabaseKey(idx, db) },
                contentType = { _, _ -> "sqlmap_db_item" },
            ) { _, db ->
                val canTap = VisualExplorerUiPolicy.canTriggerGuidedStep(
                    isRunning = isRunning,
                    step = SqlmapGuidedStep.LIST_TABLES,
                    database = db,
                    isInstalled = isInstalled,
                ) && hasTargetUrl
                OutlinedCard(
                    modifier = Modifier
                        .fillMaxWidth()
                        .then(
                            if (canTap) {
                                Modifier.clickable { onTriggerStep(SqlmapGuidedStep.LIST_TABLES, db, null) }
                            } else {
                                Modifier
                            }
                        ),
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 14.dp, vertical = 12.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            text = db,
                            style = MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace),
                            fontWeight = FontWeight.Medium,
                            modifier = Modifier.weight(1f),
                        )
                        Text(
                            text = stringResource(R.string.explorer_sqlmap_tables),
                            style = MaterialTheme.typography.labelSmall,
                            color = if (canTap) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }
        }

        selectedTable == null -> {
            val tables = state.tablesByDb[selectedDb].orEmpty()
            if (tables.isEmpty()) {
                item(key = "sqlmap_empty_tables", contentType = "sqlmap_empty") {
                    ExplorerEmptyStateCard(
                        message = stringResource(R.string.explorer_sqlmap_empty_tables),
                        onViewRawOutput = onViewRawOutput,
                    )
                }
            } else {
                itemsIndexed(
                    items = tables,
                    key = { idx, table -> ExplorerVirtualizationKeys.sqlmapTableKey(idx, selectedDb, table) },
                    contentType = { _, _ -> "sqlmap_table_item" },
                ) { _, table ->
                    val canColumns = VisualExplorerUiPolicy.canTriggerGuidedStep(
                        isRunning = isRunning,
                        step = SqlmapGuidedStep.LIST_COLUMNS,
                        database = selectedDb,
                        table = table,
                        isInstalled = isInstalled,
                    ) && hasTargetUrl
                    val canPreview = VisualExplorerUiPolicy.canTriggerGuidedStep(
                        isRunning = isRunning,
                        step = SqlmapGuidedStep.DUMP_PREVIEW,
                        database = selectedDb,
                        table = table,
                        isInstalled = isInstalled,
                    ) && hasTargetUrl
                    OutlinedCard(
                        modifier = Modifier
                            .fillMaxWidth()
                            .then(
                                if (canColumns) {
                                    Modifier.clickable { onTriggerStep(SqlmapGuidedStep.LIST_COLUMNS, selectedDb, table) }
                                } else {
                                    Modifier
                                }
                            ),
                    ) {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(14.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Text(
                                text = table,
                                style = MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace),
                                fontWeight = FontWeight.Medium,
                            )
                            FlowRow(
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                                verticalArrangement = Arrangement.spacedBy(6.dp),
                            ) {
                                OutlinedButton(
                                    enabled = canColumns,
                                    onClick = { onTriggerStep(SqlmapGuidedStep.LIST_COLUMNS, selectedDb, table) },
                                ) {
                                    Text(text = stringResource(R.string.explorer_sqlmap_columns))
                                }
                                FilledTonalButton(
                                    enabled = canPreview,
                                    onClick = { onTriggerStep(SqlmapGuidedStep.DUMP_PREVIEW, selectedDb, table) },
                                ) {
                                    Text(text = stringResource(R.string.explorer_sqlmap_preview_rows))
                                }
                            }
                        }
                    }
                }
            }
        }

        else -> {
            val columnKey = SqlmapGuidedExplorerParser.tableKey(selectedDb, selectedTable)
            val columns = state.columnsByTable[columnKey]
                ?: state.columnsByTable[selectedTable].orEmpty()
            val dump = state.dumpTable?.takeIf {
                it.table == selectedTable && (it.database == null || it.database == selectedDb)
            }

            item(key = "sqlmap_table_actions", contentType = "sqlmap_actions") {
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    OutlinedButton(
                        enabled = VisualExplorerUiPolicy.canTriggerGuidedStep(
                            isRunning = isRunning,
                            step = SqlmapGuidedStep.LIST_COLUMNS,
                            database = selectedDb,
                            table = selectedTable,
                            isInstalled = isInstalled,
                        ) && hasTargetUrl,
                        onClick = { onTriggerStep(SqlmapGuidedStep.LIST_COLUMNS, selectedDb, selectedTable) },
                    ) {
                        Text(text = stringResource(R.string.explorer_sqlmap_columns))
                    }
                    FilledTonalButton(
                        enabled = VisualExplorerUiPolicy.canTriggerGuidedStep(
                            isRunning = isRunning,
                            step = SqlmapGuidedStep.DUMP_PREVIEW,
                            database = selectedDb,
                            table = selectedTable,
                            isInstalled = isInstalled,
                        ) && hasTargetUrl,
                        onClick = { onTriggerStep(SqlmapGuidedStep.DUMP_PREVIEW, selectedDb, selectedTable) },
                    ) {
                        Text(text = stringResource(R.string.explorer_sqlmap_preview_rows))
                    }
                }
            }

            if (columns.isNotEmpty()) {
                itemsIndexed(
                    items = columns,
                    key = { idx, col -> ExplorerVirtualizationKeys.sqlmapColumnKey(idx, selectedDb, selectedTable, col) },
                    contentType = { _, _ -> "sqlmap_column_item" },
                ) { _, column ->
                    OutlinedCard(modifier = Modifier.fillMaxWidth()) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 12.dp, vertical = 8.dp),
                            horizontalArrangement = Arrangement.SpaceBetween,
                        ) {
                            Text(
                                text = column.name,
                                style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                                modifier = Modifier.weight(1f),
                            )
                            Text(
                                text = column.type,
                                style = MaterialTheme.typography.labelSmall.copy(fontFamily = FontFamily.Monospace),
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                }
            }

            if (dump != null && dump.headers.isNotEmpty()) {
                item(key = "sqlmap_dump_table", contentType = "sqlmap_dump_table") {
                    SqlmapDumpTableCard(dump = dump)
                }
            }

            if (columns.isEmpty() && dump == null) {
                item(key = "sqlmap_empty_detail", contentType = "sqlmap_empty") {
                    ExplorerEmptyStateCard(
                        message = stringResource(R.string.explorer_sqlmap_empty_table_detail),
                        onViewRawOutput = onViewRawOutput,
                    )
                }
            }
        }
    }
}

@Composable
private fun SqlmapDumpTableCard(dump: SqlmapDumpTable) {
    val layout = remember(dump) {
        computeTableColumnLayout(headers = dump.headers, rows = dump.rows)
    }
    OutlinedCard(modifier = Modifier.fillMaxWidth()) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            Text(
                text = stringResource(R.string.explorer_sqlmap_preview_title),
                style = MaterialTheme.typography.titleSmall,
            )
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
            ) {
                Row(
                    modifier = Modifier.padding(vertical = 4.dp),
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    dump.headers.forEachIndexed { colIdx, header ->
                        Text(
                            text = header,
                            style = MaterialTheme.typography.labelMedium.copy(fontFamily = FontFamily.Monospace),
                            fontWeight = FontWeight.SemiBold,
                            modifier = Modifier.width(layout.columnWidthsDp[colIdx].dp),
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                }
                HorizontalDivider()
                for (row in dump.rows) {
                    Row(
                        modifier = Modifier.padding(vertical = 3.dp),
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        dump.headers.indices.forEach { colIdx ->
                            Text(
                                text = row.getOrNull(colIdx).orEmpty(),
                                style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                                modifier = Modifier.width(layout.columnWidthsDp[colIdx].dp),
                                maxLines = 2,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                    }
                    HorizontalDivider()
                }
            }
            if (dump.truncated) {
                Text(
                    text = stringResource(R.string.explorer_sqlmap_preview_truncated),
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.tertiary,
                )
            }
        }
    }
}

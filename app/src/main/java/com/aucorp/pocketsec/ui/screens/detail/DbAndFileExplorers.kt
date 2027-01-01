package com.aucorp.pocketsec.ui.screens.detail

import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Delete
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedCard
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.aucorp.pocketsec.R
import com.aucorp.pocketsec.core.explorer.DbExplorerCaps
import com.aucorp.pocketsec.core.explorer.DbExplorerState
import com.aucorp.pocketsec.core.explorer.DbTablePreview
import com.aucorp.pocketsec.core.explorer.ExplorerVirtualizationKeys
import com.aucorp.pocketsec.core.explorer.RemoteFileEntry
import com.aucorp.pocketsec.core.explorer.RemoteFileExplorerState
import java.util.Locale

private fun formatExplorerFileSize(bytes: Long): String {
    if (bytes < 1024L) return "$bytes B"
    val kb = bytes / 1024.0
    if (kb < 1024.0) return String.format(Locale.US, "%.1f KB", kb)
    val mb = kb / 1024.0
    return String.format(Locale.US, "%.1f MB", mb)
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ExplorerPausedForInteractiveSessionCard(
    canOpenTerminal: Boolean,
    onOpenTerminal: () -> Unit,
    onViewRawOutput: () -> Unit,
) {
    OutlinedCard(modifier = Modifier.fillMaxWidth()) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Text(
                text = stringResource(R.string.explorer_paused_live_session_title),
                style = MaterialTheme.typography.titleSmall,
            )
            Text(
                text = stringResource(R.string.explorer_paused_live_session_body),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                FilledTonalButton(
                    enabled = canOpenTerminal,
                    onClick = onOpenTerminal,
                ) {
                    Text(text = stringResource(R.string.action_open_terminal))
                }
                OutlinedButton(onClick = onViewRawOutput) {
                    Text(text = stringResource(R.string.explorer_view_raw_output))
                }
            }
        }
    }
}

/**
 * Direct `LazyListScope` virtualization for the reusable SQL database explorer.
 */
@OptIn(ExperimentalLayoutApi::class)
fun LazyListScope.dbExplorerItems(
    state: DbExplorerState,
    canConnect: Boolean,
    isRunning: Boolean,
    isInstalled: Boolean,
    onListDatabases: () -> Unit,
    onSelectDatabase: (String) -> Unit,
    onSelectTable: (database: String, table: String) -> Unit,
    onPreviewTable: (database: String, table: String) -> Unit,
    onNavigateDatabases: () -> Unit,
    onNavigateTables: (String) -> Unit,
    onViewRawOutput: () -> Unit,
    isInteractiveSessionRunning: Boolean = false,
    canOpenInteractiveTerminal: Boolean = false,
    onOpenInteractiveTerminal: () -> Unit = {},
) {
    val selectedDb = state.selectedDatabase
    val selectedTable = state.selectedTable
    val isPausedForLiveSession = VisualExplorerUiPolicy.resolveHybridExplorerEmptyStateMode(
        isInteractiveSessionRunning = isInteractiveSessionRunning,
    ) == VisualExplorerUiPolicy.HybridExplorerEmptyStateMode.PAUSED_FOR_LIVE_SESSION
    val actionsEnabled = isInstalled && !isRunning && !isInteractiveSessionRunning && canConnect

    item(key = "db_header", contentType = "db_header") {
        Column(
            modifier = Modifier.fillMaxWidth(),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            ExplorerBreadcrumbHeader(
                title = buildString {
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
                backLabel = if (selectedDb != null) stringResource(R.string.action_back) else null,
                onBack = if (selectedDb != null) {
                    {
                        if (selectedTable != null) onNavigateTables(selectedDb) else onNavigateDatabases()
                    }
                } else {
                    null
                },
            )
            if (isRunning) {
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
            if (!state.lastError.isNullOrBlank()) {
                ExplorerErrorText(message = state.lastError)
            }
        }
    }

    if (isPausedForLiveSession) {
        item(key = "db_paused_live_session", contentType = "db_paused") {
            ExplorerPausedForInteractiveSessionCard(
                canOpenTerminal = canOpenInteractiveTerminal,
                onOpenTerminal = onOpenInteractiveTerminal,
                onViewRawOutput = onViewRawOutput,
            )
        }
    }

    when {
        selectedDb == null -> {
            item(key = "db_list_btn", contentType = "db_actions") {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    if (!isPausedForLiveSession && state.databases.isEmpty()) {
                        ExplorerEmptyStateCard(
                            message = stringResource(R.string.explorer_db_empty_dbs),
                            onViewRawOutput = onViewRawOutput,
                        )
                    }
                    FilledTonalButton(enabled = actionsEnabled, onClick = onListDatabases) {
                        Text(text = stringResource(R.string.explorer_sqlmap_list_dbs))
                    }
                }
            }
            itemsIndexed(
                items = state.databases,
                key = { idx, db -> ExplorerVirtualizationKeys.dbExplorerDatabaseKey(idx, db) },
                contentType = { _, _ -> "db_database_item" },
            ) { _, db ->
                OutlinedCard(
                    modifier = Modifier
                        .fillMaxWidth()
                        .then(if (actionsEnabled) Modifier.clickable { onSelectDatabase(db) } else Modifier),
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
                            color = if (actionsEnabled) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }
        }

        selectedTable == null -> {
            val tables = state.tablesByDb[selectedDb].orEmpty()
            if (tables.isEmpty()) {
                if (!isPausedForLiveSession) {
                    item(key = "db_empty_tables", contentType = "db_empty") {
                        ExplorerEmptyStateCard(
                            message = stringResource(R.string.explorer_db_empty_tables),
                            onViewRawOutput = onViewRawOutput,
                        )
                    }
                }
            } else {
                itemsIndexed(
                    items = tables,
                    key = { idx, table -> ExplorerVirtualizationKeys.dbExplorerTableKey(idx, selectedDb, table) },
                    contentType = { _, _ -> "db_table_item" },
                ) { _, table ->
                    OutlinedCard(
                        modifier = Modifier
                            .fillMaxWidth()
                            .then(if (actionsEnabled) Modifier.clickable { onSelectTable(selectedDb, table) } else Modifier),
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
                                OutlinedButton(enabled = actionsEnabled, onClick = { onSelectTable(selectedDb, table) }) {
                                    Text(text = stringResource(R.string.explorer_sqlmap_columns))
                                }
                                FilledTonalButton(enabled = actionsEnabled, onClick = { onPreviewTable(selectedDb, table) }) {
                                    Text(text = stringResource(R.string.explorer_db_preview_50))
                                }
                            }
                        }
                    }
                }
            }
        }

        else -> {
            val columnKey = DbExplorerCaps.tableKey(selectedDb, selectedTable)
            val columns = state.columnsByTable[columnKey].orEmpty()
            val preview = state.preview?.takeIf {
                it.table == selectedTable && (it.database == null || it.database == selectedDb)
            }

            item(key = "db_table_actions", contentType = "db_actions") {
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    OutlinedButton(enabled = actionsEnabled, onClick = { onSelectTable(selectedDb, selectedTable) }) {
                        Text(text = stringResource(R.string.explorer_sqlmap_columns))
                    }
                    FilledTonalButton(enabled = actionsEnabled, onClick = { onPreviewTable(selectedDb, selectedTable) }) {
                        Text(text = stringResource(R.string.explorer_db_preview_50))
                    }
                }
            }

            if (columns.isNotEmpty()) {
                itemsIndexed(
                    items = columns,
                    key = { idx, col -> ExplorerVirtualizationKeys.dbExplorerColumnKey(idx, selectedDb, selectedTable, col) },
                    contentType = { _, _ -> "db_column_item" },
                ) { _, column ->
                    OutlinedCard(modifier = Modifier.fillMaxWidth()) {
                        FlowRow(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 12.dp, vertical = 8.dp),
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                            verticalArrangement = Arrangement.spacedBy(4.dp),
                        ) {
                            Text(
                                text = column.name,
                                style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                                fontWeight = FontWeight.Medium,
                                modifier = Modifier.align(Alignment.CenterVertically),
                            )
                            Text(
                                text = column.type,
                                style = MaterialTheme.typography.labelSmall.copy(fontFamily = FontFamily.Monospace),
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                modifier = Modifier.align(Alignment.CenterVertically),
                            )
                            if (column.nullable != null) {
                                ExplorerBadge(
                                    text = if (column.nullable) "NULL" else "NOT NULL",
                                    containerColor = MaterialTheme.colorScheme.surfaceVariant,
                                    contentColor = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                            if (column.key.isNotBlank()) {
                                ExplorerBadge(
                                    text = column.key,
                                    containerColor = MaterialTheme.colorScheme.primaryContainer,
                                    contentColor = MaterialTheme.colorScheme.onPrimaryContainer,
                                )
                            }
                        }
                    }
                }
            }

            if (preview != null && preview.headers.isNotEmpty()) {
                item(key = "db_preview_table", contentType = "db_preview_table") {
                    DbPreviewTableCard(preview = preview)
                }
            }

            if (!isPausedForLiveSession && columns.isEmpty() && preview == null) {
                item(key = "db_empty_detail", contentType = "db_empty") {
                    ExplorerEmptyStateCard(
                        message = stringResource(R.string.explorer_db_empty_table_detail),
                        onViewRawOutput = onViewRawOutput,
                    )
                }
            }
        }
    }
}

@Composable
private fun DbPreviewTableCard(preview: DbTablePreview) {
    val layout = remember(preview) {
        computeTableColumnLayout(headers = preview.headers, rows = preview.rows)
    }
    OutlinedCard(modifier = Modifier.fillMaxWidth()) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            Text(
                text = stringResource(R.string.explorer_db_preview_title),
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
                    preview.headers.forEachIndexed { colIdx, header ->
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
                for (row in preview.rows) {
                    Row(
                        modifier = Modifier.padding(vertical = 3.dp),
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        preview.headers.indices.forEach { colIdx ->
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
            if (preview.truncated) {
                ExplorerTruncationNotice(
                    text = stringResource(R.string.explorer_db_preview_truncated),
                )
            }
        }
    }
}

/**
 * Direct `LazyListScope` virtualization for the reusable remote share & file browser.
 */
@OptIn(ExperimentalLayoutApi::class)
fun LazyListScope.fileExplorerItems(
    state: RemoteFileExplorerState,
    canConnect: Boolean,
    isRunning: Boolean,
    isInstalled: Boolean,
    onListShares: () -> Unit,
    onOpenShare: (String) -> Unit,
    onOpenDirectory: (RemoteFileEntry) -> Unit,
    onDownloadFile: (RemoteFileEntry) -> Unit,
    onNavigateShares: () -> Unit,
    onNavigateUp: () -> Unit,
    onUnsafeEntryClick: (RemoteFileEntry) -> Unit,
    onViewRawOutput: () -> Unit,
    skipShares: Boolean = false,
    authInteractiveHint: String? = null,
    isInteractiveSessionRunning: Boolean = false,
    canOpenInteractiveTerminal: Boolean = false,
    onOpenInteractiveTerminal: () -> Unit = {},
    onUploadFile: () -> Unit = {},
    onCreateDirectory: () -> Unit = {},
    onDeleteEntry: (RemoteFileEntry) -> Unit = {},
) {
    val selectedShare = state.selectedShare
    val showDirectoryListing = skipShares || selectedShare != null
    val isPausedForLiveSession = VisualExplorerUiPolicy.resolveHybridExplorerEmptyStateMode(
        isInteractiveSessionRunning = isInteractiveSessionRunning,
    ) == VisualExplorerUiPolicy.HybridExplorerEmptyStateMode.PAUSED_FOR_LIVE_SESSION
    val actionsEnabled = isInstalled && !isRunning && !isInteractiveSessionRunning && canConnect
    val uploadEnabled = VisualExplorerUiPolicy.canTriggerFileExplorerUpload(
        isRunning = isRunning,
        isInstalled = isInstalled,
        canConnect = canConnect,
        skipShares = skipShares,
        selectedShare = selectedShare,
        isInteractiveSessionRunning = isInteractiveSessionRunning,
    )
    val createDirEnabled = VisualExplorerUiPolicy.canTriggerFileExplorerCreateDirectory(
        isRunning = isRunning,
        isInstalled = isInstalled,
        canConnect = canConnect,
        skipShares = skipShares,
        selectedShare = selectedShare,
        isInteractiveSessionRunning = isInteractiveSessionRunning,
    )

    item(key = "file_header", contentType = "file_header") {
        Column(
            modifier = Modifier.fillMaxWidth(),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            ExplorerBreadcrumbHeader(
                title = buildString {
                    if (skipShares) {
                        append(stringResource(R.string.explorer_sftp_files))
                    } else {
                        append(stringResource(R.string.explorer_files_shares))
                        if (selectedShare != null) {
                            append(" › ")
                            append(selectedShare)
                        }
                    }
                    for (segment in state.currentPath) {
                        append(" › ")
                        append(segment)
                    }
                },
                backLabel = when {
                    isRunning || isInteractiveSessionRunning -> null
                    skipShares && state.currentPath.isNotEmpty() -> stringResource(R.string.explorer_files_up)
                    !skipShares && selectedShare != null -> {
                        if (state.currentPath.isNotEmpty()) {
                            stringResource(R.string.explorer_files_up)
                        } else {
                            stringResource(R.string.action_back)
                        }
                    }
                    else -> null
                },
                onBack = when {
                    isRunning || isInteractiveSessionRunning -> null
                    skipShares && state.currentPath.isNotEmpty() -> ({ onNavigateUp() })
                    !skipShares && selectedShare != null -> (
                        { if (state.currentPath.isNotEmpty()) onNavigateUp() else onNavigateShares() }
                        )
                    else -> null
                },
            )
            if (isRunning) {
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
            if (!authInteractiveHint.isNullOrBlank()) {
                OutlinedCard(modifier = Modifier.fillMaxWidth()) {
                    Text(
                        text = authInteractiveHint,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.tertiary,
                        modifier = Modifier.padding(12.dp),
                    )
                }
            }
            if (!state.lastError.isNullOrBlank()) {
                ExplorerErrorText(message = state.lastError)
            }
        }
    }

    if (isPausedForLiveSession) {
        item(key = "file_paused_live_session", contentType = "file_paused") {
            ExplorerPausedForInteractiveSessionCard(
                canOpenTerminal = canOpenInteractiveTerminal,
                onOpenTerminal = onOpenInteractiveTerminal,
                onViewRawOutput = onViewRawOutput,
            )
        }
    }

    if (!showDirectoryListing) {
        item(key = "file_list_shares_btn", contentType = "file_actions") {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                if (!isPausedForLiveSession && state.shares.isEmpty()) {
                    ExplorerEmptyStateCard(
                        message = stringResource(R.string.explorer_files_empty_shares),
                        onViewRawOutput = onViewRawOutput,
                    )
                }
                FilledTonalButton(enabled = actionsEnabled, onClick = onListShares) {
                    Text(text = stringResource(R.string.explorer_files_list_shares))
                }
            }
        }
        itemsIndexed(
            items = state.shares,
            key = ExplorerVirtualizationKeys::remoteShareKey,
            contentType = { _, _ -> "file_share_item" },
        ) { _, share ->
            val canOpenShare = actionsEnabled && !share.isSpecial && share.isSafeName
            OutlinedCard(
                modifier = Modifier
                    .fillMaxWidth()
                    .then(if (canOpenShare) Modifier.clickable { onOpenShare(share.name) } else Modifier),
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp),
                    ) {
                        Text(
                            text = share.name,
                            style = MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace),
                            fontWeight = FontWeight.Medium,
                            modifier = Modifier.align(Alignment.CenterVertically),
                        )
                        ExplorerBadge(
                            text = share.type,
                            containerColor = MaterialTheme.colorScheme.secondaryContainer,
                            contentColor = MaterialTheme.colorScheme.onSecondaryContainer,
                        )
                        if (share.isSpecial) {
                            ExplorerBadge(
                                text = stringResource(R.string.explorer_files_special_badge),
                                containerColor = MaterialTheme.colorScheme.tertiaryContainer,
                                contentColor = MaterialTheme.colorScheme.onTertiaryContainer,
                            )
                        }
                    }
                    if (!share.isSafeName) {
                        ExplorerErrorText(
                            message = share.unsafeReason ?: stringResource(R.string.explorer_files_unsafe_name),
                        )
                    }
                    if (share.comment.isNotBlank()) {
                        Text(
                            text = share.comment,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }
        }
    } else {
        item(key = "file_list_dir_btn", contentType = "file_actions") {
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                FilledTonalButton(enabled = actionsEnabled, onClick = onListShares) {
                    Text(text = stringResource(R.string.explorer_sftp_list_files))
                }
                OutlinedButton(enabled = uploadEnabled, onClick = onUploadFile) {
                    Text(text = stringResource(R.string.explorer_files_upload_file))
                }
                OutlinedButton(enabled = createDirEnabled, onClick = onCreateDirectory) {
                    Text(text = stringResource(R.string.explorer_files_create_directory))
                }
            }
        }
        if (state.truncated) {
            item(key = "file_truncated", contentType = "file_notice") {
                ExplorerTruncationNotice(
                    text = stringResource(R.string.explorer_files_truncated),
                )
            }
        }
        if (state.entries.isEmpty()) {
            if (!isPausedForLiveSession) {
                item(key = "file_empty_dir", contentType = "file_empty") {
                    ExplorerEmptyStateCard(
                        message = stringResource(
                            if (skipShares) R.string.explorer_sftp_empty_dir else R.string.explorer_files_empty_dir
                        ),
                        onViewRawOutput = onViewRawOutput,
                    )
                }
            }
        } else {
            itemsIndexed(
                items = state.entries,
                key = ExplorerVirtualizationKeys::remoteFileEntryKey,
                contentType = { _, entry -> if (entry.isDirectory) "file_dir_item" else "file_item" },
            ) { _, entry ->
                val showDeleteButton = entry.name != "." && entry.name != ".."
                val canDeleteEntry = showDeleteButton && VisualExplorerUiPolicy.canTriggerFileExplorerDelete(
                    isRunning = isRunning,
                    isInstalled = isInstalled,
                    canConnect = canConnect,
                    skipShares = skipShares,
                    selectedShare = selectedShare,
                    entry = entry,
                    isInteractiveSessionRunning = isInteractiveSessionRunning,
                )
                OutlinedCard(
                    modifier = Modifier
                        .fillMaxWidth()
                        .then(
                            if (entry.isDirectory && actionsEnabled) {
                                Modifier.clickable {
                                    if (entry.isSafeName) onOpenDirectory(entry) else onUnsafeEntryClick(entry)
                                }
                            } else if (!entry.isSafeName) {
                                Modifier.clickable { onUnsafeEntryClick(entry) }
                            } else {
                                Modifier
                            }
                        ),
                ) {
                    if (entry.isDirectory) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(14.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Column(
                                modifier = Modifier.weight(1f),
                                verticalArrangement = Arrangement.spacedBy(6.dp),
                            ) {
                                FlowRow(
                                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                                    verticalArrangement = Arrangement.spacedBy(4.dp),
                                ) {
                                    ExplorerBadge(
                                        text = stringResource(R.string.explorer_files_dir_badge),
                                        containerColor = MaterialTheme.colorScheme.primaryContainer,
                                        contentColor = MaterialTheme.colorScheme.onPrimaryContainer,
                                    )
                                    Text(
                                        text = entry.name,
                                        style = MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace),
                                        fontWeight = FontWeight.Medium,
                                        modifier = Modifier.align(Alignment.CenterVertically),
                                    )
                                }
                                if (entry.modified.isNotBlank()) {
                                    Text(
                                        text = entry.modified,
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                                if (!entry.isSafeName) {
                                    ExplorerErrorText(
                                        message = entry.unsafeReason
                                            ?: stringResource(R.string.explorer_files_unsafe_name),
                                    )
                                }
                            }
                            if (showDeleteButton) {
                                IconButton(
                                    enabled = canDeleteEntry,
                                    onClick = { onDeleteEntry(entry) },
                                ) {
                                    Icon(
                                        imageVector = Icons.Outlined.Delete,
                                        contentDescription = stringResource(
                                            R.string.explorer_files_delete_cd,
                                            entry.name,
                                        ),
                                        tint = if (canDeleteEntry) {
                                            MaterialTheme.colorScheme.error
                                        } else {
                                            MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.38f)
                                        },
                                    )
                                }
                            }
                        }
                    } else {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(14.dp),
                            verticalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            FlowRow(
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                                verticalArrangement = Arrangement.spacedBy(4.dp),
                            ) {
                                ExplorerBadge(
                                    text = stringResource(R.string.explorer_files_file_badge),
                                    containerColor = MaterialTheme.colorScheme.surfaceVariant,
                                    contentColor = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                                Text(
                                    text = entry.name,
                                    style = MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace),
                                    fontWeight = FontWeight.Medium,
                                    modifier = Modifier.align(Alignment.CenterVertically),
                                )
                            }
                            FlowRow(
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                                verticalArrangement = Arrangement.spacedBy(4.dp),
                            ) {
                                Text(
                                    text = formatExplorerFileSize(entry.sizeBytes),
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                                if (entry.modified.isNotBlank()) {
                                    Text(
                                        text = entry.modified,
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                            }
                            if (!entry.isSafeName) {
                                ExplorerErrorText(
                                    message = entry.unsafeReason
                                        ?: stringResource(R.string.explorer_files_unsafe_name),
                                )
                            }
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                OutlinedButton(
                                    enabled = isInstalled && !isRunning && !isInteractiveSessionRunning && canConnect,
                                    onClick = {
                                        if (entry.isSafeName) onDownloadFile(entry) else onUnsafeEntryClick(entry)
                                    },
                                ) {
                                    Text(text = stringResource(R.string.explorer_files_save_to_device))
                                }
                                if (showDeleteButton) {
                                    IconButton(
                                        enabled = canDeleteEntry,
                                        onClick = { onDeleteEntry(entry) },
                                    ) {
                                        Icon(
                                            imageVector = Icons.Outlined.Delete,
                                            contentDescription = stringResource(
                                                R.string.explorer_files_delete_cd,
                                                entry.name,
                                            ),
                                            tint = if (canDeleteEntry) {
                                                MaterialTheme.colorScheme.error
                                            } else {
                                                MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.38f)
                                            },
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

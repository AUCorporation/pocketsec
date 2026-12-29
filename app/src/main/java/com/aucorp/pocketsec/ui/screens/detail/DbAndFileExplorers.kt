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
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedCard
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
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

/**
 * Reusable pure Material 3 SQL database explorer driven solely by [DbExplorerState].
 * Rendered as a flat `Column` to remain safe inside an outer `LazyColumn`.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun DbExplorerView(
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
    modifier: Modifier = Modifier,
) {
    val selectedDb = state.selectedDatabase
    val selectedTable = state.selectedTable
    val actionsEnabled = isInstalled && !isRunning && canConnect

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
            Text(
                text = state.lastError,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.error,
            )
        }

        when {
            selectedDb == null -> {
                if (state.databases.isEmpty()) {
                    ExplorerEmptyStateCard(
                        message = stringResource(R.string.explorer_db_empty_dbs),
                        onViewRawOutput = onViewRawOutput,
                    )
                }
                FilledTonalButton(
                    enabled = actionsEnabled,
                    onClick = onListDatabases,
                ) {
                    Text(text = stringResource(R.string.explorer_sqlmap_list_dbs))
                }
                for (db in state.databases) {
                    OutlinedCard(
                        modifier = Modifier
                            .fillMaxWidth()
                            .then(
                                if (actionsEnabled) {
                                    Modifier.clickable { onSelectDatabase(db) }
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
                                color = if (actionsEnabled) {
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
                        message = stringResource(R.string.explorer_db_empty_tables),
                        onViewRawOutput = onViewRawOutput,
                    )
                }
                for (table in tables) {
                    OutlinedCard(
                        modifier = Modifier
                            .fillMaxWidth()
                            .then(
                                if (actionsEnabled) {
                                    Modifier.clickable { onSelectTable(selectedDb, table) }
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
                                    enabled = actionsEnabled,
                                    onClick = { onSelectTable(selectedDb, table) },
                                ) {
                                    Text(text = stringResource(R.string.explorer_sqlmap_columns))
                                }
                                FilledTonalButton(
                                    enabled = actionsEnabled,
                                    onClick = { onPreviewTable(selectedDb, table) },
                                ) {
                                    Text(text = stringResource(R.string.explorer_db_preview_50))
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

                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    OutlinedButton(
                        enabled = actionsEnabled,
                        onClick = { onSelectTable(selectedDb, selectedTable) },
                    ) {
                        Text(text = stringResource(R.string.explorer_sqlmap_columns))
                    }
                    FilledTonalButton(
                        enabled = actionsEnabled,
                        onClick = { onPreviewTable(selectedDb, selectedTable) },
                    ) {
                        Text(text = stringResource(R.string.explorer_db_preview_50))
                    }
                }

                if (columns.isNotEmpty()) {
                    OutlinedCard(modifier = Modifier.fillMaxWidth()) {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(12.dp),
                            verticalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            Text(
                                text = stringResource(R.string.explorer_sqlmap_columns),
                                style = MaterialTheme.typography.titleSmall,
                            )
                            HorizontalDivider()
                            for (column in columns) {
                                FlowRow(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                                    verticalArrangement = Arrangement.spacedBy(4.dp),
                                ) {
                                    Text(
                                        text = column.name,
                                        style = MaterialTheme.typography.bodySmall.copy(
                                            fontFamily = FontFamily.Monospace,
                                        ),
                                        fontWeight = FontWeight.Medium,
                                        modifier = Modifier.align(Alignment.CenterVertically),
                                    )
                                    Text(
                                        text = column.type,
                                        style = MaterialTheme.typography.labelSmall.copy(
                                            fontFamily = FontFamily.Monospace,
                                        ),
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        modifier = Modifier.align(Alignment.CenterVertically),
                                    )
                                    if (column.nullable != null) {
                                        GenericExplorerBadge(
                                            text = if (column.nullable) "NULL" else "NOT NULL",
                                            containerColor = MaterialTheme.colorScheme.surfaceVariant,
                                            contentColor = MaterialTheme.colorScheme.onSurfaceVariant,
                                        )
                                    }
                                    if (column.key.isNotBlank()) {
                                        GenericExplorerBadge(
                                            text = column.key,
                                            containerColor = MaterialTheme.colorScheme.primaryContainer,
                                            contentColor = MaterialTheme.colorScheme.onPrimaryContainer,
                                        )
                                    }
                                }
                                HorizontalDivider()
                            }
                        }
                    }
                }

                if (preview != null && preview.headers.isNotEmpty()) {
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
                                    for (header in preview.headers) {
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
                                for (row in preview.rows) {
                                    Row(
                                        modifier = Modifier.padding(vertical = 3.dp),
                                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                                    ) {
                                        preview.headers.indices.forEach { colIdx ->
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
                            if (preview.truncated) {
                                Text(
                                    text = stringResource(R.string.explorer_db_preview_truncated),
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.tertiary,
                                )
                            }
                        }
                    }
                }

                if (columns.isEmpty() && preview == null) {
                    ExplorerEmptyStateCard(
                        message = stringResource(R.string.explorer_db_empty_table_detail),
                        onViewRawOutput = onViewRawOutput,
                    )
                }
            }
        }
    }
}

/**
 * Reusable pure Material 3 remote share & file browser driven solely by [RemoteFileExplorerState].
 * Rendered as a flat `Column` to remain safe inside an outer `LazyColumn`.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun FileExplorerView(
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
    modifier: Modifier = Modifier,
) {
    val selectedShare = state.selectedShare
    val actionsEnabled = isInstalled && !isRunning && canConnect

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
            if (selectedShare != null) {
                TextButton(
                    onClick = {
                        if (state.currentPath.isNotEmpty()) {
                            onNavigateUp()
                        } else {
                            onNavigateShares()
                        }
                    },
                ) {
                    Icon(
                        imageVector = Icons.AutoMirrored.Outlined.ArrowBack,
                        contentDescription = stringResource(R.string.action_back),
                        modifier = Modifier.size(16.dp),
                    )
                    Spacer(modifier = Modifier.width(4.dp))
                    Text(
                        text = if (state.currentPath.isNotEmpty()) {
                            stringResource(R.string.explorer_files_up)
                        } else {
                            stringResource(R.string.action_back)
                        }
                    )
                }
            }
            Text(
                text = buildString {
                    append(stringResource(R.string.explorer_files_shares))
                    if (selectedShare != null) {
                        append(" › ")
                        append(selectedShare)
                    }
                    for (segment in state.currentPath) {
                        append(" › ")
                        append(segment)
                    }
                },
                style = MaterialTheme.typography.titleSmall,
                color = MaterialTheme.colorScheme.primary,
                modifier = Modifier.align(Alignment.CenterVertically),
            )
        }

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
            Text(
                text = state.lastError,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.error,
            )
        }

        if (selectedShare == null) {
            if (state.shares.isEmpty()) {
                ExplorerEmptyStateCard(
                    message = stringResource(R.string.explorer_files_empty_shares),
                    onViewRawOutput = onViewRawOutput,
                )
            }
            FilledTonalButton(
                enabled = actionsEnabled,
                onClick = onListShares,
            ) {
                Text(text = stringResource(R.string.explorer_files_list_shares))
            }
            for (share in state.shares) {
                val canOpenShare = actionsEnabled && !share.isSpecial && share.isSafeName
                OutlinedCard(
                    modifier = Modifier
                        .fillMaxWidth()
                        .then(
                            if (canOpenShare) {
                                Modifier.clickable { onOpenShare(share.name) }
                            } else {
                                Modifier
                            }
                        ),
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
                                style = MaterialTheme.typography.bodyMedium.copy(
                                    fontFamily = FontFamily.Monospace,
                                ),
                                fontWeight = FontWeight.Medium,
                                modifier = Modifier.align(Alignment.CenterVertically),
                            )
                            GenericExplorerBadge(
                                text = share.type,
                                containerColor = MaterialTheme.colorScheme.secondaryContainer,
                                contentColor = MaterialTheme.colorScheme.onSecondaryContainer,
                            )
                            if (share.isSpecial) {
                                GenericExplorerBadge(
                                    text = stringResource(R.string.explorer_files_special_badge),
                                    containerColor = MaterialTheme.colorScheme.tertiaryContainer,
                                    contentColor = MaterialTheme.colorScheme.onTertiaryContainer,
                                )
                            }
                        }
                        if (!share.isSafeName) {
                            Text(
                                text = share.unsafeReason
                                    ?: stringResource(R.string.explorer_files_unsafe_name),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.error,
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
            if (state.truncated) {
                Text(
                    text = stringResource(R.string.explorer_files_truncated),
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.tertiary,
                )
            }
            if (state.entries.isEmpty()) {
                ExplorerEmptyStateCard(
                    message = stringResource(R.string.explorer_files_empty_dir),
                    onViewRawOutput = onViewRawOutput,
                )
            } else {
                for (entry in state.entries) {
                    OutlinedCard(
                        modifier = Modifier
                            .fillMaxWidth()
                            .then(
                                if (entry.isDirectory && actionsEnabled) {
                                    Modifier.clickable {
                                        if (entry.isSafeName) {
                                            onOpenDirectory(entry)
                                        } else {
                                            onUnsafeEntryClick(entry)
                                        }
                                    }
                                } else if (!entry.isSafeName) {
                                    Modifier.clickable { onUnsafeEntryClick(entry) }
                                } else {
                                    Modifier
                                }
                            ),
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
                                GenericExplorerBadge(
                                    text = if (entry.isDirectory) {
                                        stringResource(R.string.explorer_files_dir_badge)
                                    } else {
                                        stringResource(R.string.explorer_files_file_badge)
                                    },
                                    containerColor = if (entry.isDirectory) {
                                        MaterialTheme.colorScheme.primaryContainer
                                    } else {
                                        MaterialTheme.colorScheme.surfaceVariant
                                    },
                                    contentColor = if (entry.isDirectory) {
                                        MaterialTheme.colorScheme.onPrimaryContainer
                                    } else {
                                        MaterialTheme.colorScheme.onSurfaceVariant
                                    },
                                )
                                Text(
                                    text = entry.name,
                                    style = MaterialTheme.typography.bodyMedium.copy(
                                        fontFamily = FontFamily.Monospace,
                                    ),
                                    fontWeight = FontWeight.Medium,
                                    modifier = Modifier.align(Alignment.CenterVertically),
                                )
                            }

                            FlowRow(
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                                verticalArrangement = Arrangement.spacedBy(4.dp),
                            ) {
                                if (!entry.isDirectory) {
                                    Text(
                                        text = formatExplorerFileSize(entry.sizeBytes),
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                                if (entry.modified.isNotBlank()) {
                                    Text(
                                        text = entry.modified,
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                            }

                            if (!entry.isSafeName) {
                                Text(
                                    text = entry.unsafeReason
                                        ?: stringResource(R.string.explorer_files_unsafe_name),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.error,
                                )
                            }

                            if (!entry.isDirectory) {
                                OutlinedButton(
                                    enabled = isInstalled && !isRunning && canConnect,
                                    onClick = {
                                        if (entry.isSafeName) {
                                            onDownloadFile(entry)
                                        } else {
                                            onUnsafeEntryClick(entry)
                                        }
                                    },
                                ) {
                                    Text(text = stringResource(R.string.explorer_files_save_to_device))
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
private fun GenericExplorerBadge(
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
            style = MaterialTheme.typography.labelSmall,
            fontWeight = FontWeight.SemiBold,
            modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
        )
    }
}

private fun formatExplorerFileSize(bytes: Long): String {
    if (bytes < 1024L) return "$bytes B"
    val kb = bytes / 1024.0
    if (kb < 1024.0) return String.format(Locale.US, "%.1f KB", kb)
    val mb = kb / 1024.0
    return String.format(Locale.US, "%.1f MB", mb)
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
) {
    val selectedDb = state.selectedDatabase
    val selectedTable = state.selectedTable
    val actionsEnabled = isInstalled && !isRunning && canConnect

    item(key = "db_header", contentType = "db_header") {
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
                            if (selectedTable != null) onNavigateTables(selectedDb) else onNavigateDatabases()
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
                Text(
                    text = state.lastError,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.error,
                )
            }
        }
    }

    when {
        selectedDb == null -> {
            item(key = "db_list_btn", contentType = "db_actions") {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    if (state.databases.isEmpty()) {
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
                item(key = "db_empty_tables", contentType = "db_empty") {
                    ExplorerEmptyStateCard(
                        message = stringResource(R.string.explorer_db_empty_tables),
                        onViewRawOutput = onViewRawOutput,
                    )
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
                                GenericExplorerBadge(
                                    text = if (column.nullable) "NULL" else "NOT NULL",
                                    containerColor = MaterialTheme.colorScheme.surfaceVariant,
                                    contentColor = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                            if (column.key.isNotBlank()) {
                                GenericExplorerBadge(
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

            if (columns.isEmpty() && preview == null) {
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
                Text(
                    text = stringResource(R.string.explorer_db_preview_truncated),
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.tertiary,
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
) {
    val selectedShare = state.selectedShare
    val actionsEnabled = isInstalled && !isRunning && canConnect

    item(key = "file_header", contentType = "file_header") {
        Column(
            modifier = Modifier.fillMaxWidth(),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            FlowRow(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(4.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                if (selectedShare != null) {
                    TextButton(
                        onClick = { if (state.currentPath.isNotEmpty()) onNavigateUp() else onNavigateShares() },
                    ) {
                        Icon(
                            imageVector = Icons.AutoMirrored.Outlined.ArrowBack,
                            contentDescription = stringResource(R.string.action_back),
                            modifier = Modifier.size(16.dp),
                        )
                        Spacer(modifier = Modifier.width(4.dp))
                        Text(
                            text = if (state.currentPath.isNotEmpty()) {
                                stringResource(R.string.explorer_files_up)
                            } else {
                                stringResource(R.string.action_back)
                            }
                        )
                    }
                }
                Text(
                    text = buildString {
                        append(stringResource(R.string.explorer_files_shares))
                        if (selectedShare != null) {
                            append(" › ")
                            append(selectedShare)
                        }
                        for (segment in state.currentPath) {
                            append(" › ")
                            append(segment)
                        }
                    },
                    style = MaterialTheme.typography.titleSmall,
                    color = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.align(Alignment.CenterVertically),
                )
            }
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
                Text(
                    text = state.lastError,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.error,
                )
            }
        }
    }

    if (selectedShare == null) {
        item(key = "file_list_shares_btn", contentType = "file_actions") {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                if (state.shares.isEmpty()) {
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
                        GenericExplorerBadge(
                            text = share.type,
                            containerColor = MaterialTheme.colorScheme.secondaryContainer,
                            contentColor = MaterialTheme.colorScheme.onSecondaryContainer,
                        )
                        if (share.isSpecial) {
                            GenericExplorerBadge(
                                text = stringResource(R.string.explorer_files_special_badge),
                                containerColor = MaterialTheme.colorScheme.tertiaryContainer,
                                contentColor = MaterialTheme.colorScheme.onTertiaryContainer,
                            )
                        }
                    }
                    if (!share.isSafeName) {
                        Text(
                            text = share.unsafeReason ?: stringResource(R.string.explorer_files_unsafe_name),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.error,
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
        if (state.truncated) {
            item(key = "file_truncated", contentType = "file_notice") {
                Text(
                    text = stringResource(R.string.explorer_files_truncated),
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.tertiary,
                )
            }
        }
        if (state.entries.isEmpty()) {
            item(key = "file_empty_dir", contentType = "file_empty") {
                ExplorerEmptyStateCard(
                    message = stringResource(R.string.explorer_files_empty_dir),
                    onViewRawOutput = onViewRawOutput,
                )
            }
        } else {
            itemsIndexed(
                items = state.entries,
                key = ExplorerVirtualizationKeys::remoteFileEntryKey,
                contentType = { _, entry -> if (entry.isDirectory) "file_dir_item" else "file_item" },
            ) { _, entry ->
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
                            GenericExplorerBadge(
                                text = if (entry.isDirectory) {
                                    stringResource(R.string.explorer_files_dir_badge)
                                } else {
                                    stringResource(R.string.explorer_files_file_badge)
                                },
                                containerColor = if (entry.isDirectory) {
                                    MaterialTheme.colorScheme.primaryContainer
                                } else {
                                    MaterialTheme.colorScheme.surfaceVariant
                                },
                                contentColor = if (entry.isDirectory) {
                                    MaterialTheme.colorScheme.onPrimaryContainer
                                } else {
                                    MaterialTheme.colorScheme.onSurfaceVariant
                                },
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
                            if (!entry.isDirectory) {
                                Text(
                                    text = formatExplorerFileSize(entry.sizeBytes),
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                            if (entry.modified.isNotBlank()) {
                                Text(
                                    text = entry.modified,
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        }
                        if (!entry.isSafeName) {
                            Text(
                                text = entry.unsafeReason ?: stringResource(R.string.explorer_files_unsafe_name),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.error,
                            )
                        }
                        if (!entry.isDirectory) {
                            OutlinedButton(
                                enabled = isInstalled && !isRunning && canConnect,
                                onClick = {
                                    if (entry.isSafeName) onDownloadFile(entry) else onUnsafeEntryClick(entry)
                                },
                            ) {
                                Text(text = stringResource(R.string.explorer_files_save_to_device))
                            }
                        }
                    }
                }
            }
        }
    }
}

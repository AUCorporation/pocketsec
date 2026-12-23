package com.aucorp.pocketsec.ui.screens.system

import android.content.ActivityNotFoundException
import android.content.ClipData
import android.content.Context
import android.content.Intent
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Delete
import androidx.compose.material.icons.outlined.Share
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.ListItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedCard
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.core.content.FileProvider
import com.aucorp.pocketsec.R
import com.aucorp.pocketsec.core.ExecutionMode
import com.aucorp.pocketsec.core.bootstrap.BootstrapState
import com.aucorp.pocketsec.core.device.DeviceProfile
import com.aucorp.pocketsec.core.execution.LogPreviewResult
import com.aucorp.pocketsec.core.execution.OutputArchiver
import com.aucorp.pocketsec.core.execution.SavedLogInfo
import com.aucorp.pocketsec.data.packages.StorageBreakdown
import com.aucorp.pocketsec.data.settings.AppSettings
import com.aucorp.pocketsec.data.settings.ThemeMode
import com.aucorp.pocketsec.ui.components.RootEnableConfirmDialog
import com.aucorp.pocketsec.ui.screens.store.bootstrapDownloadProgress
import com.aucorp.pocketsec.ui.screens.store.formatBootstrapStatus
import com.aucorp.pocketsec.ui.screens.store.isInProgress
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Settings, hardware capability profile, storage breakdown, Alpine runtime management,
 * and saved scan/terminal log archive with bounded preview and FileProvider sharing.
 */
@Composable
fun LogsAndSystemScreen(
    settings: AppSettings,
    deviceProfile: DeviceProfile,
    isRootfsReady: Boolean,
    bootstrapState: BootstrapState,
    storageBreakdown: StorageBreakdown,
    savedLogs: List<SavedLogInfo>,
    outputArchiver: OutputArchiver,
    snackbarHostState: SnackbarHostState,
    onThemeModeChanged: (ThemeMode) -> Unit,
    onAmoledChanged: (Boolean) -> Unit,
    onExecutionModeChanged: (ExecutionMode) -> Unit,
    onBootstrapAlpine: (forceReinstall: Boolean) -> Unit,
    onResetAlpine: () -> Unit,
    onDeleteLog: (String) -> Unit,
    onClearAllLogs: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    var showRootDialog by remember { mutableStateOf(false) }
    var showResetAlpineDialog by remember { mutableStateOf(false) }
    var showClearAllLogsDialog by remember { mutableStateOf(false) }
    var logToDelete by remember { mutableStateOf<SavedLogInfo?>(null) }
    var previewingLog by remember { mutableStateOf<SavedLogInfo?>(null) }
    var previewResult by remember { mutableStateOf<LogPreviewResult?>(null) }

    val dateFormatter = remember { SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.US) }

    fun shareLog(log: SavedLogInfo) {
        scope.launch {
            try {
                val file = withContext(Dispatchers.IO) {
                    outputArchiver.resolveShareableFile(log.fileName)
                }
                val uri = FileProvider.getUriForFile(
                    context,
                    "${context.packageName}.fileprovider",
                    file,
                )
                val mimeType = if (log.extension.equals("xml", ignoreCase = true)) {
                    "application/xml"
                } else {
                    "text/plain"
                }
                val sendIntent = Intent(Intent.ACTION_SEND).apply {
                    type = mimeType
                    putExtra(Intent.EXTRA_STREAM, uri)
                    clipData = ClipData.newRawUri(null, uri)
                    addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                }
                val chooser = Intent.createChooser(sendIntent, log.fileName).apply {
                    addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                }
                context.startActivity(chooser)
            } catch (ce: CancellationException) {
                throw ce
            } catch (e: ActivityNotFoundException) {
                snackbarHostState.showSnackbar(
                    context.getString(
                        R.string.system_log_share_error,
                        e.message ?: e::class.java.simpleName,
                    )
                )
            } catch (e: SecurityException) {
                snackbarHostState.showSnackbar(
                    context.getString(
                        R.string.system_log_share_error,
                        e.message ?: e::class.java.simpleName,
                    )
                )
            } catch (e: Exception) {
                snackbarHostState.showSnackbar(
                    context.getString(
                        R.string.system_log_share_error,
                        e.message ?: e::class.java.simpleName,
                    )
                )
            }
        }
    }

    if (showRootDialog) {
        RootEnableConfirmDialog(
            suDetected = deviceProfile.suBinaryPresent,
            onConfirm = {
                showRootDialog = false
                if (deviceProfile.suBinaryPresent) {
                    onExecutionModeChanged(ExecutionMode.ROOT)
                }
            },
            onDismiss = { showRootDialog = false },
        )
    }

    if (showResetAlpineDialog) {
        AlertDialog(
            onDismissRequest = { showResetAlpineDialog = false },
            title = { Text(text = stringResource(R.string.system_reset_dialog_title)) },
            text = { Text(text = stringResource(R.string.system_reset_dialog_body)) },
            confirmButton = {
                Button(
                    onClick = {
                        showResetAlpineDialog = false
                        onResetAlpine()
                    },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = MaterialTheme.colorScheme.error,
                        contentColor = MaterialTheme.colorScheme.onError,
                    ),
                ) {
                    Text(text = stringResource(R.string.system_reset_dialog_confirm))
                }
            },
            dismissButton = {
                TextButton(onClick = { showResetAlpineDialog = false }) {
                    Text(text = stringResource(R.string.action_cancel))
                }
            },
        )
    }

    if (showClearAllLogsDialog) {
        AlertDialog(
            onDismissRequest = { showClearAllLogsDialog = false },
            title = { Text(text = stringResource(R.string.system_logs_clear_title)) },
            text = {
                Text(
                    text = stringResource(R.string.system_logs_clear_body, savedLogs.size),
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        showClearAllLogsDialog = false
                        onClearAllLogs()
                    },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = MaterialTheme.colorScheme.error,
                        contentColor = MaterialTheme.colorScheme.onError,
                    ),
                ) {
                    Text(text = stringResource(R.string.system_logs_clear_all))
                }
            },
            dismissButton = {
                TextButton(onClick = { showClearAllLogsDialog = false }) {
                    Text(text = stringResource(R.string.action_cancel))
                }
            },
        )
    }

    val pendingDelete = logToDelete
    if (pendingDelete != null) {
        AlertDialog(
            onDismissRequest = { logToDelete = null },
            title = { Text(text = stringResource(R.string.system_logs_delete_title)) },
            text = {
                Text(
                    text = stringResource(R.string.system_logs_delete_body, pendingDelete.fileName),
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        logToDelete = null
                        onDeleteLog(pendingDelete.fileName)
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
                TextButton(onClick = { logToDelete = null }) {
                    Text(text = stringResource(R.string.action_cancel))
                }
            },
        )
    }

    val activePreviewLog = previewingLog
    val activePreview = previewResult
    if (activePreviewLog != null && activePreview != null) {
        AlertDialog(
            onDismissRequest = {
                previewingLog = null
                previewResult = null
            },
            title = { Text(text = activePreviewLog.fileName) },
            text = {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(max = 360.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    if (activePreview.truncated) {
                        Text(
                            text = stringResource(R.string.system_log_preview_truncated),
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.tertiary,
                        )
                    }
                    Surface(
                        modifier = Modifier
                            .fillMaxWidth()
                            .weight(1f, fill = false),
                        shape = MaterialTheme.shapes.small,
                        color = MaterialTheme.colorScheme.surfaceVariant,
                    ) {
                        Text(
                            text = activePreview.content,
                            style = MaterialTheme.typography.bodySmall.copy(
                                fontFamily = FontFamily.Monospace,
                            ),
                            modifier = Modifier
                                .fillMaxWidth()
                                .verticalScroll(rememberScrollState())
                                .horizontalScroll(rememberScrollState())
                                .padding(10.dp),
                        )
                    }
                }
            },
            confirmButton = {
                TextButton(
                    onClick = { shareLog(activePreviewLog) },
                ) {
                    Text(text = stringResource(R.string.action_share))
                }
            },
            dismissButton = {
                TextButton(
                    onClick = {
                        previewingLog = null
                        previewResult = null
                    },
                ) {
                    Text(text = stringResource(R.string.action_close))
                }
            },
        )
    }

    val totalRamGb = deviceProfile.totalRamBytes / (1024.0 * 1024.0 * 1024.0)
    val isBootstrapRunning = bootstrapState.isInProgress()

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        // Appearance
        item(key = "appearance") {
            SectionCard(title = stringResource(R.string.system_section_appearance)) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp, vertical = 12.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Text(
                        text = stringResource(R.string.system_theme_label),
                        style = MaterialTheme.typography.titleSmall,
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        FilterChip(
                            selected = settings.themeMode == ThemeMode.SYSTEM,
                            onClick = { onThemeModeChanged(ThemeMode.SYSTEM) },
                            label = { Text(stringResource(R.string.system_theme_system)) },
                        )
                        FilterChip(
                            selected = settings.themeMode == ThemeMode.LIGHT,
                            onClick = { onThemeModeChanged(ThemeMode.LIGHT) },
                            label = { Text(stringResource(R.string.system_theme_light)) },
                        )
                        FilterChip(
                            selected = settings.themeMode == ThemeMode.DARK,
                            onClick = { onThemeModeChanged(ThemeMode.DARK) },
                            label = { Text(stringResource(R.string.system_theme_dark)) },
                        )
                    }
                }
                HorizontalDivider()
                ListItem(
                    headlineContent = {
                        Text(text = stringResource(R.string.system_amoled_title))
                    },
                    supportingContent = {
                        Text(text = stringResource(R.string.system_amoled_subtitle))
                    },
                    trailingContent = {
                        Switch(
                            checked = settings.amoledPureBlack,
                            onCheckedChange = onAmoledChanged,
                        )
                    },
                )
            }
        }

        // Execution Engine
        item(key = "execution") {
            SectionCard(title = stringResource(R.string.system_section_execution)) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp, vertical = 12.dp),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    FilterChip(
                        selected = settings.executionMode == ExecutionMode.PROOT,
                        onClick = { onExecutionModeChanged(ExecutionMode.PROOT) },
                        label = { Text(stringResource(R.string.system_mode_proot)) },
                    )
                    FilterChip(
                        selected = settings.executionMode == ExecutionMode.ROOT,
                        enabled = deviceProfile.suBinaryPresent,
                        onClick = {
                            if (settings.executionMode != ExecutionMode.ROOT) {
                                showRootDialog = true
                            }
                        },
                        label = { Text(stringResource(R.string.system_mode_root)) },
                    )
                }
                HorizontalDivider()
                ListItem(
                    headlineContent = {
                        Text(text = stringResource(R.string.system_su_status_title))
                    },
                    supportingContent = {
                        Text(
                            text = if (deviceProfile.suBinaryPresent) {
                                stringResource(
                                    R.string.system_su_detected,
                                    deviceProfile.suBinaryPath.orEmpty(),
                                )
                            } else {
                                stringResource(R.string.system_su_not_detected)
                            }
                        )
                    },
                )
            }
        }

        // Device Hardware
        item(key = "hardware") {
            SectionCard(title = stringResource(R.string.system_section_hardware)) {
                ListItem(
                    headlineContent = {
                        Text(text = stringResource(R.string.system_abi_label))
                    },
                    supportingContent = {
                        Text(
                            text = deviceProfile.preferredAbi
                                ?: deviceProfile.supportedAbis.firstOrNull()
                                ?: stringResource(R.string.system_abi_unknown)
                        )
                    },
                )
                HorizontalDivider()
                ListItem(
                    headlineContent = {
                        Text(text = stringResource(R.string.system_ram_label))
                    },
                    supportingContent = {
                        Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            Text(text = formatRamGb(totalRamGb))
                            Text(
                                text = if (deviceProfile.isLowRamDevice) {
                                    stringResource(R.string.system_low_ram_note)
                                } else {
                                    stringResource(R.string.system_ram_standard)
                                },
                                style = MaterialTheme.typography.bodySmall,
                            )
                        }
                    },
                    trailingContent = {
                        if (deviceProfile.isLowRamDevice) {
                            Surface(
                                shape = MaterialTheme.shapes.small,
                                color = MaterialTheme.colorScheme.tertiaryContainer,
                                contentColor = MaterialTheme.colorScheme.onTertiaryContainer,
                            ) {
                                Text(
                                    text = stringResource(R.string.badge_low_ram),
                                    style = MaterialTheme.typography.labelSmall,
                                    modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
                                )
                            }
                        }
                    },
                )
            }
        }

        // Storage Breakdown
        item(key = "storage") {
            SectionCard(title = stringResource(R.string.system_section_storage)) {
                StorageRow(
                    label = stringResource(R.string.system_storage_rootfs),
                    bytes = storageBreakdown.alpineRootfsBytes,
                )
                HorizontalDivider()
                StorageRow(
                    label = stringResource(R.string.system_storage_modules),
                    bytes = storageBreakdown.installedModulesBytes,
                )
                HorizontalDivider()
                StorageRow(
                    label = stringResource(R.string.system_storage_wordlists),
                    bytes = storageBreakdown.wordlistsBytes,
                )
                HorizontalDivider()
                StorageRow(
                    label = stringResource(R.string.system_storage_logs),
                    bytes = storageBreakdown.savedLogsBytes,
                )
                if (storageBreakdown.perModuleBytes.isNotEmpty()) {
                    HorizontalDivider()
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 16.dp, vertical = 10.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp),
                    ) {
                        Text(
                            text = stringResource(R.string.system_storage_per_module),
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        for ((moduleId, bytes) in storageBreakdown.perModuleBytes) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                            ) {
                                Text(
                                    text = moduleId,
                                    style = MaterialTheme.typography.bodySmall.copy(
                                        fontFamily = FontFamily.Monospace,
                                    ),
                                )
                                Text(
                                    text = formatBytesHuman(context, bytes),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        }
                    }
                }
            }
        }

        // Alpine Runtime
        item(key = "alpine") {
            SectionCard(title = stringResource(R.string.alpine_card_title)) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Text(
                        text = formatBootstrapStatus(bootstrapState),
                        style = MaterialTheme.typography.bodyMedium,
                    )
                    if (isBootstrapRunning) {
                        val progress = bootstrapDownloadProgress(bootstrapState)
                        if (progress != null) {
                            LinearProgressIndicator(
                                progress = { progress },
                                modifier = Modifier.fillMaxWidth(),
                            )
                        } else {
                            LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                        }
                    } else {
                        Row(
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            if (isRootfsReady) {
                                OutlinedButton(onClick = { onBootstrapAlpine(true) }) {
                                    Text(text = stringResource(R.string.alpine_reinstall_button))
                                }
                                OutlinedButton(
                                    onClick = { showResetAlpineDialog = true },
                                    colors = ButtonDefaults.outlinedButtonColors(
                                        contentColor = MaterialTheme.colorScheme.error,
                                    ),
                                ) {
                                    Text(text = stringResource(R.string.system_reset_alpine_button))
                                }
                            } else {
                                Button(onClick = { onBootstrapAlpine(false) }) {
                                    Text(text = stringResource(R.string.alpine_install_button))
                                }
                            }
                        }
                    }
                }
            }
        }

        // Saved Logs Archive
        item(key = "logs") {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = stringResource(R.string.system_section_logs),
                        style = MaterialTheme.typography.titleSmall,
                        color = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.padding(horizontal = 4.dp),
                    )
                    if (savedLogs.isNotEmpty()) {
                        TextButton(onClick = { showClearAllLogsDialog = true }) {
                            Text(
                                text = stringResource(R.string.system_logs_clear_all),
                                color = MaterialTheme.colorScheme.error,
                            )
                        }
                    }
                }
                OutlinedCard(modifier = Modifier.fillMaxWidth()) {
                    if (savedLogs.isEmpty()) {
                        Text(
                            text = stringResource(R.string.system_logs_empty),
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.padding(16.dp),
                        )
                    } else {
                        Column(modifier = Modifier.fillMaxWidth()) {
                            savedLogs.forEachIndexed { index, log ->
                                val formattedDate = remember(log.lastModifiedMs) {
                                    dateFormatter.format(Date(log.lastModifiedMs))
                                }
                                ListItem(
                                    modifier = Modifier.clickable {
                                        scope.launch {
                                            try {
                                                val preview = withContext(Dispatchers.IO) {
                                                    outputArchiver.readArchivePreview(log.fileName)
                                                }
                                                previewingLog = log
                                                previewResult = preview
                                            } catch (ce: CancellationException) {
                                                throw ce
                                            } catch (e: Exception) {
                                                snackbarHostState.showSnackbar(
                                                    context.getString(
                                                        R.string.system_log_preview_error,
                                                        e.message ?: e::class.java.simpleName,
                                                    )
                                                )
                                            }
                                        }
                                    },
                                    headlineContent = {
                                        Text(text = log.toolName)
                                    },
                                    supportingContent = {
                                        Text(
                                            text = "$formattedDate · ${formatBytesHuman(context, log.sizeBytes)} · ${log.extension.uppercase(Locale.US)}",
                                            style = MaterialTheme.typography.bodySmall,
                                        )
                                    },
                                    trailingContent = {
                                        Row {
                                            IconButton(onClick = { shareLog(log) }) {
                                                Icon(
                                                    imageVector = Icons.Outlined.Share,
                                                    contentDescription = stringResource(R.string.action_share),
                                                )
                                            }
                                            IconButton(onClick = { logToDelete = log }) {
                                                Icon(
                                                    imageVector = Icons.Outlined.Delete,
                                                    contentDescription = stringResource(R.string.action_delete),
                                                )
                                            }
                                        }
                                    },
                                )
                                if (index < savedLogs.lastIndex) {
                                    HorizontalDivider()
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
private fun StorageRow(
    label: String,
    bytes: Long,
) {
    val context = LocalContext.current
    ListItem(
        headlineContent = { Text(text = label) },
        trailingContent = {
            Text(
                text = formatBytesHuman(context, bytes),
                style = MaterialTheme.typography.labelLarge,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        },
    )
}

@Composable
private fun SectionCard(
    title: String,
    content: @Composable () -> Unit,
) {
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text(
            text = title,
            style = MaterialTheme.typography.titleSmall,
            color = MaterialTheme.colorScheme.primary,
            modifier = Modifier.padding(horizontal = 4.dp),
        )
        OutlinedCard(modifier = Modifier.fillMaxWidth()) {
            content()
        }
    }
}

private fun formatBytesHuman(context: Context, bytes: Long): String {
    val mb = bytes / (1024.0 * 1024.0)
    return if (mb >= 1.0) {
        String.format(Locale.US, context.getString(R.string.format_size_mb), mb)
    } else {
        val kb = bytes / 1024.0
        String.format(Locale.US, context.getString(R.string.format_size_kb), kb)
    }
}

@Composable
private fun formatRamGb(gb: Double): String {
    return String.format(Locale.US, stringResource(R.string.format_ram_gb), gb)
}

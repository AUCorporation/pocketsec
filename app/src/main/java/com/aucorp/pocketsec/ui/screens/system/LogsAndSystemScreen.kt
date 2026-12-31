package com.aucorp.pocketsec.ui.screens.system

import android.content.ActivityNotFoundException
import android.content.ClipData
import android.content.Intent
import android.content.res.Resources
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
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Delete
import androidx.compose.material.icons.outlined.Refresh
import androidx.compose.material.icons.outlined.Share
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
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
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalResources
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.core.content.FileProvider
import com.aucorp.pocketsec.BuildConfig
import com.aucorp.pocketsec.R
import com.aucorp.pocketsec.core.ExecutionMode
import com.aucorp.pocketsec.core.bootstrap.BootstrapState
import com.aucorp.pocketsec.core.device.DeviceProfile
import com.aucorp.pocketsec.core.execution.LogPreviewResult
import com.aucorp.pocketsec.core.execution.OutputArchiver
import com.aucorp.pocketsec.core.execution.SavedLogInfo
import com.aucorp.pocketsec.data.CatalogConstants
import com.aucorp.pocketsec.data.CatalogRepository
import com.aucorp.pocketsec.data.packages.RuntimeMaintenanceProgress
import com.aucorp.pocketsec.data.packages.StorageBreakdown
import com.aucorp.pocketsec.data.settings.AppSettings
import com.aucorp.pocketsec.data.settings.ThemeMode
import com.aucorp.pocketsec.domain.model.ToolManifest
import com.aucorp.pocketsec.ui.components.RootEnableConfirmDialog
import com.aucorp.pocketsec.ui.markdown.LightweightMarkdownParser
import com.aucorp.pocketsec.ui.markdown.LightweightMarkdownView
import com.aucorp.pocketsec.ui.markdown.MarkdownBlock
import com.aucorp.pocketsec.ui.screens.store.bootstrapDownloadProgress
import com.aucorp.pocketsec.ui.screens.store.formatBootstrapStatus
import com.aucorp.pocketsec.ui.screens.store.isInProgress
import com.aucorp.pocketsec.ui.screens.terminal.TerminalAutoScrollPolicy
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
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
    catalogRepository: CatalogRepository,
    snackbarHostState: SnackbarHostState,
    onThemeModeChanged: (ThemeMode) -> Unit,
    onAmoledChanged: (Boolean) -> Unit,
    onExecutionModeChanged: (ExecutionMode) -> Unit,
    onBootstrapAlpine: (forceReinstall: Boolean, reinstallInstalledModules: Boolean) -> Unit,
    onResetAlpine: () -> Unit,
    onDeleteLog: (String) -> Unit,
    onClearAllLogs: () -> Unit,
    runtimeMaintenanceProgress: RuntimeMaintenanceProgress = RuntimeMaintenanceProgress.Idle,
    modifier: Modifier = Modifier,
    listState: LazyListState = rememberLazyListState(),
    isRefreshingLogsAndStorage: Boolean = false,
    onRefreshLogsAndStorage: () -> Unit = {},
) {
    val context = LocalContext.current
    val resources = LocalResources.current
    val scope = rememberCoroutineScope()

    var showRootDialog by remember { mutableStateOf(false) }
    var showResetAlpineDialog by remember { mutableStateOf(false) }
    var showClearAllLogsDialog by remember { mutableStateOf(false) }
    var showLicensesDialog by rememberSaveable { mutableStateOf(false) }
    var reinstallInstalledModules by rememberSaveable { mutableStateOf(false) }
    var logToDelete by remember { mutableStateOf<SavedLogInfo?>(null) }
    var previewingLog by remember { mutableStateOf<SavedLogInfo?>(null) }
    var previewResult by remember { mutableStateOf<LogPreviewResult?>(null) }

    val formattedLogDates = remember(savedLogs) {
        val formatter = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm", Locale.US)
        val zoneId = ZoneId.systemDefault()
        savedLogs.associate { log ->
            log.fileName to Instant.ofEpochMilli(log.lastModifiedMs).atZone(zoneId).format(formatter)
        }
    }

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
                    resources.getString(
                        R.string.system_log_share_error,
                        e.message ?: e::class.java.simpleName,
                    )
                )
            } catch (e: SecurityException) {
                snackbarHostState.showSnackbar(
                    resources.getString(
                        R.string.system_log_share_error,
                        e.message ?: e::class.java.simpleName,
                    )
                )
            } catch (e: Exception) {
                snackbarHostState.showSnackbar(
                    resources.getString(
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
                        val previewLines = activePreview.lines
                        if (previewLines.isEmpty()) {
                            Text(
                                text = activePreview.content,
                                style = MaterialTheme.typography.bodySmall.copy(
                                    fontFamily = FontFamily.Monospace,
                                ),
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(10.dp),
                            )
                        } else {
                            LazyColumn(
                                modifier = Modifier.fillMaxWidth(),
                                contentPadding = PaddingValues(10.dp),
                                verticalArrangement = Arrangement.spacedBy(2.dp),
                            ) {
                                itemsIndexed(
                                    items = previewLines,
                                    key = { idx, _ -> TerminalAutoScrollPolicy.savedLogPreviewLineKey(idx) },
                                    contentType = { _, _ -> "log_preview_line" },
                                ) { _, line ->
                                    Text(
                                        text = line.ifEmpty { " " },
                                        style = MaterialTheme.typography.bodySmall.copy(
                                            fontFamily = FontFamily.Monospace,
                                        ),
                                        modifier = Modifier.fillMaxWidth(),
                                    )
                                }
                            }
                        }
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

    if (showLicensesDialog) {
        OpenSourceLicensesDialog(
            catalogRepository = catalogRepository,
            onDismiss = { showLicensesDialog = false },
        )
    }

    val totalRamGb = deviceProfile.totalRamBytes / (1024.0 * 1024.0 * 1024.0)
    val isBootstrapRunning = bootstrapState.isInProgress()
    val isMaintenanceRunning = runtimeMaintenanceProgress !is RuntimeMaintenanceProgress.Idle
    val isRuntimeBusy = isBootstrapRunning || isMaintenanceRunning

    val sortedModuleBytes = remember(storageBreakdown.perModuleBytes) {
        storageBreakdown.perModuleBytes.entries.sortedByDescending { it.value }
    }

    LazyColumn(
        state = listState,
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        // Appearance
        item(key = "appearance", contentType = "system_appearance") {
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
                    supportingContent = {
                        Text(text = stringResource(R.string.system_amoled_subtitle))
                    },
                    trailingContent = {
                        Switch(
                            checked = settings.amoledPureBlack,
                            onCheckedChange = onAmoledChanged,
                        )
                    },
                ) {
                    Text(text = stringResource(R.string.system_amoled_title))
                }
            }
        }

        // Execution Engine
        item(key = "execution", contentType = "system_execution") {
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
                ) {
                    Text(text = stringResource(R.string.system_su_status_title))
                }
            }
        }

        // Device Hardware
        item(key = "hardware", contentType = "system_hardware") {
            SectionCard(title = stringResource(R.string.system_section_hardware)) {
                ListItem(
                    supportingContent = {
                        Text(
                            text = deviceProfile.preferredAbi
                                ?: deviceProfile.supportedAbis.firstOrNull()
                                ?: stringResource(R.string.system_abi_unknown)
                        )
                    },
                ) {
                    Text(text = stringResource(R.string.system_abi_label))
                }
                HorizontalDivider()
                ListItem(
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
                ) {
                    Text(text = stringResource(R.string.system_ram_label))
                }
            }
        }

        // Storage Breakdown
        item(key = "storage", contentType = "system_storage") {
            SectionCard(
                title = stringResource(R.string.system_section_storage),
                headerAction = {
                    IconButton(
                        enabled = !isRefreshingLogsAndStorage,
                        onClick = onRefreshLogsAndStorage,
                    ) {
                        Icon(
                            imageVector = Icons.Outlined.Refresh,
                            contentDescription = stringResource(R.string.action_refresh),
                        )
                    }
                },
            ) {
                if (isRefreshingLogsAndStorage) {
                    LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                }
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
                if (sortedModuleBytes.isNotEmpty()) {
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
                        for ((moduleId, bytes) in sortedModuleBytes) {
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
                                    text = formatBytesHuman(resources, bytes),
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
        item(key = "alpine", contentType = "system_alpine") {
            SectionCard(title = stringResource(R.string.alpine_card_title)) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    val statusText = when (val maintenance = runtimeMaintenanceProgress) {
                        RuntimeMaintenanceProgress.ReinstallingRuntime ->
                            stringResource(R.string.alpine_status_reinstalling)
                        is RuntimeMaintenanceProgress.ReinstallingModules ->
                            stringResource(
                                R.string.alpine_status_reinstalling_modules,
                                maintenance.currentIndex,
                                maintenance.totalCount,
                                maintenance.currentModuleName,
                            )
                        RuntimeMaintenanceProgress.ResettingRuntime ->
                            stringResource(R.string.alpine_status_resetting)
                        RuntimeMaintenanceProgress.Idle ->
                            formatBootstrapStatus(bootstrapState)
                    }
                    Text(
                        text = statusText,
                        style = MaterialTheme.typography.bodyMedium,
                    )
                    if (runtimeMaintenanceProgress is RuntimeMaintenanceProgress.ReinstallingRuntime &&
                        isBootstrapRunning
                    ) {
                        Text(
                            text = formatBootstrapStatus(bootstrapState),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    if (isRuntimeBusy) {
                        val determinateProgress = when (val maintenance = runtimeMaintenanceProgress) {
                            is RuntimeMaintenanceProgress.ReinstallingModules ->
                                (maintenance.currentIndex.toFloat() / maintenance.totalCount.coerceAtLeast(1).toFloat())
                                    .coerceIn(0f, 1f)
                            RuntimeMaintenanceProgress.ResettingRuntime -> null
                            RuntimeMaintenanceProgress.ReinstallingRuntime,
                            RuntimeMaintenanceProgress.Idle -> bootstrapDownloadProgress(bootstrapState)
                        }
                        if (determinateProgress != null) {
                            LinearProgressIndicator(
                                progress = { determinateProgress },
                                modifier = Modifier.fillMaxWidth(),
                            )
                        } else {
                            LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                        }
                    }
                    if (isRootfsReady || isRuntimeBusy) {
                        HorizontalDivider()
                        ListItem(
                            supportingContent = {
                                Text(text = stringResource(R.string.alpine_reinstall_modules_subtitle))
                            },
                            trailingContent = {
                                Switch(
                                    checked = reinstallInstalledModules,
                                    onCheckedChange = { reinstallInstalledModules = it },
                                    enabled = !isRuntimeBusy,
                                )
                            },
                        ) {
                            Text(text = stringResource(R.string.alpine_reinstall_modules_title))
                        }
                    }
                    Row(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        if (isRootfsReady || isRuntimeBusy) {
                            OutlinedButton(
                                onClick = { onBootstrapAlpine(true, reinstallInstalledModules) },
                                enabled = !isRuntimeBusy,
                            ) {
                                Text(text = stringResource(R.string.alpine_reinstall_button))
                            }
                            OutlinedButton(
                                onClick = { showResetAlpineDialog = true },
                                enabled = !isRuntimeBusy,
                                colors = ButtonDefaults.outlinedButtonColors(
                                    contentColor = MaterialTheme.colorScheme.error,
                                ),
                            ) {
                                Text(text = stringResource(R.string.system_reset_alpine_button))
                            }
                        } else {
                            Button(
                                onClick = { onBootstrapAlpine(false, false) },
                                enabled = !isRuntimeBusy,
                            ) {
                                Text(text = stringResource(R.string.alpine_install_button))
                            }
                        }
                    }
                }
            }
        }

        // Saved Logs Archive (direct LazyListScope virtualization)
        item(key = "logs_header", contentType = "logs_header") {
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
        }
        if (savedLogs.isEmpty()) {
            item(key = "logs_empty", contentType = "logs_empty") {
                OutlinedCard(modifier = Modifier.fillMaxWidth()) {
                    Text(
                        text = stringResource(R.string.system_logs_empty),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(16.dp),
                    )
                }
            }
        } else {
            itemsIndexed(
                items = savedLogs,
                key = { idx, log -> "saved_log_${idx}_${log.fileName}" },
                contentType = { _, _ -> "saved_log_row" },
            ) { _, log ->
                val formattedDate = formattedLogDates[log.fileName].orEmpty()
                OutlinedCard(modifier = Modifier.fillMaxWidth()) {
                    ListItem(
                        modifier = Modifier.clickable {
                            scope.launch {
                                try {
                                    val preview = outputArchiver.readArchivePreviewAsync(log.fileName)
                                    previewingLog = log
                                    previewResult = preview
                                } catch (ce: CancellationException) {
                                    throw ce
                                } catch (e: Exception) {
                                    snackbarHostState.showSnackbar(
                                        resources.getString(
                                            R.string.system_log_preview_error,
                                            e.message ?: e::class.java.simpleName,
                                        )
                                    )
                                }
                            }
                        },
                        supportingContent = {
                            Text(
                                text = "$formattedDate · ${formatBytesHuman(resources, log.sizeBytes)} · ${log.extension.uppercase(Locale.US)}",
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
                    ) {
                        Text(text = log.toolName)
                    }
                }
            }
        }

        // Responsible & Authorized Use
        item(key = "responsible_use", contentType = "system_responsible_use") {
            SectionCard(title = stringResource(R.string.system_section_responsible_use)) {
                Text(
                    text = stringResource(R.string.system_responsible_use_body),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(16.dp),
                )
            }
        }

        // About & Open Source Licenses
        item(key = "about_licenses", contentType = "system_about_licenses") {
            SectionCard(title = stringResource(R.string.system_section_about_licenses)) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                            Text(
                                text = stringResource(R.string.app_name),
                                style = MaterialTheme.typography.titleMedium,
                            )
                            Text(
                                text = stringResource(
                                    R.string.system_about_version,
                                    BuildConfig.VERSION_NAME,
                                ),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        Surface(
                            shape = MaterialTheme.shapes.small,
                            color = MaterialTheme.colorScheme.secondaryContainer,
                        ) {
                            Text(
                                text = stringResource(R.string.system_about_license),
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSecondaryContainer,
                                modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
                            )
                        }
                    }
                    Text(
                        text = stringResource(R.string.system_about_disclaimer),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    OutlinedButton(
                        onClick = { showLicensesDialog = true },
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(text = stringResource(R.string.system_about_view_licenses))
                    }
                }
            }
        }
    }
}

private data class LicensesPayload(
    val markdownBlocks: List<MarkdownBlock>,
    val manifests: List<ToolManifest>,
)

@Composable
private fun OpenSourceLicensesDialog(
    catalogRepository: CatalogRepository,
    onDismiss: () -> Unit,
) {
    var payload by remember { mutableStateOf<LicensesPayload?>(null) }
    var loadError by remember { mutableStateOf<String?>(null) }
    var selectedLicenseFile by rememberSaveable { mutableStateOf<String?>(null) }

    val activeLicenseFile = selectedLicenseFile
    if (activeLicenseFile != null) {
        FullLicenseTextDialog(
            catalogRepository = catalogRepository,
            fileName = activeLicenseFile,
            onDismiss = { selectedLicenseFile = null },
        )
    }

    LaunchedEffect(catalogRepository) {
        try {
            val rawMarkdown = catalogRepository.loadThirdPartyLicensesAsync()
            val blocks = withContext(Dispatchers.Default) {
                LightweightMarkdownParser.parse(rawMarkdown)
            }
            val manifests = catalogRepository.loadAllManifestsAsync()
            payload = LicensesPayload(markdownBlocks = blocks, manifests = manifests)
            loadError = null
        } catch (ce: CancellationException) {
            throw ce
        } catch (e: Exception) {
            loadError = e.message ?: e::class.java.simpleName
        }
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(text = stringResource(R.string.licenses_dialog_title)) },
        text = {
            val currentError = loadError
            val currentPayload = payload
            when {
                currentError != null -> {
                    Text(
                        text = stringResource(R.string.licenses_load_error, currentError),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.error,
                    )
                }

                currentPayload == null -> {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(vertical = 16.dp),
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        CircularProgressIndicator()
                        Text(
                            text = stringResource(R.string.licenses_loading),
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }

                else -> {
                    LazyColumn(
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(max = 520.dp),
                        verticalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        item(key = "bundled_header", contentType = "licenses_header") {
                            Text(
                                text = stringResource(R.string.licenses_section_bundled),
                                style = MaterialTheme.typography.titleSmall,
                                color = MaterialTheme.colorScheme.primary,
                            )
                        }
                        itemsIndexed(
                            items = currentPayload.markdownBlocks,
                            key = { index, _ -> "md_$index" },
                            contentType = { _, _ -> "licenses_markdown" },
                        ) { _, block ->
                            LightweightMarkdownView(blocks = listOf(block))
                        }
                        item(key = "full_license_texts", contentType = "licenses_full_texts") {
                            Column(
                                modifier = Modifier.fillMaxWidth(),
                                verticalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                Text(
                                    text = stringResource(R.string.licenses_full_texts_title),
                                    style = MaterialTheme.typography.titleSmall,
                                    color = MaterialTheme.colorScheme.primary,
                                )
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .horizontalScroll(rememberScrollState()),
                                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                                ) {
                                    for (fileName in CatalogConstants.BUNDLED_LICENSE_FILES) {
                                        OutlinedButton(
                                            onClick = { selectedLicenseFile = fileName },
                                        ) {
                                            Text(text = fileName.removeSuffix(".txt"))
                                        }
                                    }
                                }
                            }
                        }
                        item(key = "runtime_divider", contentType = "licenses_divider") {
                            HorizontalDivider(modifier = Modifier.padding(vertical = 4.dp))
                        }
                        item(key = "runtime_header", contentType = "licenses_header") {
                            Text(
                                text = stringResource(R.string.licenses_section_runtime),
                                style = MaterialTheme.typography.titleSmall,
                                color = MaterialTheme.colorScheme.primary,
                            )
                        }
                        if (currentPayload.manifests.isEmpty()) {
                            item(key = "runtime_empty", contentType = "licenses_empty") {
                                Text(
                                    text = stringResource(R.string.licenses_runtime_empty),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        } else {
                            items(
                                items = currentPayload.manifests,
                                key = { it.id },
                                contentType = { "licenses_manifest_card" },
                            ) { manifest ->
                                OutlinedCard(modifier = Modifier.fillMaxWidth()) {
                                    Column(
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .padding(12.dp),
                                        verticalArrangement = Arrangement.spacedBy(4.dp),
                                    ) {
                                        Row(
                                            modifier = Modifier.fillMaxWidth(),
                                            horizontalArrangement = Arrangement.SpaceBetween,
                                            verticalAlignment = Alignment.CenterVertically,
                                        ) {
                                            Text(
                                                text = manifest.name,
                                                style = MaterialTheme.typography.titleSmall,
                                                modifier = Modifier
                                                    .weight(1f)
                                                    .padding(end = 8.dp),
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
                                    }
                                }
                            }
                        }
                    }
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) {
                Text(text = stringResource(R.string.action_close))
            }
        },
    )
}

@Composable
private fun FullLicenseTextDialog(
    catalogRepository: CatalogRepository,
    fileName: String,
    onDismiss: () -> Unit,
) {
    var lines by remember(fileName) { mutableStateOf<List<String>?>(null) }
    var loadError by remember(fileName) { mutableStateOf<String?>(null) }

    LaunchedEffect(catalogRepository, fileName) {
        try {
            val rawText = catalogRepository.loadBundledLicenseTextAsync(fileName)
            val loadedLines = withContext(Dispatchers.Default) {
                rawText
                    .replace("\r\n", "\n")
                    .replace("\r", "\n")
                    .split('\n')
            }
            lines = loadedLines
            loadError = null
        } catch (ce: CancellationException) {
            throw ce
        } catch (e: Exception) {
            loadError = e.message ?: e::class.java.simpleName
        }
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(text = fileName.removeSuffix(".txt")) },
        text = {
            val currentError = loadError
            val currentLines = lines
            when {
                currentError != null -> {
                    Text(
                        text = stringResource(R.string.licenses_load_error, currentError),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.error,
                    )
                }

                currentLines == null -> {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(vertical = 16.dp),
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        CircularProgressIndicator()
                        Text(
                            text = stringResource(R.string.licenses_loading),
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }

                else -> {
                    LazyColumn(
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(max = 460.dp),
                    ) {
                        itemsIndexed(
                            items = currentLines,
                            key = { index, _ -> index },
                            contentType = { _, _ -> "license_text_line" },
                        ) { _, line ->
                            Text(
                                text = line.ifEmpty { " " },
                                style = MaterialTheme.typography.bodySmall.copy(
                                    fontFamily = FontFamily.Monospace,
                                ),
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) {
                Text(text = stringResource(R.string.action_close))
            }
        },
    )
}

@Composable
private fun StorageRow(
    label: String,
    bytes: Long,
) {
    val resources = LocalResources.current
    ListItem(
        trailingContent = {
            Text(
                text = formatBytesHuman(resources, bytes),
                style = MaterialTheme.typography.labelLarge,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        },
    ) {
        Text(text = label)
    }
}

@Composable
private fun SectionCard(
    title: String,
    headerAction: (@Composable () -> Unit)? = null,
    content: @Composable () -> Unit,
) {
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = title,
                style = MaterialTheme.typography.titleSmall,
                color = MaterialTheme.colorScheme.primary,
                modifier = Modifier.padding(horizontal = 4.dp),
            )
            headerAction?.invoke()
        }
        OutlinedCard(modifier = Modifier.fillMaxWidth()) {
            content()
        }
    }
}

private fun formatBytesHuman(resources: Resources, bytes: Long): String {
    val mb = bytes / (1024.0 * 1024.0)
    return if (mb >= 1.0) {
        String.format(Locale.US, resources.getString(R.string.format_size_mb), mb)
    } else {
        val kb = bytes / 1024.0
        String.format(Locale.US, resources.getString(R.string.format_size_kb), kb)
    }
}

@Composable
private fun formatRamGb(gb: Double): String {
    return String.format(Locale.US, stringResource(R.string.format_ram_gb), gb)
}

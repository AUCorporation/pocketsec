package com.aucorp.pocketsec.ui.screens.system

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.ListItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedCard
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.aucorp.pocketsec.R
import com.aucorp.pocketsec.core.ExecutionMode
import com.aucorp.pocketsec.core.bootstrap.BootstrapState
import com.aucorp.pocketsec.core.device.DeviceProfile
import com.aucorp.pocketsec.data.settings.AppSettings
import com.aucorp.pocketsec.data.settings.ThemeMode
import com.aucorp.pocketsec.ui.components.RootEnableConfirmDialog
import com.aucorp.pocketsec.ui.screens.store.bootstrapDownloadProgress
import com.aucorp.pocketsec.ui.screens.store.formatBootstrapStatus
import com.aucorp.pocketsec.ui.screens.store.isInProgress

/**
 * Settings, hardware capability profile, Alpine runtime control, and saved log summary.
 */
@Composable
fun LogsAndSystemScreen(
    settings: AppSettings,
    deviceProfile: DeviceProfile,
    isRootfsReady: Boolean,
    bootstrapState: BootstrapState,
    savedLogsCount: Int,
    onThemeModeChanged: (ThemeMode) -> Unit,
    onAmoledChanged: (Boolean) -> Unit,
    onExecutionModeChanged: (ExecutionMode) -> Unit,
    onBootstrapAlpine: (forceReinstall: Boolean) -> Unit,
    modifier: Modifier = Modifier,
) {
    var showRootDialog by remember { mutableStateOf(false) }

    if (showRootDialog) {
        RootEnableConfirmDialog(
            suDetected = deviceProfile.suBinaryPresent,
            onConfirm = {
                showRootDialog = false
                onExecutionModeChanged(ExecutionMode.ROOT)
            },
            onDismiss = { showRootDialog = false },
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
                            Text(text = stringResource(R.string.format_ram_gb, totalRamGb))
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

        // Saved Logs
        item(key = "logs") {
            SectionCard(title = stringResource(R.string.system_section_logs)) {
                ListItem(
                    headlineContent = {
                        Text(text = stringResource(R.string.system_logs_count, savedLogsCount))
                    },
                    supportingContent = {
                        Text(text = stringResource(R.string.system_logs_phase4_note))
                    },
                )
            }
        }
    }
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

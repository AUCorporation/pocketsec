package com.aucorp.pocketsec.ui.screens.store

import androidx.compose.foundation.ScrollState
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Close
import androidx.compose.material.icons.outlined.Delete
import androidx.compose.material.icons.outlined.Info
import androidx.compose.material.icons.outlined.Search
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedCard
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.aucorp.pocketsec.R
import com.aucorp.pocketsec.core.bootstrap.BootstrapState
import com.aucorp.pocketsec.domain.ModuleBusyOperation
import com.aucorp.pocketsec.domain.ModuleCategory
import com.aucorp.pocketsec.domain.ModuleInstallProgress
import com.aucorp.pocketsec.domain.model.ModuleType
import com.aucorp.pocketsec.ui.components.BusyModuleProgressSlot
import com.aucorp.pocketsec.ui.components.EmptyInstallProgressFlow
import com.aucorp.pocketsec.ui.components.HighImpactBadge
import com.aucorp.pocketsec.ui.components.InteractiveBadge
import com.aucorp.pocketsec.ui.components.RootBadge
import kotlinx.coroutines.flow.StateFlow

/**
 * Modular Store screen for bootstrapping Alpine and installing/removing tool modules.
 */
@Composable
fun StoreScreen(
    items: List<StoreModuleItem>,
    selectedCategory: ModuleCategory?,
    searchQuery: String,
    isRootfsReady: Boolean,
    bootstrapState: BootstrapState,
    busyModuleOperations: Map<String, ModuleBusyOperation>,
    rootModeEnabled: Boolean,
    onSelectCategory: (ModuleCategory?) -> Unit,
    onSearchQueryChange: (String) -> Unit,
    onInstallAlpine: () -> Unit,
    onInstallModule: (String) -> Unit,
    onUninstallModule: (String) -> Unit,
    onOpenTool: (String) -> Unit,
    modifier: Modifier = Modifier,
    listState: LazyListState = rememberLazyListState(),
    categoryScrollState: ScrollState = rememberScrollState(),
    preFilteredItems: List<StoreModuleItem>? = null,
    installProgressFlow: StateFlow<Map<String, ModuleInstallProgress>> = EmptyInstallProgressFlow,
) {
    val filteredItems = remember(items, selectedCategory, searchQuery, preFilteredItems) {
        preFilteredItems ?: StoreFilter.filter(
            items = items,
            selectedCategory = selectedCategory,
            installedOnly = false,
            query = searchQuery,
        )
    }
    val isBootstrapRunning = bootstrapState.isInProgress()

    LazyColumn(
        state = listState,
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        if (!isRootfsReady) {
            item(key = "alpine_banner", contentType = "store_alpine_banner") {
                AlpineSetupCard(
                    bootstrapState = bootstrapState,
                    isRunning = isBootstrapRunning,
                    onInstallAlpine = onInstallAlpine,
                )
            }
        }

        item(key = "search_bar", contentType = "store_search_bar") {
            OutlinedTextField(
                value = searchQuery,
                onValueChange = onSearchQueryChange,
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
                placeholder = { Text(stringResource(R.string.store_search_hint)) },
                leadingIcon = {
                    Icon(
                        imageVector = Icons.Outlined.Search,
                        contentDescription = stringResource(R.string.action_search),
                    )
                },
                trailingIcon = {
                    if (searchQuery.isNotEmpty()) {
                        IconButton(onClick = { onSearchQueryChange("") }) {
                            Icon(
                                imageVector = Icons.Outlined.Close,
                                contentDescription = stringResource(R.string.action_clear),
                            )
                        }
                    }
                },
            )
        }

        item(key = "category_chips", contentType = "store_category_chips") {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(categoryScrollState),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                FilterChip(
                    selected = selectedCategory == null,
                    onClick = { onSelectCategory(null) },
                    label = { Text(stringResource(R.string.store_category_all)) },
                )
                for (category in ModuleCategory.entries) {
                    FilterChip(
                        selected = selectedCategory == category,
                        onClick = { onSelectCategory(category) },
                        label = { Text(category.displayName) },
                    )
                }
            }
        }

        if (filteredItems.isEmpty()) {
            item(key = "empty_state", contentType = "store_empty_state") {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(vertical = 32.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Icon(
                        imageVector = Icons.Outlined.Info,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Text(
                        text = stringResource(R.string.store_empty_title),
                        style = MaterialTheme.typography.titleMedium,
                    )
                    Text(
                        text = stringResource(R.string.store_empty_body),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        } else {
            items(
                items = filteredItems,
                key = { it.entry.id },
                contentType = { "store_module_card" },
            ) { item ->
                val busyOperation = busyModuleOperations[item.entry.id]
                StoreModuleCard(
                    item = item,
                    busyOperation = busyOperation,
                    isRootfsReady = isRootfsReady,
                    rootModeEnabled = rootModeEnabled,
                    installProgressFlow = installProgressFlow,
                    onInstall = { onInstallModule(item.entry.id) },
                    onUninstall = { onUninstallModule(item.entry.id) },
                    onOpen = { onOpenTool(item.entry.id) },
                )
            }
        }
    }
}

@Composable
private fun AlpineSetupCard(
    bootstrapState: BootstrapState,
    isRunning: Boolean,
    onInstallAlpine: () -> Unit,
) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(
            containerColor = MaterialTheme.colorScheme.primaryContainer,
            contentColor = MaterialTheme.colorScheme.onPrimaryContainer,
        ),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Text(
                text = stringResource(R.string.alpine_card_title),
                style = MaterialTheme.typography.titleMedium,
            )
            Text(
                text = stringResource(R.string.alpine_card_body),
                style = MaterialTheme.typography.bodyMedium,
            )
            Text(
                text = formatBootstrapStatus(bootstrapState),
                style = MaterialTheme.typography.labelMedium,
            )
            if (isRunning) {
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
                Spacer(modifier = Modifier.height(4.dp))
                Button(onClick = onInstallAlpine) {
                    Text(text = stringResource(R.string.alpine_install_button))
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun StoreModuleCard(
    item: StoreModuleItem,
    busyOperation: ModuleBusyOperation?,
    isRootfsReady: Boolean,
    rootModeEnabled: Boolean,
    installProgressFlow: StateFlow<Map<String, ModuleInstallProgress>>,
    onInstall: () -> Unit,
    onUninstall: () -> Unit,
    onOpen: () -> Unit,
) {
    val isBusy = busyOperation != null
    OutlinedCard(
        modifier = Modifier.fillMaxWidth(),
    ) {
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
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = item.entry.name,
                        style = MaterialTheme.typography.titleMedium,
                    )
                    Text(
                        text = item.entry.category.displayName,
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                Text(
                    text = stringResource(R.string.format_size_mb, item.entry.estimatedSizeMb),
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }

            if (!item.entry.description.isNullOrBlank()) {
                Text(
                    text = item.entry.description,
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }

            val isResource = item.entry.moduleType == ModuleType.RESOURCE
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                if (isResource) {
                    Surface(
                        shape = MaterialTheme.shapes.extraSmall,
                        color = MaterialTheme.colorScheme.secondaryContainer,
                        contentColor = MaterialTheme.colorScheme.onSecondaryContainer,
                    ) {
                        Text(
                            text = if (item.entry.category == ModuleCategory.WORDLIST) {
                                stringResource(R.string.badge_wordlist_pack)
                            } else {
                                stringResource(R.string.badge_resource_pack)
                            },
                            style = MaterialTheme.typography.labelSmall,
                            modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
                        )
                    }
                }
                if (item.entry.requiresRootAny) {
                    RootBadge(rootEnabled = rootModeEnabled)
                }
                if (item.isInteractiveCapable) {
                    InteractiveBadge()
                }
                if (item.hasHighImpactFlag) {
                    HighImpactBadge()
                }
                if (item.isInstalled) {
                    Text(
                        text = stringResource(R.string.store_installed),
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.primary,
                    )
                }
            }

            if (busyOperation != null) {
                BusyModuleProgressSlot(
                    moduleId = item.entry.id,
                    busyOperation = busyOperation,
                    installProgressFlow = installProgressFlow,
                )
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                if (item.isInstalled) {
                    FilledTonalButton(
                        onClick = onOpen,
                        enabled = StoreCardActionPolicy.canOpen(item.isInstalled, isBusy),
                    ) {
                        Text(
                            text = if (isResource) {
                                stringResource(R.string.action_view)
                            } else {
                                stringResource(R.string.action_open)
                            }
                        )
                    }
                    OutlinedButton(
                        onClick = onUninstall,
                        enabled = StoreCardActionPolicy.canUninstall(item.isInstalled, isBusy),
                    ) {
                        Icon(
                            imageVector = Icons.Outlined.Delete,
                            contentDescription = null,
                            modifier = Modifier.size(16.dp),
                        )
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(text = stringResource(R.string.action_uninstall))
                    }
                } else {
                    Button(
                        onClick = onInstall,
                        enabled = StoreCardActionPolicy.canInstall(item.isInstalled, isBusy, isRootfsReady),
                    ) {
                        Text(text = stringResource(R.string.action_install))
                    }
                    OutlinedButton(
                        onClick = onOpen,
                        enabled = StoreCardActionPolicy.canOpen(item.isInstalled, isBusy),
                    ) {
                        Text(
                            text = if (isResource) {
                                stringResource(R.string.action_view)
                            } else {
                                stringResource(R.string.action_open)
                            }
                        )
                    }
                }
            }

            if (!item.isInstalled && !isRootfsReady) {
                Text(
                    text = stringResource(R.string.store_requires_runtime_note),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
    }
}

internal fun BootstrapState.isInProgress(): Boolean = when (this) {
    is BootstrapState.Downloading,
    BootstrapState.Verifying,
    BootstrapState.Extracting,
    BootstrapState.Configuring,
    -> true
    BootstrapState.Idle,
    is BootstrapState.Ready,
    is BootstrapState.Failed,
    -> false
}

internal fun bootstrapDownloadProgress(state: BootstrapState): Float? {
    if (state !is BootstrapState.Downloading) return null
    val total = state.totalBytes ?: return null
    if (total <= 0L) return null
    return (state.bytesDownloaded.toFloat() / total.toFloat()).coerceIn(0f, 1f)
}

@Composable
internal fun formatBootstrapStatus(state: BootstrapState): String = when (state) {
    BootstrapState.Idle -> stringResource(R.string.alpine_status_idle)
    is BootstrapState.Downloading -> {
        val total = state.totalBytes
        if (total != null && total > 0L) {
            val pct = ((state.bytesDownloaded * 100L) / total).toInt().coerceIn(0, 100)
            stringResource(R.string.alpine_status_downloading, pct)
        } else {
            stringResource(R.string.alpine_status_downloading_bytes, (state.bytesDownloaded / 1024L).toInt())
        }
    }
    BootstrapState.Verifying -> stringResource(R.string.alpine_status_verifying)
    BootstrapState.Extracting -> stringResource(R.string.alpine_status_extracting)
    BootstrapState.Configuring -> stringResource(R.string.alpine_status_configuring)
    is BootstrapState.Ready -> stringResource(R.string.alpine_status_ready, state.version, state.abi)
    is BootstrapState.Failed -> stringResource(R.string.alpine_status_failed, state.message)
}

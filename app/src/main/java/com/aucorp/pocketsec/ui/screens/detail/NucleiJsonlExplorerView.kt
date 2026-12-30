package com.aucorp.pocketsec.ui.screens.detail

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Close
import androidx.compose.material.icons.outlined.Search
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedCard
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.Immutable
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.aucorp.pocketsec.R
import com.aucorp.pocketsec.core.explorer.ExplorerVirtualizationKeys
import com.aucorp.pocketsec.core.explorer.NucleiFinding
import com.aucorp.pocketsec.core.explorer.NucleiParseSummary
import com.aucorp.pocketsec.core.explorer.NucleiSeverity

/**
 * Immutable UI-layer filter state hoisted above the outer `LazyColumn` for `nuclei` JSONL results.
 */
@Immutable
data class NucleiExplorerFilterState(
    val selectedSeverity: NucleiSeverity? = null,
    val query: String = "",
)

/**
 * Pure JVM-testable filtering and summary count policy for `nucleiJsonlExplorerItems`.
 */
object NucleiJsonlExplorerUiPolicy {

    fun countBySeverity(findings: List<NucleiFinding>): Map<NucleiSeverity, Int> {
        val counts = LinkedHashMap<NucleiSeverity, Int>()
        for (finding in findings) {
            counts[finding.severity] = (counts[finding.severity] ?: 0) + 1
        }
        return counts
    }

    fun filterFindings(
        findings: List<NucleiFinding>,
        filterState: NucleiExplorerFilterState,
    ): List<NucleiFinding> {
        val selectedSeverity = filterState.selectedSeverity
        val normalizedQuery = filterState.query.trim().lowercase()
        if (selectedSeverity == null && normalizedQuery.isEmpty()) {
            return findings
        }
        return findings.filter { finding ->
            if (selectedSeverity != null && finding.severity != selectedSeverity) {
                return@filter false
            }
            if (normalizedQuery.isNotEmpty()) {
                val matchesName = finding.name.lowercase().contains(normalizedQuery)
                val matchesId = finding.templateId.lowercase().contains(normalizedQuery)
                val matchesUrl = finding.matchedAt.lowercase().contains(normalizedQuery)
                val matchesHost = finding.host.lowercase().contains(normalizedQuery)
                val matchesTag = finding.tags.any { it.lowercase().contains(normalizedQuery) }
                if (!matchesName && !matchesId && !matchesUrl && !matchesHost && !matchesTag) {
                    return@filter false
                }
            }
            true
        }
    }
}

/**
 * Direct `LazyListScope` virtualization for Nuclei `-jsonl` findings.
 */
@OptIn(ExperimentalLayoutApi::class)
fun LazyListScope.nucleiJsonlExplorerItems(
    summary: NucleiParseSummary,
    filteredFindings: List<NucleiFinding>,
    severityCounts: Map<NucleiSeverity, Int>,
    filterState: NucleiExplorerFilterState,
    isTemplatesInstalled: Boolean,
    onFilterStateChange: (NucleiExplorerFilterState) -> Unit,
    onCopyText: (String) -> Unit,
    onGoToStore: () -> Unit,
    onViewRawOutput: () -> Unit,
) {
    if (!isTemplatesInstalled) {
        item(key = "nuclei_templates_banner", contentType = "nuclei_banner") {
            OutlinedCard(modifier = Modifier.fillMaxWidth()) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(12.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Text(
                        text = stringResource(R.string.explorer_nuclei_templates_missing),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    FilledTonalButton(onClick = onGoToStore) {
                        Text(text = stringResource(R.string.explorer_nuclei_open_store))
                    }
                }
            }
        }
    }

    if (summary.findings.isEmpty()) {
        item(key = "nuclei_empty", contentType = "nuclei_empty") {
            ExplorerEmptyStateCard(
                message = stringResource(R.string.explorer_nuclei_empty),
                onViewRawOutput = onViewRawOutput,
            )
        }
        return
    }

    item(key = "nuclei_header", contentType = "nuclei_header") {
        Column(
            modifier = Modifier.fillMaxWidth(),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                ExplorerBadge(
                    text = stringResource(R.string.explorer_nuclei_total_count, summary.findings.size),
                    containerColor = MaterialTheme.colorScheme.surfaceVariant,
                    contentColor = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                for (severity in listOf(
                    NucleiSeverity.CRITICAL,
                    NucleiSeverity.HIGH,
                    NucleiSeverity.MEDIUM,
                    NucleiSeverity.LOW,
                    NucleiSeverity.INFO,
                )) {
                    val count = severityCounts[severity] ?: 0
                    if (count > 0) {
                        val (bg, fg) = nucleiSeverityColors(severity)
                        ExplorerBadge(
                            text = "${severityLabel(severity)} $count",
                            containerColor = bg,
                            contentColor = fg,
                        )
                    }
                }
            }

            OutlinedTextField(
                value = filterState.query,
                onValueChange = { onFilterStateChange(filterState.copy(query = it)) },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
                placeholder = { Text(stringResource(R.string.explorer_nuclei_filter_hint)) },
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

            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                FilterChip(
                    selected = filterState.selectedSeverity == null,
                    onClick = { onFilterStateChange(filterState.copy(selectedSeverity = null)) },
                    label = { Text(stringResource(R.string.store_category_all)) },
                )
                for (severity in listOf(
                    NucleiSeverity.CRITICAL,
                    NucleiSeverity.HIGH,
                    NucleiSeverity.MEDIUM,
                    NucleiSeverity.LOW,
                    NucleiSeverity.INFO,
                )) {
                    val selected = filterState.selectedSeverity == severity
                    FilterChip(
                        selected = selected,
                        onClick = {
                            onFilterStateChange(
                                filterState.copy(selectedSeverity = if (selected) null else severity)
                            )
                        },
                        label = { Text(severityLabel(severity)) },
                    )
                }
            }

            if (summary.truncated) {
                ExplorerTruncationNotice(
                    text = stringResource(R.string.explorer_nuclei_truncated, summary.findings.size),
                )
            }
        }
    }

    if (filteredFindings.isEmpty()) {
        item(key = "nuclei_no_matches", contentType = "nuclei_empty") {
            ExplorerEmptyStateCard(
                message = stringResource(R.string.explorer_nuclei_no_matches),
                onViewRawOutput = onViewRawOutput,
            )
        }
    } else {
        itemsIndexed(
            items = filteredFindings,
            key = { index, finding -> ExplorerVirtualizationKeys.nucleiFindingKey(index, finding) },
            contentType = { _, _ -> "nuclei_finding_card" },
        ) { _, finding ->
            NucleiFindingCard(
                finding = finding,
                onCopyText = onCopyText,
            )
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun NucleiFindingCard(
    finding: NucleiFinding,
    onCopyText: (String) -> Unit,
) {
    val (sevBg, sevFg) = nucleiSeverityColors(finding.severity)

    OutlinedCard(modifier = Modifier.fillMaxWidth()) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                ExplorerBadge(
                    text = severityLabel(finding.severity),
                    containerColor = sevBg,
                    contentColor = sevFg,
                )
                if (finding.type.isNotBlank()) {
                    ExplorerBadge(
                        text = finding.type,
                        containerColor = MaterialTheme.colorScheme.secondaryContainer,
                        contentColor = MaterialTheme.colorScheme.onSecondaryContainer,
                    )
                }
                if (finding.matcherName.isNotBlank()) {
                    ExplorerBadge(
                        text = finding.matcherName,
                        containerColor = MaterialTheme.colorScheme.surfaceVariant,
                        contentColor = MaterialTheme.colorScheme.onSurfaceVariant,
                        monospace = true,
                    )
                }
            }

            Text(
                text = finding.name.ifBlank { finding.templateId },
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.Medium,
            )

            Text(
                text = finding.templateId,
                style = MaterialTheme.typography.labelSmall.copy(fontFamily = FontFamily.Monospace),
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )

            if (finding.matchedAt.isNotBlank()) {
                Text(
                    text = finding.matchedAt,
                    style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                    color = MaterialTheme.colorScheme.onSurface,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
            }

            if (finding.tags.isNotEmpty()) {
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    for (tag in finding.tags.take(6)) {
                        ExplorerBadge(
                            text = tag,
                            containerColor = MaterialTheme.colorScheme.surfaceVariant,
                            contentColor = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }

            if (finding.extractedResults.isNotEmpty()) {
                Text(
                    text = finding.extractedResults.take(3).joinToString(" · "),
                    style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                    color = MaterialTheme.colorScheme.primary,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
            }

            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                if (finding.matchedAt.isNotBlank()) {
                    ExplorerCopyButton(
                        label = stringResource(R.string.explorer_nuclei_copy_url),
                        onClick = { onCopyText(finding.matchedAt) },
                        tonal = true,
                    )
                }
                if (finding.curlCommand.isNotBlank()) {
                    ExplorerCopyButton(
                        label = stringResource(R.string.explorer_nuclei_copy_curl),
                        onClick = { onCopyText(finding.curlCommand) },
                    )
                }
            }
        }
    }
}

@Composable
private fun nucleiSeverityColors(severity: NucleiSeverity) = when (severity) {
    NucleiSeverity.CRITICAL ->
        MaterialTheme.colorScheme.errorContainer to MaterialTheme.colorScheme.onErrorContainer
    NucleiSeverity.HIGH ->
        MaterialTheme.colorScheme.errorContainer to MaterialTheme.colorScheme.error
    NucleiSeverity.MEDIUM ->
        MaterialTheme.colorScheme.tertiaryContainer to MaterialTheme.colorScheme.onTertiaryContainer
    NucleiSeverity.LOW ->
        MaterialTheme.colorScheme.secondaryContainer to MaterialTheme.colorScheme.onSecondaryContainer
    NucleiSeverity.INFO,
    NucleiSeverity.UNKNOWN,
    -> MaterialTheme.colorScheme.surfaceVariant to MaterialTheme.colorScheme.onSurfaceVariant
}

@Composable
private fun severityLabel(severity: NucleiSeverity): String = when (severity) {
    NucleiSeverity.CRITICAL -> stringResource(R.string.explorer_nuclei_sev_critical)
    NucleiSeverity.HIGH -> stringResource(R.string.explorer_nuclei_sev_high)
    NucleiSeverity.MEDIUM -> stringResource(R.string.explorer_nuclei_sev_medium)
    NucleiSeverity.LOW -> stringResource(R.string.explorer_nuclei_sev_low)
    NucleiSeverity.INFO -> stringResource(R.string.explorer_nuclei_sev_info)
    NucleiSeverity.UNKNOWN -> stringResource(R.string.explorer_nuclei_sev_unknown)
}

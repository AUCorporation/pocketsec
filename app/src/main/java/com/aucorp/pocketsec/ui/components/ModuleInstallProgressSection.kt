package com.aucorp.pocketsec.ui.components

import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalResources
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.aucorp.pocketsec.R
import com.aucorp.pocketsec.domain.ModuleBusyOperation
import com.aucorp.pocketsec.domain.ModuleInstallPhase
import com.aucorp.pocketsec.domain.ModuleInstallProgress
import java.util.Locale
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map

/**
 * Compose-stable UI model mirroring [ModuleInstallProgress].
 */
@Immutable
data class ModuleInstallProgressUiModel(
    val phase: ModuleInstallPhase,
    val fraction: Float? = null,
    val bytesDone: Long? = null,
    val bytesTotal: Long? = null,
    val stepCurrent: Int? = null,
    val stepTotal: Int? = null,
) {
    companion object {
        fun from(progress: ModuleInstallProgress): ModuleInstallProgressUiModel =
            ModuleInstallProgressUiModel(
                phase = progress.phase,
                fraction = progress.fraction,
                bytesDone = progress.bytesDone,
                bytesTotal = progress.bytesTotal,
                stepCurrent = progress.stepCurrent,
                stepTotal = progress.stepTotal,
            )
    }
}

/**
 * Pre-resolved localized phase labels passed into [ModuleInstallProgressUiFormatter].
 */
@Immutable
data class InstallProgressLabels(
    val preparing: String,
    val fetchingIndex: String,
    val downloading: String,
    val verifying: String,
    val extracting: String,
    val installing: String,
    val finalizing: String,
)

/**
 * Formatted determinate or indeterminate progress display fields.
 */
@Immutable
data class FormattedInstallProgress(
    val leftLabel: String,
    val rightLabel: String?,
    val determinateFraction: Float?,
) {
    val fullText: String
        get() = if (rightLabel.isNullOrBlank()) leftLabel else "$leftLabel $rightLabel"
}

/**
 * Pure JVM-testable formatter producing truthful, non-fabricated install progress labels.
 */
object ModuleInstallProgressUiFormatter {

    private const val BYTES_PER_KB: Double = 1024.0
    private const val BYTES_PER_MB: Double = 1024.0 * 1024.0

    fun formatByteCount(bytes: Long): String {
        val safe = bytes.coerceAtLeast(0L)
        return when {
            safe < 1024L -> "$safe B"
            safe < 1024L * 1024L -> String.format(Locale.US, "%.1f KB", safe / BYTES_PER_KB)
            else -> String.format(Locale.US, "%.1f MB", safe / BYTES_PER_MB)
        }
    }

    fun formatBytePair(done: Long, total: Long): String {
        val safeDone = done.coerceAtLeast(0L)
        val safeTotal = total.coerceAtLeast(0L)
        return when {
            safeTotal >= 1024L * 1024L -> String.format(
                Locale.US,
                "%.1f / %.1f MB",
                safeDone / BYTES_PER_MB,
                safeTotal / BYTES_PER_MB,
            )
            safeTotal >= 1024L -> String.format(
                Locale.US,
                "%.1f / %.1f KB",
                safeDone / BYTES_PER_KB,
                safeTotal / BYTES_PER_KB,
            )
            else -> "$safeDone / $safeTotal B"
        }
    }

    fun format(
        progress: ModuleInstallProgressUiModel,
        labels: InstallProgressLabels,
    ): FormattedInstallProgress {
        val phaseLabel = when (progress.phase) {
            ModuleInstallPhase.PREPARING -> labels.preparing
            ModuleInstallPhase.FETCHING_INDEX -> labels.fetchingIndex
            ModuleInstallPhase.DOWNLOADING -> labels.downloading
            ModuleInstallPhase.VERIFYING -> labels.verifying
            ModuleInstallPhase.EXTRACTING -> labels.extracting
            ModuleInstallPhase.INSTALLING_PACKAGES -> labels.installing
            ModuleInstallPhase.FINALIZING -> labels.finalizing
        }

        val determinateFraction = progress.fraction
            ?.takeIf { it.isFinite() }
            ?.coerceIn(0f, 1f)

        val rightLabel = if (determinateFraction != null) {
            val pct = (determinateFraction * 100f).toInt().coerceIn(0, 100)
            when {
                progress.phase == ModuleInstallPhase.DOWNLOADING &&
                    progress.bytesDone != null &&
                    progress.bytesTotal != null &&
                    progress.bytesTotal > 0L ->
                    "$pct% (${formatBytePair(progress.bytesDone, progress.bytesTotal)})"

                progress.phase == ModuleInstallPhase.INSTALLING_PACKAGES &&
                    progress.stepCurrent != null &&
                    progress.stepTotal != null &&
                    progress.stepTotal > 0 ->
                    "$pct% (${progress.stepCurrent}/${progress.stepTotal})"

                else -> "$pct%"
            }
        } else {
            if (progress.phase == ModuleInstallPhase.DOWNLOADING &&
                progress.bytesDone != null &&
                progress.bytesDone > 0L
            ) {
                formatByteCount(progress.bytesDone)
            } else {
                null
            }
        }

        return FormattedInstallProgress(
            leftLabel = phaseLabel,
            rightLabel = rightLabel,
            determinateFraction = determinateFraction,
        )
    }

    fun formatBusyOperation(
        busyOperation: ModuleBusyOperation,
        progress: ModuleInstallProgressUiModel?,
        labels: InstallProgressLabels,
        uninstallingLabel: String,
    ): FormattedInstallProgress = when (busyOperation) {
        ModuleBusyOperation.UNINSTALLING -> FormattedInstallProgress(
            leftLabel = uninstallingLabel,
            rightLabel = null,
            determinateFraction = null,
        )
        ModuleBusyOperation.INSTALLING -> format(
            progress = progress ?: ModuleInstallProgressUiModel(phase = ModuleInstallPhase.PREPARING),
            labels = labels,
        )
    }
}

val EmptyInstallProgressFlow: StateFlow<Map<String, ModuleInstallProgress>> =
    MutableStateFlow(emptyMap())

/**
 * Per-module progress slot isolating recomposition strictly to the busy card observing [moduleId].
 */
@Composable
fun BusyModuleProgressSlot(
    moduleId: String,
    busyOperation: ModuleBusyOperation,
    installProgressFlow: StateFlow<Map<String, ModuleInstallProgress>>,
    modifier: Modifier = Modifier,
) {
    if (busyOperation == ModuleBusyOperation.UNINSTALLING) {
        ModuleInstallProgressSection(
            progress = null,
            busyOperation = ModuleBusyOperation.UNINSTALLING,
            modifier = modifier,
        )
        return
    }

    val progress by remember(installProgressFlow, moduleId) {
        installProgressFlow
            .map { map -> map[moduleId]?.let(ModuleInstallProgressUiModel::from) }
            .distinctUntilChanged()
    }.collectAsStateWithLifecycle(initialValue = null)

    ModuleInstallProgressSection(
        progress = progress,
        busyOperation = ModuleBusyOperation.INSTALLING,
        modifier = modifier,
    )
}

/**
 * Material 3 determinate/indeterminate progress bar + 360dp-safe status row.
 */
@Composable
fun ModuleInstallProgressSection(
    progress: ModuleInstallProgressUiModel?,
    busyOperation: ModuleBusyOperation,
    modifier: Modifier = Modifier,
) {
    Column(
        modifier = modifier.fillMaxWidth(),
        verticalArrangement = Arrangement.spacedBy(4.dp),
    ) {
        val resources = LocalResources.current
        val uninstallingLabel = stringResource(R.string.store_uninstalling)
        val labels = remember(resources) {
            InstallProgressLabels(
                preparing = resources.getString(R.string.install_phase_preparing),
                fetchingIndex = resources.getString(R.string.install_phase_fetching_index),
                downloading = resources.getString(R.string.install_phase_downloading),
                verifying = resources.getString(R.string.install_phase_verifying),
                extracting = resources.getString(R.string.install_phase_extracting),
                installing = resources.getString(R.string.install_phase_installing),
                finalizing = resources.getString(R.string.install_phase_finalizing),
            )
        }
        val formatted = remember(busyOperation, progress, labels, uninstallingLabel) {
            ModuleInstallProgressUiFormatter.formatBusyOperation(
                busyOperation = busyOperation,
                progress = progress,
                labels = labels,
                uninstallingLabel = uninstallingLabel,
            )
        }

        val targetFraction = formatted.determinateFraction
        if (targetFraction != null) {
            val animatedFraction by animateFloatAsState(
                targetValue = targetFraction,
                label = "module_install_progress",
            )
            LinearProgressIndicator(
                progress = { animatedFraction },
                modifier = Modifier.fillMaxWidth(),
            )
        } else {
            LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
        }

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = formatted.leftLabel,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f, fill = false),
            )
            val rightLabel = formatted.rightLabel
            if (!rightLabel.isNullOrBlank()) {
                Text(
                    text = rightLabel,
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    softWrap = false,
                )
            }
        }
    }
}

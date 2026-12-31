package com.aucorp.pocketsec.domain

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * Explicit in-flight package lifecycle operation for a module so UI never infers
 * installing vs uninstalling state from `isInstalled` during completion transitions.
 */
enum class ModuleBusyOperation {
    INSTALLING,
    UNINSTALLING,
}

/**
 * Coarse lifecycle phases emitted during module installation so the UI can display
 * real, truthful progress without ever fabricating percentages.
 */
enum class ModuleInstallPhase {
    PREPARING,
    FETCHING_INDEX,
    DOWNLOADING,
    VERIFYING,
    EXTRACTING,
    INSTALLING_PACKAGES,
    FINALIZING,
}

/**
 * Immutable progress snapshot for an in-flight module installation.
 *
 * When [fraction] is `null`, the current phase is genuinely indeterminate (for example,
 * a download without `Content-Length` or `pip install`) and UI should render an indeterminate
 * indicator rather than a fake percentage.
 */
data class ModuleInstallProgress(
    val phase: ModuleInstallPhase,
    val fraction: Float? = null,
    val bytesDone: Long? = null,
    val bytesTotal: Long? = null,
    val stepCurrent: Int? = null,
    val stepTotal: Int? = null,
)

/**
 * Thread-safe progress throttler that bounds UI state churn while preserving immediate
 * delivery of phase transitions, discrete step changes, and completion (`1.0f`).
 *
 * Guarantees:
 * - Non-finite fractions (`NaN`, `Infinity`) are sanitized to `null`; finite values are clamped to `0f..1f`.
 * - Never fabricates a percentage when `fraction == null`.
 * - Monotonic within the same [ModuleInstallPhase] when determinate fractions are reported.
 */
class InstallProgressThrottler(
    private val onEmit: (ModuleInstallProgress) -> Unit,
    private val minIntervalMs: Long = DEFAULT_MIN_INTERVAL_MS,
    private val clockMs: () -> Long = System::currentTimeMillis,
) {
    private val lock = Any()
    private var lastPhase: ModuleInstallPhase? = null
    private var lastFraction: Float? = null
    private var lastPct: Int? = null
    private var lastBytesDone: Long? = null
    private var lastStepCurrent: Int? = null
    private var lastEmitMs: Long = Long.MIN_VALUE

    fun emit(progress: ModuleInstallProgress) {
        synchronized(lock) {
            val rawFraction = progress.fraction?.takeIf { it.isFinite() }?.coerceIn(0f, 1f)
            val sanitizedFraction = if (
                lastPhase == progress.phase &&
                lastFraction != null &&
                rawFraction != null &&
                rawFraction < lastFraction!!
            ) {
                lastFraction!!
            } else {
                rawFraction
            }

            val sanitizedBytesDone = progress.bytesDone?.coerceAtLeast(0L)
            val sanitizedBytesTotal = progress.bytesTotal?.takeIf { it > 0L }
            val normalized = progress.copy(
                fraction = sanitizedFraction,
                bytesDone = sanitizedBytesDone,
                bytesTotal = sanitizedBytesTotal,
            )

            val now = clockMs()
            val elapsed = if (lastEmitMs == Long.MIN_VALUE) Long.MAX_VALUE else now - lastEmitMs
            val isFirst = lastPhase == null
            val phaseChanged = normalized.phase != lastPhase
            val reachedCompletion =
                sanitizedFraction != null &&
                    sanitizedFraction >= 1f &&
                    (lastFraction == null || lastFraction!! < 1f)
            val stepChanged =
                normalized.stepCurrent != null && normalized.stepCurrent != lastStepCurrent

            val currentPct = sanitizedFraction?.let { (it * 100f).toInt() }
            val pctIncreased =
                currentPct != null && (lastPct == null || currentPct - lastPct!! >= 1)
            val unknownBytesChanged =
                sanitizedFraction == null &&
                    sanitizedBytesDone != null &&
                    sanitizedBytesDone != lastBytesDone

            val shouldEmit = isFirst ||
                phaseChanged ||
                reachedCompletion ||
                stepChanged ||
                (elapsed >= minIntervalMs && (pctIncreased || unknownBytesChanged))

            if (!shouldEmit) {
                return
            }

            lastPhase = normalized.phase
            lastFraction = sanitizedFraction
            lastPct = currentPct
            lastBytesDone = sanitizedBytesDone
            lastStepCurrent = normalized.stepCurrent
            lastEmitMs = now
            onEmit(normalized)
        }
    }

    companion object {
        const val DEFAULT_MIN_INTERVAL_MS: Long = 120L
    }
}

/**
 * Parses real stdout lines emitted by Alpine `apk add` and Python `pip install` into
 * truthful [ModuleInstallProgress] updates using pre-compiled regular expressions.
 */
object ApkInstallProgressParser {

    private val APK_STEP_REGEX =
        Regex("^\\((\\d+)/(\\d+)\\)\\s+(?:Installing|Upgrading|Purging|Executing)\\b")
    private val PIP_COLLECTING_REGEX = Regex("^Collecting\\b")
    private val PIP_DOWNLOADING_REGEX = Regex("^Downloading\\b")
    private val PIP_INSTALLING_REGEX = Regex("^Installing collected packages\\b")

    /**
     * Parses a single line of `apk add` output into a [ModuleInstallProgress], or returns `null`
     * when the line is not a recognized progress marker or contains invalid/out-of-range counts.
     */
    fun parseApkLine(rawLine: String): ModuleInstallProgress? {
        val line = rawLine.trim()
        if (line.isEmpty()) return null
        if (line.startsWith("fetch ")) {
            return ModuleInstallProgress(
                phase = ModuleInstallPhase.FETCHING_INDEX,
                fraction = null,
            )
        }
        val match = APK_STEP_REGEX.find(line) ?: return null
        val current = match.groupValues[1].toIntOrNull() ?: return null
        val total = match.groupValues[2].toIntOrNull() ?: return null
        if (total <= 0 || current !in 1..total) return null

        return ModuleInstallProgress(
            phase = ModuleInstallPhase.INSTALLING_PACKAGES,
            fraction = (current.toFloat() / total.toFloat()).coerceIn(0f, 1f),
            stepCurrent = current,
            stepTotal = total,
        )
    }

    /**
     * Parses a single line of `pip install` output into an indeterminate [ModuleInstallProgress]
     * (`fraction = null`), or returns `null` when the line is not a recognized phase marker.
     */
    fun parsePipLine(rawLine: String): ModuleInstallProgress? {
        val line = rawLine.trim()
        if (line.isEmpty()) return null
        return when {
            PIP_COLLECTING_REGEX.containsMatchIn(line) -> ModuleInstallProgress(
                phase = ModuleInstallPhase.FETCHING_INDEX,
                fraction = null,
            )
            PIP_DOWNLOADING_REGEX.containsMatchIn(line) -> ModuleInstallProgress(
                phase = ModuleInstallPhase.DOWNLOADING,
                fraction = null,
            )
            PIP_INSTALLING_REGEX.containsMatchIn(line) -> ModuleInstallProgress(
                phase = ModuleInstallPhase.INSTALLING_PACKAGES,
                fraction = null,
            )
            else -> null
        }
    }
}

/**
 * Thread-safe, pure-JVM coordinator for per-module busy operations ([ModuleBusyOperation]) and
 * in-flight install progress ([ModuleInstallProgress]).
 *
 * Ordering guarantees:
 * - [beginInstall] populates `PREPARING` progress BEFORE marking [ModuleBusyOperation.INSTALLING].
 * - [finish] clears [busyModuleOperations] BEFORE removing [installProgressByModule] so UI
 *   unmounts the busy indicator before progress disappears (zero `Preparing…` / `Removing…` flash).
 * - [updateInstallProgress] ignores late callbacks once [finish] has cleared the installing state.
 */
class ModuleBusyOperationTracker {

    private val lock = Any()

    private val _busyModuleOperations =
        MutableStateFlow<Map<String, ModuleBusyOperation>>(emptyMap())
    val busyModuleOperations: StateFlow<Map<String, ModuleBusyOperation>> =
        _busyModuleOperations.asStateFlow()

    private val _installProgressByModule =
        MutableStateFlow<Map<String, ModuleInstallProgress>>(emptyMap())
    val installProgressByModule: StateFlow<Map<String, ModuleInstallProgress>> =
        _installProgressByModule.asStateFlow()

    fun beginInstall(moduleId: String): Boolean = synchronized(lock) {
        if (moduleId in _busyModuleOperations.value) return false
        _installProgressByModule.value = _installProgressByModule.value +
            (moduleId to ModuleInstallProgress(phase = ModuleInstallPhase.PREPARING))
        _busyModuleOperations.value = _busyModuleOperations.value +
            (moduleId to ModuleBusyOperation.INSTALLING)
        true
    }

    fun beginUninstall(moduleId: String): Boolean = synchronized(lock) {
        if (moduleId in _busyModuleOperations.value) return false
        _installProgressByModule.value = _installProgressByModule.value - moduleId
        _busyModuleOperations.value = _busyModuleOperations.value +
            (moduleId to ModuleBusyOperation.UNINSTALLING)
        true
    }

    fun updateInstallProgress(moduleId: String, progress: ModuleInstallProgress) {
        synchronized(lock) {
            if (_busyModuleOperations.value[moduleId] != ModuleBusyOperation.INSTALLING) {
                return
            }
            _installProgressByModule.value = _installProgressByModule.value + (moduleId to progress)
        }
    }

    fun finish(moduleId: String) {
        synchronized(lock) {
            _busyModuleOperations.value = _busyModuleOperations.value - moduleId
            _installProgressByModule.value = _installProgressByModule.value - moduleId
        }
    }
}

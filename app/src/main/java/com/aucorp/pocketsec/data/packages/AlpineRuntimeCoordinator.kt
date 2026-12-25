package com.aucorp.pocketsec.data.packages

import com.aucorp.pocketsec.core.bootstrap.AlpineBootstrapManager
import com.aucorp.pocketsec.core.bootstrap.AlpineReleaseSpec
import com.aucorp.pocketsec.core.bootstrap.BootstrapState
import com.aucorp.pocketsec.domain.model.ToolManifest
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.flow.Flow

/**
 * Step-by-step progress states emitted during Alpine runtime reinstall, reset, and optional
 * sequential module reinstallation.
 */
sealed class RuntimeMaintenanceProgress {
    data object Idle : RuntimeMaintenanceProgress()
    data object ReinstallingRuntime : RuntimeMaintenanceProgress()
    data object ResettingRuntime : RuntimeMaintenanceProgress()
    data class ReinstallingModules(
        val currentIndex: Int,
        val totalCount: Int,
        val currentModuleId: String,
        val currentModuleName: String,
    ) : RuntimeMaintenanceProgress()
}

/**
 * Structured result returned by [AlpineRuntimeCoordinator.runBootstrapOrReinstall].
 */
data class ReinstallOutcome(
    val bootstrapSucceeded: Boolean,
    val bootstrapError: String? = null,
    val attemptedModuleCount: Int = 0,
    val succeededModuleIds: List<String> = emptyList(),
    val failedModules: List<Pair<String, String>> = emptyList(),
)

/**
 * Coordinates Alpine rootfs bootstrap/reinstall with ghost-module store clearing and optional
 * sequential reinstallation of previously installed modules.
 */
class AlpineRuntimeCoordinator(
    private val alpineBootstrapManager: AlpineBootstrapManager,
    private val modulePackageManager: ModulePackageManager,
    private val installedModulesStore: InstalledModulesStore,
    private val manifestLoader: (String) -> ToolManifest?,
    private val onStopTerminal: suspend () -> Unit,
    private val onStateChanged: suspend () -> Unit,
) {
    suspend fun runBootstrapOrReinstall(
        androidAbi: String,
        forceReinstall: Boolean,
        reinstallInstalledModules: Boolean,
        onBootstrapState: (BootstrapState) -> Unit,
        onMaintenanceProgress: (RuntimeMaintenanceProgress) -> Unit,
    ): ReinstallOutcome {
        return runBootstrapOrReinstallInternal(
            bootstrapFlowProvider = { alpineBootstrapManager.bootstrap(androidAbi, forceReinstall) },
            forceReinstall = forceReinstall,
            reinstallInstalledModules = reinstallInstalledModules,
            onBootstrapState = onBootstrapState,
            onMaintenanceProgress = onMaintenanceProgress,
        )
    }

    internal suspend fun runBootstrapOrReinstallForSpec(
        spec: AlpineReleaseSpec,
        forceReinstall: Boolean,
        reinstallInstalledModules: Boolean,
        onBootstrapState: (BootstrapState) -> Unit,
        onMaintenanceProgress: (RuntimeMaintenanceProgress) -> Unit,
    ): ReinstallOutcome {
        return runBootstrapOrReinstallInternal(
            bootstrapFlowProvider = { alpineBootstrapManager.bootstrap(spec, forceReinstall) },
            forceReinstall = forceReinstall,
            reinstallInstalledModules = reinstallInstalledModules,
            onBootstrapState = onBootstrapState,
            onMaintenanceProgress = onMaintenanceProgress,
        )
    }

    private suspend fun runBootstrapOrReinstallInternal(
        bootstrapFlowProvider: () -> Flow<BootstrapState>,
        forceReinstall: Boolean,
        reinstallInstalledModules: Boolean,
        onBootstrapState: (BootstrapState) -> Unit,
        onMaintenanceProgress: (RuntimeMaintenanceProgress) -> Unit,
    ): ReinstallOutcome {
        val previousIds = if (forceReinstall && reinstallInstalledModules) {
            installedModulesStore.getAll().keys.toList()
        } else {
            emptyList()
        }

        try {
            if (forceReinstall) {
                onMaintenanceProgress(RuntimeMaintenanceProgress.ReinstallingRuntime)
                onStopTerminal()
            }

            var bootstrapSucceeded = false
            var bootstrapError: String? = null

            bootstrapFlowProvider().collect { state ->
                onBootstrapState(state)
                when (state) {
                    is BootstrapState.Ready -> {
                        bootstrapSucceeded = true
                    }

                    is BootstrapState.Failed -> {
                        bootstrapSucceeded = false
                        bootstrapError = state.message
                    }

                    else -> Unit
                }
            }

            if (!bootstrapSucceeded) {
                return ReinstallOutcome(
                    bootstrapSucceeded = false,
                    bootstrapError = bootstrapError ?: "Bootstrap failed",
                )
            }

            if (forceReinstall) {
                // Immediately purge persisted module records after rootfs replacement so zero ghost modules remain.
                installedModulesStore.clear()
                onStateChanged()

                if (reinstallInstalledModules && previousIds.isNotEmpty()) {
                    val succeeded = mutableListOf<String>()
                    val failed = mutableListOf<Pair<String, String>>()

                    previousIds.forEachIndexed { index, moduleId ->
                        val manifest = runCatching { manifestLoader(moduleId) }.getOrNull()
                        val displayName = manifest?.name ?: moduleId
                        onMaintenanceProgress(
                            RuntimeMaintenanceProgress.ReinstallingModules(
                                currentIndex = index + 1,
                                totalCount = previousIds.size,
                                currentModuleId = moduleId,
                                currentModuleName = displayName,
                            )
                        )

                        if (manifest == null) {
                            failed.add(displayName to "Manifest not found for module '$moduleId'.")
                            return@forEachIndexed
                        }

                        try {
                            modulePackageManager.install(manifest)
                            succeeded.add(moduleId)
                            onStateChanged()
                        } catch (ce: CancellationException) {
                            throw ce
                        } catch (e: Exception) {
                            failed.add(displayName to (e.message ?: e::class.java.simpleName))
                        }
                    }

                    return ReinstallOutcome(
                        bootstrapSucceeded = true,
                        attemptedModuleCount = previousIds.size,
                        succeededModuleIds = succeeded,
                        failedModules = failed,
                    )
                }
            } else {
                onStateChanged()
            }

            return ReinstallOutcome(bootstrapSucceeded = true)
        } finally {
            onMaintenanceProgress(RuntimeMaintenanceProgress.Idle)
        }
    }
}

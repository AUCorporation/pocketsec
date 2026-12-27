package com.aucorp.pocketsec.core.execution

import com.aucorp.pocketsec.domain.model.ToolManifest

/**
 * Thrown when attempting to launch a tool module that is not currently installed.
 */
class ModuleNotInstalledException(
    val moduleId: String,
    val moduleName: String,
) : IllegalStateException(
    "Module '$moduleName' ($moduleId) is not installed. Install it from Store before running."
)

/**
 * Pure defense-in-depth runtime execution lock preventing execution of uninstalled modules
 * even if a leftover binary exists inside the Alpine rootfs.
 */
object ToolExecutionGuard {

    /**
     * Throws [ModuleNotInstalledException] when [isInstalled] returns `false` for [manifest.id].
     */
    fun requireInstalled(
        manifest: ToolManifest,
        isInstalled: (String) -> Boolean,
    ) {
        if (!isInstalled(manifest.id)) {
            throw ModuleNotInstalledException(
                moduleId = manifest.id,
                moduleName = manifest.name,
            )
        }
    }
}

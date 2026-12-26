package com.aucorp.pocketsec.core

/**
 * Execution backend mode for running PocketSec modules.
 *
 * [PROOT] is the default non-root mode backed by embedded proot and Alpine minirootfs.
 * [ROOT] is an optional mode for rooted devices using su/chroot.
 */
enum class ExecutionMode {
    PROOT,
    ROOT,
}

/**
 * Configuration stub describing how commands are executed by the core engine.
 */
data class ExecutionConfig(
    val mode: ExecutionMode = ExecutionMode.PROOT,
    val workingDirectory: String = DEFAULT_WORKING_DIRECTORY,
    val rootfsPath: String? = null,
    val interactivePty: Boolean = false,
) {
    init {
        requireSafeAbsolutePath(workingDirectory, "Working directory")
        rootfsPath?.let { requireSafeAbsolutePath(it, "Rootfs path") }
    }

    companion object {
        const val DEFAULT_WORKING_DIRECTORY: String = "/root"

        private fun requireSafeAbsolutePath(path: String, fieldName: String) {
            require(
                path.isNotBlank() &&
                    path.startsWith("/") &&
                    !path.contains('\u0000') &&
                    path.none(Char::isISOControl) &&
                    !path.split('/').contains("..")
            ) {
                "$fieldName must be a clean absolute path without control characters, null bytes, or path traversal."
            }
        }
    }
}

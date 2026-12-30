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
    val extraEnvironment: Map<String, String> = emptyMap(),
) {
    init {
        requireSafeAbsolutePath(workingDirectory, "Working directory")
        rootfsPath?.let { requireSafeAbsolutePath(it, "Rootfs path") }
        validateExtraEnvironment(extraEnvironment)
    }

    companion object {
        const val DEFAULT_WORKING_DIRECTORY: String = "/root"

        /**
         * Strict allowlist of extra guest environment variables permitted across execution backends.
         * Security-sensitive host/loader keys (`LD_PRELOAD`, `LD_LIBRARY_PATH`, `PATH`, `HOME`,
         * `PROOT_*`, etc.) are unconditionally rejected.
         */
        val ALLOWED_EXTRA_ENV_KEYS: Set<String> = setOf(
            "PGPASSFILE",
            "PGOPTIONS",
            "REDISCLI_AUTH",
        )

        /**
         * Validates that every key in [extraEnv] belongs to [ALLOWED_EXTRA_ENV_KEYS] and every
         * value is free of NUL bytes, newlines, and ISO control characters. Never echoes values
         * in error messages so secret credentials cannot leak into logs or stack traces.
         */
        fun validateExtraEnvironment(extraEnv: Map<String, String>): Map<String, String> {
            if (extraEnv.isEmpty()) return emptyMap()
            val validated = LinkedHashMap<String, String>(extraEnv.size)
            for ((key, value) in extraEnv) {
                require(key in ALLOWED_EXTRA_ENV_KEYS) {
                    "Guest environment variable '$key' is not in the permitted allowlist."
                }
                require(
                    value.none { ch -> ch == '\u0000' || ch == '\r' || ch == '\n' || ch.isISOControl() }
                ) {
                    "Guest environment variable '$key' contains forbidden control characters or newlines."
                }
                validated[key] = value
            }
            return validated.toMap()
        }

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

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
            "SSH_ASKPASS",
            "SSH_ASKPASS_REQUIRE",
            "DISPLAY",
            "POCKETSEC_SFTP_PASS_FILE",
        )

        private const val EXPECTED_SSH_ASKPASS: String = "/usr/local/bin/pocketsec-ssh-askpass"
        private const val EXPECTED_SSH_ASKPASS_REQUIRE: String = "force"
        private const val EXPECTED_DISPLAY: String = "pocketsec:0"
        private val VALID_SFTP_PASS_FILE_REGEX: Regex =
            Regex("^/tmp/pocketsec-sftp-pass-[a-fA-F0-9-]+$")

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
                when (key) {
                    "SSH_ASKPASS" -> require(value == EXPECTED_SSH_ASKPASS) {
                        "Guest environment variable 'SSH_ASKPASS' must point to the confined PocketSec askpass helper."
                    }
                    "SSH_ASKPASS_REQUIRE" -> require(value == EXPECTED_SSH_ASKPASS_REQUIRE) {
                        "Guest environment variable 'SSH_ASKPASS_REQUIRE' has an unsupported value."
                    }
                    "DISPLAY" -> require(value == EXPECTED_DISPLAY) {
                        "Guest environment variable 'DISPLAY' has an unsupported value."
                    }
                    "POCKETSEC_SFTP_PASS_FILE" -> require(VALID_SFTP_PASS_FILE_REGEX.matches(value)) {
                        "Guest environment variable 'POCKETSEC_SFTP_PASS_FILE' must be a confined PocketSec pass sidecar path."
                    }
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

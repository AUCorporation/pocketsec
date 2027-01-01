package com.aucorp.pocketsec.core.explorer

/**
 * Tool-agnostic remote share / mount entry shared across remote file explorers (`smbclient`, future `sftp`).
 */
data class RemoteShareEntry(
    val name: String,
    val type: String,
    val comment: String = "",
    val isSpecial: Boolean = false,
    val isSafeName: Boolean = true,
    val unsafeReason: String? = null,
)

/**
 * Tool-agnostic directory/file entry inside a remote share or path.
 */
data class RemoteFileEntry(
    val name: String,
    val isDirectory: Boolean,
    val sizeBytes: Long,
    val modified: String = "",
    val isSafeName: Boolean = true,
    val unsafeReason: String? = null,
    val isSymlink: Boolean = false,
)

/**
 * Immutable UI state model for reusable remote file explorers.
 */
data class RemoteFileExplorerState(
    val shares: List<RemoteShareEntry> = emptyList(),
    val selectedShare: String? = null,
    val currentPath: List<String> = emptyList(),
    val entries: List<RemoteFileEntry> = emptyList(),
    val truncated: Boolean = false,
    val activeOperation: String? = null,
    val lastError: String? = null,
)

/**
 * Memory and transfer size caps shared across remote file explorers.
 */
object RemoteFileExplorerCaps {
    const val MAX_SHARES: Int = 200
    const val MAX_ENTRIES: Int = 250
    const val MAX_DOWNLOAD_BYTES: Long = 25L * 1024L * 1024L
    const val MAX_UPLOAD_BYTES: Long = 25L * 1024L * 1024L
}

/**
 * Strict single-segment directory name validator shared by SFTP and SMB remote `mkdir` flows.
 *
 * Rejects blank names, `.` / `..`, leading `-`, path separators, shell/batch/glob metacharacters,
 * control characters, and names exceeding [MAX_UTF8_BYTES] UTF-8 bytes without silently trimming
 * or stripping invalid characters.
 */
object RemoteDirectoryNameValidator {

    const val MAX_UTF8_BYTES: Int = 255

    private val FORBIDDEN_CHARS: Set<Char> = setOf(
        '/',
        '\\',
        '\u0000',
        '\r',
        '\n',
        ';',
        '"',
        '\'',
        '`',
        '!',
        '*',
        '?',
        '[',
        ']',
        '$',
    )

    fun unsafeReason(name: String): String? {
        if (name.isBlank()) return "Directory name must not be blank."
        val trimmed = name.trim()
        if (name == "." || name == ".." || trimmed == "." || trimmed == "..") {
            return "Directory name must not be '.' or '..'."
        }
        if (name.trimStart().startsWith("-")) {
            return "Directory name must not start with '-'."
        }
        for (ch in name) {
            if (ch in FORBIDDEN_CHARS || ch.code < 0x20 || ch.code == 0x7F || ch.isISOControl()) {
                return "Directory name contains a disallowed character."
            }
        }
        if (name.toByteArray(Charsets.UTF_8).size > MAX_UTF8_BYTES) {
            return "Directory name exceeds $MAX_UTF8_BYTES UTF-8 bytes."
        }
        return null
    }

    fun isValid(name: String): Boolean = unsafeReason(name) == null

    fun validate(name: String): String {
        val reason = unsafeReason(name)
        if (reason != null) {
            throw IllegalArgumentException(reason)
        }
        return name
    }
}

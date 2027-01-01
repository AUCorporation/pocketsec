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

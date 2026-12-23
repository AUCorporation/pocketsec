package com.aucorp.pocketsec.data.files

import android.content.Context
import android.net.Uri
import com.aucorp.pocketsec.core.files.ImportedFileResult
import com.aucorp.pocketsec.core.files.SafeFileImporter
import com.aucorp.pocketsec.domain.model.FilePickerMode
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.nio.file.FileVisitResult
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.SimpleFileVisitor
import java.nio.file.attribute.BasicFileAttributes

/**
 * Unified descriptor for user-imported and bundled Alpine wordlists displayed in UI pickers
 * and the Logs & System wordlist manager.
 */
data class ManagedWordlist(
    val name: String,
    val guestPath: String,
    val sizeBytes: Long,
    val isDeletable: Boolean,
    val isUserImported: Boolean,
)

/**
 * Serialized repository managing workspace ephemeral imports, persistent user wordlists,
 * and read-only bundled wordlists under app-private Alpine `rootfs/`.
 */
class WorkspaceFileRepository(
    private val rootfsDir: File,
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val onStorageChanged: (() -> Unit)? = null,
) {
    private val ioMutex = Mutex()

    private val _wordlists = MutableStateFlow<List<ManagedWordlist>>(emptyList())
    val wordlists: StateFlow<List<ManagedWordlist>> = _wordlists.asStateFlow()

    /**
     * Scans user-imported wordlists (`/work/wordlists/user/`) followed by bundled wordlists
     * (`/usr/share/wordlists/`) without ever following symbolic links.
     */
    suspend fun refreshWordlists(): List<ManagedWordlist> = withContext(ioDispatcher) {
        ioMutex.withLock {
            refreshWordlistsLocked()
        }
    }

    /**
     * Imports an Android SAF document [uri] according to [mode], updating wordlists and storage metrics.
     */
    suspend fun importFromUri(
        context: Context,
        mode: FilePickerMode,
        toolId: String,
        uri: Uri,
    ): ImportedFileResult = withContext(ioDispatcher) {
        ioMutex.withLock {
            val result = SafeFileImporter.importFromUri(
                context = context,
                rootfsDir = rootfsDir,
                mode = mode,
                toolId = toolId,
                uri = uri,
            )
            if (mode == FilePickerMode.PERSISTENT_WORDLIST) {
                refreshWordlistsLocked()
            }
            onStorageChanged?.invoke()
            result
        }
    }

    /**
     * Pure JVM-testable stream import equivalent of [importFromUri].
     */
    suspend fun importFromStream(
        mode: FilePickerMode,
        toolId: String,
        rawFileName: String?,
        inputStream: InputStream,
        maxBytes: Long = SafeFileImporter.MAX_IMPORT_BYTES,
    ): ImportedFileResult = withContext(ioDispatcher) {
        ioMutex.withLock {
            val result = when (mode) {
                FilePickerMode.EPHEMERAL -> SafeFileImporter.importEphemeral(
                    rootfsDir = rootfsDir,
                    toolId = toolId,
                    rawFileName = rawFileName,
                    inputStream = inputStream,
                    maxBytes = maxBytes,
                )

                FilePickerMode.PERSISTENT_WORDLIST -> SafeFileImporter.importPersistentWordlist(
                    rootfsDir = rootfsDir,
                    rawFileName = rawFileName,
                    inputStream = inputStream,
                    maxBytes = maxBytes,
                )
            }
            if (mode == FilePickerMode.PERSISTENT_WORDLIST) {
                refreshWordlistsLocked()
            }
            onStorageChanged?.invoke()
            result
        }
    }

    /**
     * Deletes a single user-imported wordlist strictly confined to `/work/wordlists/user/`.
     *
     * Refuses bundled `/usr/share/wordlists/` paths, traversal attempts, and symbolic links.
     */
    suspend fun deleteUserWordlist(guestPath: String): Boolean = withContext(ioDispatcher) {
        ioMutex.withLock {
            if (!guestPath.startsWith(USER_WORDLIST_GUEST_PREFIX)) {
                return@withLock false
            }
            val fileName = guestPath.removePrefix(USER_WORDLIST_GUEST_PREFIX)
            if (fileName.isBlank() ||
                fileName.contains('/') ||
                fileName.contains('\\') ||
                fileName.contains("..") ||
                fileName.contains('\u0000') ||
                !SAFE_FILE_NAME_REGEX.matches(fileName)
            ) {
                return@withLock false
            }

            val userDir = resolveExistingNonSymlinkSubdir(listOf("work", "wordlists", "user"))
                ?: return@withLock false
            val rawTarget = File(userDir, fileName)
            val rawPath = rawTarget.toPath()
            if (Files.isSymbolicLink(rawPath)) {
                return@withLock false
            }
            val canonicalTarget = runCatching { rawTarget.canonicalFile }.getOrNull() ?: return@withLock false
            if (!canonicalTarget.path.startsWith(userDir.path + File.separator)) {
                return@withLock false
            }
            val targetPath = canonicalTarget.toPath()
            if (!Files.isRegularFile(targetPath, LinkOption.NOFOLLOW_LINKS)) {
                return@withLock false
            }

            val deleted = runCatching { Files.deleteIfExists(targetPath) }.getOrDefault(false)
            if (deleted) {
                refreshWordlistsLocked()
                onStorageChanged?.invoke()
            }
            deleted
        }
    }

    /**
     * Cleans up leftover ephemeral target copies under `/work/.ephemeral/` on app startup.
     */
    suspend fun cleanupEphemeralOnStartup(): Int = withContext(ioDispatcher) {
        ioMutex.withLock {
            val count = SafeFileImporter.cleanupAllEphemeral(rootfsDir)
            if (count > 0) {
                onStorageChanged?.invoke()
            }
            count
        }
    }

    private fun refreshWordlistsLocked(): List<ManagedWordlist> {
        val userWordlists = scanUserWordlists()
        val bundledWordlists = scanBundledWordlists()
        val combined = userWordlists + bundledWordlists
        _wordlists.value = combined
        return combined
    }

    private fun scanUserWordlists(): List<ManagedWordlist> {
        val userDir = resolveExistingNonSymlinkSubdir(listOf("work", "wordlists", "user"))
            ?: return emptyList()
        val entries = userDir.listFiles() ?: return emptyList()
        return entries
            .mapNotNull { file ->
                val path = file.toPath()
                if (Files.isSymbolicLink(path) || !Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)) {
                    return@mapNotNull null
                }
                val name = file.name
                if (!SAFE_FILE_NAME_REGEX.matches(name) || name.contains("..")) {
                    return@mapNotNull null
                }
                val size = runCatching { Files.size(path) }.getOrDefault(0L)
                ManagedWordlist(
                    name = name,
                    guestPath = "$USER_WORDLIST_GUEST_PREFIX$name",
                    sizeBytes = size,
                    isDeletable = true,
                    isUserImported = true,
                )
            }
            .sortedBy { it.name.lowercase() }
    }

    private fun scanBundledWordlists(): List<ManagedWordlist> {
        val bundledRoot = resolveExistingNonSymlinkSubdir(listOf("usr", "share", "wordlists"))
            ?: return emptyList()
        val bundledRootPath = bundledRoot.toPath()
        val collected = mutableListOf<ManagedWordlist>()

        runCatching {
            Files.walkFileTree(
                bundledRootPath,
                object : SimpleFileVisitor<Path>() {
                    override fun preVisitDirectory(dir: Path, attrs: BasicFileAttributes): FileVisitResult {
                        if (dir != bundledRootPath && attrs.isSymbolicLink) {
                            return FileVisitResult.SKIP_SUBTREE
                        }
                        return if (collected.size >= MAX_BUNDLED_WORDLISTS) {
                            FileVisitResult.TERMINATE
                        } else {
                            FileVisitResult.CONTINUE
                        }
                    }

                    override fun visitFile(file: Path, attrs: BasicFileAttributes): FileVisitResult {
                        if (collected.size >= MAX_BUNDLED_WORDLISTS) {
                            return FileVisitResult.TERMINATE
                        }
                        if (!attrs.isRegularFile || attrs.isSymbolicLink) {
                            return FileVisitResult.CONTINUE
                        }
                        val fileName = file.fileName?.toString() ?: return FileVisitResult.CONTINUE
                        val ext = fileName.substringAfterLast('.', "").lowercase()
                        if (ext !in BUNDLED_WORDLIST_EXTENSIONS) {
                            return FileVisitResult.CONTINUE
                        }
                        val relPath = bundledRootPath.relativize(file).toString().replace('\\', '/')
                        collected.add(
                            ManagedWordlist(
                                name = relPath,
                                guestPath = "$BUNDLED_WORDLIST_GUEST_PREFIX$relPath",
                                sizeBytes = attrs.size(),
                                isDeletable = false,
                                isUserImported = false,
                            )
                        )
                        return FileVisitResult.CONTINUE
                    }

                    override fun visitFileFailed(file: Path, exc: IOException): FileVisitResult {
                        return FileVisitResult.CONTINUE
                    }
                }
            )
        }

        return collected.sortedBy { it.guestPath.lowercase() }
    }

    private fun resolveExistingNonSymlinkSubdir(segments: List<String>): File? {
        val rootPath = rootfsDir.toPath()
        if (!Files.exists(rootPath, LinkOption.NOFOLLOW_LINKS) ||
            Files.isSymbolicLink(rootPath) ||
            !Files.isDirectory(rootPath, LinkOption.NOFOLLOW_LINKS)
        ) {
            return null
        }
        val canonicalRootfs = runCatching { rootfsDir.canonicalFile }.getOrNull() ?: return null
        val rootPrefix = canonicalRootfs.path + File.separator
        var current = canonicalRootfs

        for (segment in segments) {
            val next = File(current, segment)
            val nextPath = next.toPath()
            if (!Files.exists(nextPath, LinkOption.NOFOLLOW_LINKS) ||
                Files.isSymbolicLink(nextPath) ||
                !Files.isDirectory(nextPath, LinkOption.NOFOLLOW_LINKS)
            ) {
                return null
            }
            val canonicalNext = runCatching { next.canonicalFile }.getOrNull() ?: return null
            if (!canonicalNext.path.startsWith(rootPrefix)) {
                return null
            }
            current = canonicalNext
        }
        return current
    }

    companion object {
        const val USER_WORDLIST_GUEST_PREFIX: String = "/${SafeFileImporter.USER_WORDLISTS_REL}/"
        const val BUNDLED_WORDLIST_GUEST_PREFIX: String = "/usr/share/wordlists/"
        private const val MAX_BUNDLED_WORDLISTS: Int = 200
        private val BUNDLED_WORDLIST_EXTENSIONS = setOf("txt", "lst", "dic")
        private val SAFE_FILE_NAME_REGEX = Regex("^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")
    }
}

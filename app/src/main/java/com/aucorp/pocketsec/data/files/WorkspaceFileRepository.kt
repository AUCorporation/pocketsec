package com.aucorp.pocketsec.data.files

import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import com.aucorp.pocketsec.core.explorer.RemoteFileExplorerCaps
import com.aucorp.pocketsec.core.explorer.RemoteUploadNameResolver
import com.aucorp.pocketsec.core.explorer.RemoteUploadSidecar
import com.aucorp.pocketsec.core.explorer.RemoteUploadTooLargeException
import com.aucorp.pocketsec.core.files.ImportedFileResult
import com.aucorp.pocketsec.core.files.SafeFileImporter
import com.aucorp.pocketsec.domain.model.FilePickerMode
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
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
 * Unified descriptor for user-imported and bundled Alpine wordlists displayed in UI pickers,
 * Resource Detail views, and the Logs & System wordlist manager.
 */
data class ManagedWordlist(
    val name: String,
    val guestPath: String,
    val sizeBytes: Long,
    val isDeletable: Boolean,
    val isUserImported: Boolean,
    val packId: String? = null,
    val packName: String? = null,
) {
    val isCustom: Boolean get() = isUserImported
    val displayName: String get() = name
    val containerPath: String get() = guestPath
}

/**
 * Grouped view of bundled wordlists belonging to a single installed wordlist pack.
 */
data class WordlistPackGroup(
    val packId: String,
    val packName: String,
    val wordlists: List<ManagedWordlist>,
)

/**
 * Result of staging a user-selected SAF document into a confined `0600` upload sidecar alongside
 * its validated remote target filename.
 */
data class StagedRemoteUpload(
    val sidecar: RemoteUploadSidecar,
    val remoteFileName: String,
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
     * Returns currently loaded bundled wordlists belonging to [packId], sorted root-files-first.
     */
    fun listPackWordlists(packId: String): List<ManagedWordlist> {
        return _wordlists.value.filter { !it.isUserImported && it.packId == packId }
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
     * Stages an Android SAF document [uri] into a confined `0600` temporary upload sidecar under
     * `<rootfs>/tmp/pocketsec-upload-<uuid>.tmp` enforcing [maxBytes] (25 MiB default) without
     * holding [ioMutex] across subsequent network operations.
     */
    suspend fun stageRemoteUploadFromUri(
        context: Context,
        uri: Uri,
        validateRemoteFileName: (String) -> String,
        maxBytes: Long = RemoteFileExplorerCaps.MAX_UPLOAD_BYTES,
        onStaged: ((StagedRemoteUpload) -> Unit)? = null,
    ): StagedRemoteUpload = withContext(ioDispatcher) {
        val ctx = coroutineContext
        if (!ctx.isActive) {
            throw CancellationException("Upload staging cancelled.")
        }

        val resolver = context.contentResolver
        var displayName: String? = null
        var reportedSizeBytes: Long? = null

        runCatching {
            resolver.query(
                uri,
                arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE),
                null,
                null,
                null,
            )?.use { cursor ->
                if (cursor.moveToFirst()) {
                    val nameIdx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    if (nameIdx >= 0 && !cursor.isNull(nameIdx)) {
                        displayName = cursor.getString(nameIdx)
                    }
                    val sizeIdx = cursor.getColumnIndex(OpenableColumns.SIZE)
                    if (sizeIdx >= 0 && !cursor.isNull(sizeIdx)) {
                        val size = cursor.getLong(sizeIdx)
                        if (size >= 0L) {
                            reportedSizeBytes = size
                        }
                    }
                }
            }
        }

        val remoteFileName = RemoteUploadNameResolver.extractAndValidateBaseName(
            rawDisplayName = displayName,
            fallbackUriSegment = uri.lastPathSegment,
            validateSegment = validateRemoteFileName,
        )

        val sizeSnapshot = reportedSizeBytes
        if (sizeSnapshot != null && sizeSnapshot > maxBytes) {
            val mib = maxBytes / (1024L * 1024L)
            val msg = if (mib > 0L && maxBytes % (1024L * 1024L) == 0L) {
                "Selected file exceeds maximum upload limit ($mib MiB)."
            } else {
                "Selected file exceeds maximum upload limit ($maxBytes bytes)."
            }
            throw RemoteUploadTooLargeException(maxBytes = maxBytes, message = msg)
        }

        if (!ctx.isActive) {
            throw CancellationException("Upload staging cancelled.")
        }

        val inputStream = try {
            resolver.openInputStream(uri)
        } catch (e: SecurityException) {
            throw IOException("Permission denied while opening selected document.", e)
        } catch (e: IOException) {
            throw e
        } ?: throw IOException("Unable to open selected document for upload.")

        val sidecar = inputStream.use { stream ->
            RemoteUploadSidecar.stageFromStream(
                rootfsDir = rootfsDir,
                inputStream = stream,
                reportedSizeBytes = sizeSnapshot,
                maxBytes = maxBytes,
                isCancelled = { !ctx.isActive },
            )
        }

        if (!ctx.isActive) {
            sidecar.cleanup()
            throw CancellationException("Upload staging cancelled.")
        }

        val result = StagedRemoteUpload(
            sidecar = sidecar,
            remoteFileName = remoteFileName,
        )
        try {
            onStaged?.invoke(result)
        } catch (t: Throwable) {
            sidecar.cleanup()
            throw t
        }
        result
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
        val perPack = LinkedHashMap<String, MutableList<ManagedWordlist>>()
        var totalCollected = 0

        runCatching {
            Files.newDirectoryStream(bundledRootPath).use { rootStream ->
                val topLevelEntries = rootStream.toList().sortedBy { it.fileName?.toString()?.lowercase().orEmpty() }
                for (entry in topLevelEntries) {
                    if (totalCollected >= MAX_BUNDLED_WORDLISTS) break
                    if (Files.isSymbolicLink(entry)) continue

                    if (Files.isRegularFile(entry, LinkOption.NOFOLLOW_LINKS)) {
                        val fileName = entry.fileName?.toString() ?: continue
                        val size = runCatching { Files.size(entry) }.getOrDefault(0L)
                        if (!isAllowedBundledWordlistFile(fileName, size, inDedicatedWordlistsDir = false)) {
                            continue
                        }
                        val packId = DEFAULT_BUNDLED_PACK_ID
                        val packName = resolvePackDisplayName(packId)
                        perPack.getOrPut(packId) { mutableListOf() }.add(
                            ManagedWordlist(
                                name = fileName,
                                guestPath = "$BUNDLED_WORDLIST_GUEST_PREFIX$fileName",
                                sizeBytes = size,
                                isDeletable = false,
                                isUserImported = false,
                                packId = packId,
                                packName = packName,
                            )
                        )
                        totalCollected += 1
                    } else if (Files.isDirectory(entry, LinkOption.NOFOLLOW_LINKS)) {
                        val packId = entry.fileName?.toString() ?: continue
                        if (packId.startsWith(".") || packId.lowercase() in EXCLUDED_BUNDLED_DIRS) continue
                        val packName = resolvePackDisplayName(packId)
                        val dedicatedDirs = findDedicatedWordlistsDirs(entry)
                        val scanRoots = if (dedicatedDirs.isNotEmpty()) {
                            dedicatedDirs.map { it to true }
                        } else {
                            listOf(entry to false)
                        }
                        val packBucket = perPack.getOrPut(packId) { mutableListOf() }
                        for ((scanRoot, inDedicated) in scanRoots) {
                            if (totalCollected >= MAX_BUNDLED_WORDLISTS) break
                            totalCollected += walkPackRoot(
                                bundledRootPath = bundledRootPath,
                                scanRoot = scanRoot,
                                packId = packId,
                                packName = packName,
                                inDedicatedWordlistsDir = inDedicated,
                                remainingCapacity = MAX_BUNDLED_WORDLISTS - totalCollected,
                                outList = packBucket,
                            )
                        }
                    }
                }
            }
        }

        return perPack.entries
            .filter { it.value.isNotEmpty() }
            .sortedBy { resolvePackDisplayName(it.key).lowercase() }
            .flatMap { (_, items) -> items.sortedWith(WORDLIST_DISPLAY_COMPARATOR) }
    }

    private fun findDedicatedWordlistsDirs(packDir: Path): List<Path> {
        val dedicated = mutableListOf<Path>()
        val directWordlists = packDir.resolve("wordlists")
        if (!Files.isSymbolicLink(directWordlists) &&
            Files.isDirectory(directWordlists, LinkOption.NOFOLLOW_LINKS)
        ) {
            dedicated.add(directWordlists)
            return dedicated
        }

        runCatching {
            Files.newDirectoryStream(packDir).use { stream ->
                val subdirs = stream.toList().sortedBy { it.fileName?.toString()?.lowercase().orEmpty() }
                for (child in subdirs) {
                    if (Files.isSymbolicLink(child) || !Files.isDirectory(child, LinkOption.NOFOLLOW_LINKS)) {
                        continue
                    }
                    val childName = child.fileName?.toString()?.lowercase() ?: continue
                    if (childName.startsWith(".") || childName in EXCLUDED_BUNDLED_DIRS) continue
                    val nested = child.resolve("wordlists")
                    if (!Files.isSymbolicLink(nested) &&
                        Files.isDirectory(nested, LinkOption.NOFOLLOW_LINKS)
                    ) {
                        dedicated.add(nested)
                    }
                }
            }
        }
        return dedicated
    }

    private fun walkPackRoot(
        bundledRootPath: Path,
        scanRoot: Path,
        packId: String,
        packName: String,
        inDedicatedWordlistsDir: Boolean,
        remainingCapacity: Int,
        outList: MutableList<ManagedWordlist>,
    ): Int {
        if (remainingCapacity <= 0) return 0
        var added = 0
        runCatching {
            Files.walkFileTree(
                scanRoot,
                object : SimpleFileVisitor<Path>() {
                    override fun preVisitDirectory(dir: Path, attrs: BasicFileAttributes): FileVisitResult {
                        if (added >= remainingCapacity) return FileVisitResult.TERMINATE
                        if (dir == scanRoot) return FileVisitResult.CONTINUE
                        if (attrs.isSymbolicLink) return FileVisitResult.SKIP_SUBTREE
                        val dirNameLower = dir.fileName?.toString()?.lowercase() ?: return FileVisitResult.SKIP_SUBTREE
                        if (dirNameLower.startsWith(".") || dirNameLower in EXCLUDED_BUNDLED_DIRS) {
                            return FileVisitResult.SKIP_SUBTREE
                        }
                        return FileVisitResult.CONTINUE
                    }

                    override fun visitFile(file: Path, attrs: BasicFileAttributes): FileVisitResult {
                        if (added >= remainingCapacity) return FileVisitResult.TERMINATE
                        if (!attrs.isRegularFile || attrs.isSymbolicLink) return FileVisitResult.CONTINUE
                        val fileName = file.fileName?.toString() ?: return FileVisitResult.CONTINUE
                        if (!isAllowedBundledWordlistFile(fileName, attrs.size(), inDedicatedWordlistsDir)) {
                            return FileVisitResult.CONTINUE
                        }
                        val displayRel = scanRoot.relativize(file).toString().replace('\\', '/')
                        val fullRel = bundledRootPath.relativize(file).toString().replace('\\', '/')
                        outList.add(
                            ManagedWordlist(
                                name = displayRel,
                                guestPath = "$BUNDLED_WORDLIST_GUEST_PREFIX$fullRel",
                                sizeBytes = attrs.size(),
                                isDeletable = false,
                                isUserImported = false,
                                packId = packId,
                                packName = packName,
                            )
                        )
                        added += 1
                        return FileVisitResult.CONTINUE
                    }

                    override fun visitFileFailed(file: Path, exc: IOException): FileVisitResult {
                        return FileVisitResult.CONTINUE
                    }
                }
            )
        }
        return added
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
        private const val DEFAULT_BUNDLED_PACK_ID: String = "bundled"
        private const val MAX_BUNDLED_WORDLISTS: Int = 500
        private val BUNDLED_WORDLIST_EXTENSIONS = setOf("txt", "lst", "dic", "wordlist")
        private val SAFE_FILE_NAME_REGEX = Regex("^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")

        private val KNOWN_PACK_DISPLAY_NAMES: Map<String, String> = mapOf(
            "ctf-mini-wordlists" to "CTF Mini Wordlists",
            DEFAULT_BUNDLED_PACK_ID to "Bundled Wordlists",
        )

        private val EXCLUDED_BUNDLED_DIRS: Set<String> = setOf(
            "docs",
            "doc",
            "src",
            "source",
            "man",
            "test",
            "tests",
            ".git",
            ".github",
            "m4",
            "autom4te.cache",
            "build",
            "debian",
            "utils",
            "web2dic",
        )

        private val EXCLUDED_BUNDLED_FILENAME_PREFIXES: List<String> = listOf(
            "README",
            "LICENSE",
            "LICENCE",
            "COPYING",
            "FAQ",
            "TODO",
            "CHANGES",
            "CHANGELOG",
            "INSTALL",
            "AUTHORS",
            "NEWS",
            "NOTICE",
            "PATENTS",
            "HISTORY",
            "VERSION",
            "MAKEFILE",
            "CONFIGURE",
            "ACLOCAL",
            "LTMAIN",
            "CONFIG.",
        )

        private val EXCLUDED_BUNDLED_EXACT_FILENAMES: Set<String> = setOf(
            "DEPCOMP",
            "MISSING",
            "INSTALL-SH",
            "COMPILE",
            "TEST-DRIVER",
        )

        private val EXCLUDED_BUNDLED_EXTENSIONS: Set<String> = setOf(
            "c", "h", "cc", "cpp", "hpp", "o", "a", "so",
            "am", "in", "m4", "sh", "bash", "py", "pl", "rb",
            "md", "markdown", "rst", "html", "htm", "xml", "json", "yaml", "yml", "toml",
            "ini", "cfg", "conf", "mk",
            "1", "2", "3", "5", "7", "8",
            "pdf", "png", "jpg", "gif",
            "gz", "tar", "zip", "bz2", "xz",
            "patch", "diff", "log",
        )

        private val WORDLIST_DISPLAY_COMPARATOR: Comparator<ManagedWordlist> = Comparator { a, b ->
            val aHasSlash = '/' in a.displayName
            val bHasSlash = '/' in b.displayName
            if (aHasSlash != bHasSlash) {
                if (!aHasSlash) -1 else 1
            } else {
                a.displayName.lowercase().compareTo(b.displayName.lowercase())
            }
        }

        fun filterCustomWordlists(wordlists: List<ManagedWordlist>): List<ManagedWordlist> {
            return wordlists.filter { it.isUserImported }
        }

        fun groupBundledWordlists(wordlists: List<ManagedWordlist>): List<WordlistPackGroup> {
            val grouped = LinkedHashMap<String, MutableList<ManagedWordlist>>()
            val packNames = HashMap<String, String>()
            for (wl in wordlists) {
                if (wl.isUserImported) continue
                val packId = wl.packId ?: DEFAULT_BUNDLED_PACK_ID
                val packName = wl.packName ?: resolvePackDisplayName(packId)
                packNames.putIfAbsent(packId, packName)
                grouped.getOrPut(packId) { mutableListOf() }.add(wl)
            }
            return grouped.entries
                .map { (packId, items) ->
                    WordlistPackGroup(
                        packId = packId,
                        packName = packNames[packId] ?: resolvePackDisplayName(packId),
                        wordlists = items.sortedWith(WORDLIST_DISPLAY_COMPARATOR),
                    )
                }
                .sortedBy { it.packName.lowercase() }
        }

        fun resolvePackDisplayName(packId: String): String {
            KNOWN_PACK_DISPLAY_NAMES[packId]?.let { return it }
            return packId
                .split('-', '_')
                .filter { it.isNotEmpty() }
                .joinToString(" ") { part ->
                    part.replaceFirstChar { ch ->
                        if (ch.isLowerCase()) ch.titlecase() else ch.toString()
                    }
                }
                .ifEmpty { packId }
        }

        internal fun isAllowedBundledWordlistFile(
            fileName: String,
            sizeBytes: Long,
            inDedicatedWordlistsDir: Boolean,
        ): Boolean {
            if (fileName.isBlank() || fileName.startsWith(".")) return false
            val upper = fileName.uppercase()
            if (upper in EXCLUDED_BUNDLED_EXACT_FILENAMES) return false
            if (EXCLUDED_BUNDLED_FILENAME_PREFIXES.any { upper.startsWith(it) }) return false

            val dotIdx = fileName.lastIndexOf('.')
            return if (dotIdx > 0) {
                val ext = fileName.substring(dotIdx + 1).lowercase()
                ext !in EXCLUDED_BUNDLED_EXTENSIONS && ext in BUNDLED_WORDLIST_EXTENSIONS
            } else {
                inDedicatedWordlistsDir && sizeBytes > 0L
            }
        }
    }
}

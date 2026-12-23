package com.aucorp.pocketsec.core.files

import android.content.ContentResolver
import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import com.aucorp.pocketsec.domain.model.FilePickerMode
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.FileVisitResult
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.SimpleFileVisitor
import java.nio.file.StandardCopyOption
import java.nio.file.attribute.BasicFileAttributes

/**
 * Typed exceptions thrown when importing user-selected files into the Alpine workspace fails.
 */
sealed class FileImportException(
    message: String,
    cause: Throwable? = null,
) : IOException(message, cause) {
    class FileTooLargeException(val maxBytes: Long, message: String) : FileImportException(message)
    class InvalidDestinationException(message: String) : FileImportException(message)
    class InvalidToolIdException(message: String) : FileImportException(message)
    class UnreadableSourceException(message: String, cause: Throwable? = null) : FileImportException(message, cause)
}

/**
 * Metadata describing a file safely imported into app-private Alpine workspace storage.
 */
data class ImportedFileResult(
    val hostFile: File,
    val guestPath: String,
    val sanitizedName: String,
    val sizeBytes: Long,
)

/**
 * Security-hardened streaming importer for Android SAF (`ACTION_OPEN_DOCUMENT`) files.
 *
 * Enforces:
 * - Zero storage permissions (operates solely on SAF streams into app-private `rootfs/work/`).
 * - Strict filename sanitization (`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`).
 * - Hard 50 MiB streaming cap with 8 KiB buffer and immediate `.part` deletion on overflow/error.
 * - Non-symlink path confinement at every directory segment.
 * - Ephemeral auto-cleanup per tool and startup sweep, plus collision-safe persistent wordlists.
 */
object SafeFileImporter {

    const val MAX_IMPORT_BYTES: Long = 50L * 1024L * 1024L
    const val STREAM_BUFFER_BYTES: Int = 8 * 1024
    const val EPHEMERAL_ROOT_REL: String = "work/.ephemeral"
    const val USER_WORDLISTS_REL: String = "work/wordlists/user"

    private const val MAX_FILENAME_LENGTH: Int = 64
    private const val MAX_EXTENSION_LENGTH: Int = 16
    private const val MAX_COLLISION_ATTEMPTS: Int = 10_000

    private val TOOL_ID_REGEX = Regex("^[a-z0-9-]+$")
    private val SAFE_FILENAME_REGEX = Regex("^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")
    private val SAFE_EXTENSION_REGEX = Regex("^[a-zA-Z0-9]+$")
    private val DISALLOWED_BASE_CHARS = Regex("[^a-zA-Z0-9._-]")

    /**
     * Sanitizes any untrusted display name into a strictly safe single filename matching
     * `^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$` without path separators, traversal, or leading dashes/dots.
     */
    fun sanitizeFileName(
        rawName: String?,
        fallbackBase: String = "imported_file",
    ): String {
        val safeFallback = if (SAFE_FILENAME_REGEX.matches(fallbackBase) && !fallbackBase.contains("..")) {
            fallbackBase
        } else {
            "imported_file"
        }
        if (rawName.isNullOrBlank()) return safeFallback

        val leaf = rawName
            .substringAfterLast('/')
            .substringAfterLast('\\')
            .trim()
        if (leaf.isEmpty()) return safeFallback

        val lastDot = leaf.lastIndexOf('.')
        val rawBase: String
        val safeExt: String
        if (lastDot > 0 && lastDot < leaf.length - 1) {
            val candidateExt = leaf.substring(lastDot + 1)
            if (candidateExt.length <= MAX_EXTENSION_LENGTH && SAFE_EXTENSION_REGEX.matches(candidateExt)) {
                rawBase = leaf.substring(0, lastDot)
                safeExt = candidateExt
            } else {
                rawBase = leaf
                safeExt = ""
            }
        } else {
            rawBase = leaf
            safeExt = ""
        }

        var cleanedBase = DISALLOWED_BASE_CHARS.replace(rawBase, "_")
        while (cleanedBase.contains("..")) {
            cleanedBase = cleanedBase.replace("..", "_")
        }
        cleanedBase = cleanedBase.trimStart('.', '-', '_').trimEnd('.')

        val candidate = if (safeExt.isNotEmpty()) {
            val maxBaseLen = MAX_FILENAME_LENGTH - 1 - safeExt.length
            val truncatedBase = cleanedBase.take(maxBaseLen).trimEnd('.')
            val finalBase = truncatedBase.ifEmpty { safeFallback.take(maxBaseLen) }
            "$finalBase.$safeExt"
        } else {
            cleanedBase.take(MAX_FILENAME_LENGTH).ifEmpty { safeFallback }
        }

        return if (SAFE_FILENAME_REGEX.matches(candidate) && !candidate.contains("..")) {
            candidate
        } else {
            safeFallback
        }
    }

    /**
     * Imports a single target file into `<rootfs>/work/.ephemeral/<toolId>/`, automatically
     * removing any prior ephemeral files for [toolId] first.
     */
    fun importEphemeral(
        rootfsDir: File,
        toolId: String,
        rawFileName: String?,
        inputStream: InputStream,
        maxBytes: Long = MAX_IMPORT_BYTES,
    ): ImportedFileResult {
        require(maxBytes > 0L) { "maxBytes must be positive." }
        if (!TOOL_ID_REGEX.matches(toolId)) {
            throw FileImportException.InvalidToolIdException("Invalid toolId '$toolId'.")
        }

        val toolDir = ensureConfinedNonSymlinkSubdir(rootfsDir, listOf("work", ".ephemeral", toolId))
        clearDirectoryContentsSafely(toolDir)

        val sanitizedName = sanitizeFileName(rawFileName, fallbackBase = "${toolId}_input")
        val (hostFile, bytesWritten) = streamIntoDirectory(
            inputStream = inputStream,
            targetDir = toolDir,
            finalName = sanitizedName,
            maxBytes = maxBytes,
        )

        return ImportedFileResult(
            hostFile = hostFile,
            guestPath = "/$EPHEMERAL_ROOT_REL/$toolId/$sanitizedName",
            sanitizedName = sanitizedName,
            sizeBytes = bytesWritten,
        )
    }

    /**
     * Imports a reusable wordlist into `<rootfs>/work/wordlists/user/` with collision-safe naming.
     */
    fun importPersistentWordlist(
        rootfsDir: File,
        rawFileName: String?,
        inputStream: InputStream,
        maxBytes: Long = MAX_IMPORT_BYTES,
    ): ImportedFileResult {
        require(maxBytes > 0L) { "maxBytes must be positive." }

        val userDir = ensureConfinedNonSymlinkSubdir(rootfsDir, listOf("work", "wordlists", "user"))
        val baseSanitized = sanitizeFileName(rawFileName, fallbackBase = "imported_wordlist")
        val uniqueName = resolveCollisionFreeName(userDir, baseSanitized)

        val (hostFile, bytesWritten) = streamIntoDirectory(
            inputStream = inputStream,
            targetDir = userDir,
            finalName = uniqueName,
            maxBytes = maxBytes,
        )

        return ImportedFileResult(
            hostFile = hostFile,
            guestPath = "/$USER_WORDLISTS_REL/$uniqueName",
            sanitizedName = uniqueName,
            sizeBytes = bytesWritten,
        )
    }

    /**
     * Recursively removes all files and tool subdirectories under `<rootfs>/work/.ephemeral/`
     * without ever following symbolic links.
     */
    fun cleanupAllEphemeral(rootfsDir: File): Int {
        if (!rootfsDir.isDirectory || Files.isSymbolicLink(rootfsDir.toPath())) return 0
        val canonicalRootfs = runCatching { rootfsDir.canonicalFile }.getOrNull() ?: return 0

        val workDir = File(canonicalRootfs, "work")
        if (!isExistingNonSymlinkDir(workDir, canonicalRootfs)) return 0

        val ephemeralDir = File(workDir.canonicalFile, ".ephemeral")
        if (!isExistingNonSymlinkDir(ephemeralDir, canonicalRootfs)) return 0

        return clearDirectoryContentsSafely(ephemeralDir.canonicalFile)
    }

    /**
     * Queries Android SAF [OpenableColumns.DISPLAY_NAME] for [uri], falling back to last path segment.
     */
    fun resolveDisplayName(contentResolver: ContentResolver, uri: Uri): String? {
        val queried = runCatching {
            contentResolver.query(
                uri,
                arrayOf(OpenableColumns.DISPLAY_NAME),
                null,
                null,
                null,
            )?.use { cursor ->
                if (cursor.moveToFirst()) {
                    val index = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    if (index >= 0) cursor.getString(index) else null
                } else {
                    null
                }
            }
        }.getOrNull()

        return queried?.takeIf { it.isNotBlank() } ?: uri.lastPathSegment
    }

    /**
     * Android SAF convenience entry point opening [uri] via [Context.getContentResolver] and
     * dispatching to [importEphemeral] or [importPersistentWordlist].
     */
    fun importFromUri(
        context: Context,
        rootfsDir: File,
        mode: FilePickerMode,
        toolId: String,
        uri: Uri,
        maxBytes: Long = MAX_IMPORT_BYTES,
    ): ImportedFileResult {
        val resolver = context.contentResolver
        val displayName = resolveDisplayName(resolver, uri)
        val inputStream = try {
            resolver.openInputStream(uri)
        } catch (e: Exception) {
            throw FileImportException.UnreadableSourceException(
                "Unable to open selected file: ${e.message ?: e::class.java.simpleName}",
                e,
            )
        } ?: throw FileImportException.UnreadableSourceException("Selected document returned an empty stream.")

        return inputStream.use { stream ->
            when (mode) {
                FilePickerMode.EPHEMERAL -> importEphemeral(
                    rootfsDir = rootfsDir,
                    toolId = toolId,
                    rawFileName = displayName,
                    inputStream = stream,
                    maxBytes = maxBytes,
                )

                FilePickerMode.PERSISTENT_WORDLIST -> importPersistentWordlist(
                    rootfsDir = rootfsDir,
                    rawFileName = displayName,
                    inputStream = stream,
                    maxBytes = maxBytes,
                )
            }
        }
    }

    private fun streamIntoDirectory(
        inputStream: InputStream,
        targetDir: File,
        finalName: String,
        maxBytes: Long,
    ): Pair<File, Long> {
        val canonicalDir = targetDir.canonicalFile
        val partFile = File(canonicalDir, ".import_${System.nanoTime()}.part")
        if (Files.isSymbolicLink(partFile.toPath())) {
            throw FileImportException.InvalidDestinationException("Temp import file is a symbolic link.")
        }

        var totalBytes = 0L
        try {
            partFile.outputStream().use { output ->
                val buffer = ByteArray(STREAM_BUFFER_BYTES)
                while (true) {
                    val read = inputStream.read(buffer)
                    if (read == -1) break
                    if (read > 0) {
                        totalBytes += read
                        if (totalBytes > maxBytes) {
                            val limitLabel = if (maxBytes >= 1024L * 1024L) {
                                "${maxBytes / (1024L * 1024L)} MB"
                            } else {
                                "$maxBytes bytes"
                            }
                            throw FileImportException.FileTooLargeException(
                                maxBytes = maxBytes,
                                message = "Selected file exceeds the $limitLabel import limit.",
                            )
                        }
                        output.write(buffer, 0, read)
                    }
                }
                output.flush()
            }

            val rawDest = File(canonicalDir, finalName)
            if (Files.isSymbolicLink(rawDest.toPath())) {
                throw FileImportException.InvalidDestinationException(
                    "Refusing to overwrite symbolic link: ${rawDest.name}"
                )
            }
            val finalFile = rawDest.canonicalFile
            val expectedPrefix = canonicalDir.path + File.separator
            if (!finalFile.path.startsWith(expectedPrefix)) {
                throw FileImportException.InvalidDestinationException(
                    "Destination '${finalFile.path}' escapes target directory."
                )
            }

            moveAtomically(partFile, finalFile)
            finalFile.setReadable(true, false)
            finalFile.setWritable(true, true)
            finalFile.setExecutable(false, false)

            return finalFile to totalBytes
        } catch (t: Throwable) {
            runCatching { Files.deleteIfExists(partFile.toPath()) }
            throw t
        }
    }

    private fun resolveCollisionFreeName(targetDir: File, sanitizedName: String): String {
        val firstCandidate = File(targetDir, sanitizedName).toPath()
        if (!Files.exists(firstCandidate, LinkOption.NOFOLLOW_LINKS) && !Files.isSymbolicLink(firstCandidate)) {
            return sanitizedName
        }

        val lastDot = sanitizedName.lastIndexOf('.')
        val base: String
        val ext: String
        if (lastDot > 0 && lastDot < sanitizedName.length - 1) {
            base = sanitizedName.substring(0, lastDot)
            ext = sanitizedName.substring(lastDot + 1)
        } else {
            base = sanitizedName
            ext = ""
        }

        for (index in 1..MAX_COLLISION_ATTEMPTS) {
            val suffix = "_$index"
            val extLen = if (ext.isNotEmpty()) ext.length + 1 else 0
            val maxBaseLen = (MAX_FILENAME_LENGTH - suffix.length - extLen).coerceAtLeast(1)
            val candidateBase = base.take(maxBaseLen).trimEnd('.').ifEmpty { "f" }
            val candidate = if (ext.isNotEmpty()) "$candidateBase$suffix.$ext" else "$candidateBase$suffix"
            if (!SAFE_FILENAME_REGEX.matches(candidate) || candidate.contains("..")) continue

            val path = File(targetDir, candidate).toPath()
            if (!Files.exists(path, LinkOption.NOFOLLOW_LINKS) && !Files.isSymbolicLink(path)) {
                return candidate
            }
        }

        throw FileImportException.InvalidDestinationException(
            "Unable to allocate unique filename for '$sanitizedName'."
        )
    }

    internal fun ensureConfinedNonSymlinkSubdir(
        rootfsDir: File,
        segments: List<String>,
    ): File {
        val rootPath = rootfsDir.toPath()
        if (!Files.exists(rootPath, LinkOption.NOFOLLOW_LINKS) ||
            Files.isSymbolicLink(rootPath) ||
            !Files.isDirectory(rootPath, LinkOption.NOFOLLOW_LINKS)
        ) {
            throw FileImportException.InvalidDestinationException(
                "Alpine rootfs directory is not ready at ${rootfsDir.path}."
            )
        }

        val canonicalRootfs = rootfsDir.canonicalFile
        val rootPrefix = canonicalRootfs.path + File.separator
        var current = canonicalRootfs

        for (segment in segments) {
            val next = File(current, segment)
            val nextPath = next.toPath()
            if (Files.isSymbolicLink(nextPath)) {
                throw FileImportException.InvalidDestinationException(
                    "Refusing to traverse symbolic link inside workspace: ${next.path}"
                )
            }
            if (Files.exists(nextPath, LinkOption.NOFOLLOW_LINKS)) {
                if (!Files.isDirectory(nextPath, LinkOption.NOFOLLOW_LINKS)) {
                    throw FileImportException.InvalidDestinationException(
                        "Expected directory but found regular file at ${next.path}"
                    )
                }
            } else if (!next.mkdir()) {
                throw FileImportException.InvalidDestinationException(
                    "Failed to create workspace directory: ${next.path}"
                )
            }

            val canonicalNext = next.canonicalFile
            if (!canonicalNext.path.startsWith(rootPrefix)) {
                throw FileImportException.InvalidDestinationException(
                    "Workspace path '${canonicalNext.path}' escapes rootfs."
                )
            }
            current = canonicalNext
        }

        return current
    }

    private fun isExistingNonSymlinkDir(dir: File, canonicalRootfs: File): Boolean {
        val path = dir.toPath()
        if (!Files.exists(path, LinkOption.NOFOLLOW_LINKS) ||
            Files.isSymbolicLink(path) ||
            !Files.isDirectory(path, LinkOption.NOFOLLOW_LINKS)
        ) {
            return false
        }
        val canonical = runCatching { dir.canonicalFile }.getOrNull() ?: return false
        return canonical.path.startsWith(canonicalRootfs.path + File.separator)
    }

    private fun clearDirectoryContentsSafely(dir: File): Int {
        val children = dir.listFiles() ?: return 0
        var removedCount = 0
        for (child in children) {
            removedCount += deleteTreeSafely(child.toPath())
        }
        return removedCount
    }

    private fun deleteTreeSafely(rootPath: Path): Int {
        if (!Files.exists(rootPath, LinkOption.NOFOLLOW_LINKS) && !Files.isSymbolicLink(rootPath)) {
            return 0
        }
        if (Files.isSymbolicLink(rootPath) || !Files.isDirectory(rootPath, LinkOption.NOFOLLOW_LINKS)) {
            return if (runCatching { Files.deleteIfExists(rootPath) }.getOrDefault(false)) 1 else 0
        }
        var deleted = 0
        runCatching {
            Files.walkFileTree(
                rootPath,
                object : SimpleFileVisitor<Path>() {
                    override fun visitFile(file: Path, attrs: BasicFileAttributes): FileVisitResult {
                        if (runCatching { Files.deleteIfExists(file) }.getOrDefault(false)) {
                            deleted += 1
                        }
                        return FileVisitResult.CONTINUE
                    }

                    override fun visitFileFailed(file: Path, exc: IOException): FileVisitResult {
                        if (runCatching { Files.deleteIfExists(file) }.getOrDefault(false)) {
                            deleted += 1
                        }
                        return FileVisitResult.CONTINUE
                    }

                    override fun postVisitDirectory(dir: Path, exc: IOException?): FileVisitResult {
                        runCatching { Files.deleteIfExists(dir) }
                        return FileVisitResult.CONTINUE
                    }
                }
            )
        }
        return deleted
    }

    private fun moveAtomically(source: File, target: File) {
        try {
            Files.move(
                source.toPath(),
                target.toPath(),
                StandardCopyOption.REPLACE_EXISTING,
                StandardCopyOption.ATOMIC_MOVE,
            )
        } catch (_: AtomicMoveNotSupportedException) {
            Files.move(
                source.toPath(),
                target.toPath(),
                StandardCopyOption.REPLACE_EXISTING,
            )
        }
    }
}

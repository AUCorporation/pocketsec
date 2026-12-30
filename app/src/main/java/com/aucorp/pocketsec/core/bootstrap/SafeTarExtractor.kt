package com.aucorp.pocketsec.core.bootstrap

import org.apache.commons.compress.archivers.tar.TarArchiveEntry
import org.apache.commons.compress.archivers.tar.TarArchiveInputStream
import java.io.BufferedInputStream
import java.io.File
import java.io.FilterInputStream
import java.io.IOException
import java.io.InputStream
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.Paths
import java.util.zip.GZIPInputStream

/**
 * Thrown when a tar archive attempts path traversal, link escape, or exceeds safety limits.
 */
class TarSecurityException(message: String) : IOException(message)

/**
 * Summary statistics returned after a successful [SafeTarExtractor] extraction.
 */
data class ExtractionStats(
    val entriesProcessed: Int,
    val bytesExtracted: Long,
    val skippedSpecialEntries: Int,
)

/**
 * Security-hardened `.tar.gz` extractor compliant with Android API 26+ and Alpine/BusyBox rootfs layouts.
 *
 * Enforces:
 * - Strict Zip Slip / path traversal rejection.
 * - No symlink-parent traversal when creating directories, files, or links.
 * - Safe relative and optional rootfs-internal absolute symlink validation, including chained symlink escape detection.
 * - Safe hardlink target validation confined to the destination root.
 * - Device node and FIFO skipping on unprivileged Android.
 * - Entry count and total byte extraction caps against tar bombs.
 * - Owner-aware read/execute permissions without ever setting setuid/setgid bits.
 */
object SafeTarExtractor {

    const val DEFAULT_MAX_ENTRIES: Int = 50_000
    const val DEFAULT_MAX_TOTAL_BYTES: Long = 256L * 1024L * 1024L
    private const val BUFFER_SIZE = 8192
    private const val MAX_SYMLINK_HOPS = 16
    private const val NON_OWNER_READ_MASK = 0b000_100_100 // 0044 octal
    private const val EXEC_BITS_MASK = 0b001_001_001 // 0111 octal
    private const val NON_OWNER_EXEC_MASK = 0b000_001_001 // 0011 octal

    /**
     * Wraps [input] in a lightweight single-pass byte-counting [FilterInputStream] that invokes
     * [onBytesRead] with cumulative raw bytes consumed and [totalBytes].
     */
    fun wrapCountingInputStream(
        input: InputStream,
        totalBytes: Long,
        onBytesRead: (bytesRead: Long, totalBytes: Long) -> Unit,
    ): InputStream = CountingInputStream(
        input = input,
        totalBytes = totalBytes.coerceAtLeast(0L),
        onBytesRead = onBytesRead,
    )

    /**
     * Extracts [archiveFile] (`.tar.gz`) safely into [destinationDir], reporting compressed
     * archive bytes read via [onProgress].
     */
    fun extractTarGz(
        archiveFile: File,
        destinationDir: File,
        maxEntries: Int = DEFAULT_MAX_ENTRIES,
        maxTotalBytes: Long = DEFAULT_MAX_TOTAL_BYTES,
        allowAbsoluteSymlinks: Boolean = true,
        onProgress: (bytesRead: Long, totalBytes: Long) -> Unit = { _, _ -> },
    ): ExtractionStats {
        val archiveBytes = archiveFile.length().coerceAtLeast(0L)
        val stats = archiveFile.inputStream().use { rawInput ->
            val countingInput = wrapCountingInputStream(
                input = rawInput,
                totalBytes = archiveBytes,
                onBytesRead = onProgress,
            )
            extractTarGz(
                inputStream = countingInput,
                destinationDir = destinationDir,
                maxEntries = maxEntries,
                maxTotalBytes = maxTotalBytes,
                allowAbsoluteSymlinks = allowAbsoluteSymlinks,
            )
        }
        if (archiveBytes > 0L) {
            onProgress(archiveBytes, archiveBytes)
        }
        return stats
    }

    private class CountingInputStream(
        input: InputStream,
        private val totalBytes: Long,
        private val onBytesRead: (bytesRead: Long, totalBytes: Long) -> Unit,
    ) : FilterInputStream(input) {
        private var bytesRead: Long = 0L

        override fun read(): Int {
            val value = `in`.read()
            if (value != -1) {
                bytesRead += 1L
                onBytesRead(bytesRead, totalBytes)
            }
            return value
        }

        // Note: FilterInputStream.read(ByteArray) delegates to read(b, 0, b.size),
        // so overriding only this overload prevents double-counting.
        override fun read(b: ByteArray, off: Int, len: Int): Int {
            val count = `in`.read(b, off, len)
            if (count > 0) {
                bytesRead += count.toLong()
                onBytesRead(bytesRead, totalBytes)
            }
            return count
        }

        override fun skip(n: Long): Long {
            val skipped = `in`.skip(n)
            if (skipped > 0L) {
                bytesRead += skipped
                onBytesRead(bytesRead, totalBytes)
            }
            return skipped
        }
    }

    /**
     * Extracts a gzipped tar stream from [inputStream] safely into [destinationDir].
     */
    fun extractTarGz(
        inputStream: InputStream,
        destinationDir: File,
        maxEntries: Int = DEFAULT_MAX_ENTRIES,
        maxTotalBytes: Long = DEFAULT_MAX_TOTAL_BYTES,
        allowAbsoluteSymlinks: Boolean = true,
    ): ExtractionStats {
        require(maxEntries > 0) { "maxEntries must be positive." }
        require(maxTotalBytes > 0L) { "maxTotalBytes must be positive." }

        if (!destinationDir.exists() && !destinationDir.mkdirs()) {
            throw IOException("Failed to create destination directory: ${destinationDir.path}")
        }
        val canonicalDestRoot = destinationDir.toPath().toRealPath()

        var entriesProcessed = 0
        var totalBytesExtracted = 0L
        var skippedSpecialEntries = 0
        val buffer = ByteArray(BUFFER_SIZE)

        GZIPInputStream(BufferedInputStream(inputStream, BUFFER_SIZE)).use { gzipIn ->
            TarArchiveInputStream(gzipIn).use { tarIn ->
                while (true) {
                    val entry = tarIn.nextEntry ?: break

                    entriesProcessed += 1
                    if (entriesProcessed > maxEntries) {
                        throw TarSecurityException(
                            "Archive exceeds maximum allowed entry count ($maxEntries)."
                        )
                    }

                    if (entry.isCharacterDevice || entry.isBlockDevice || entry.isFIFO) {
                        skippedSpecialEntries += 1
                        continue
                    }

                    val cleanRelativePath = sanitizeArchiveEntryPath(entry.name)
                    if (cleanRelativePath.isEmpty()) {
                        // Root directory marker (e.g. "." or "./").
                        continue
                    }

                    val destinationPath = resolveConfinedPath(canonicalDestRoot, cleanRelativePath)
                    ensureNoSymlinkAncestors(canonicalDestRoot, destinationPath)

                    when {
                        entry.isDirectory -> {
                            extractDirectory(destinationPath)
                        }

                        entry.isSymbolicLink -> {
                            extractSymbolicLink(
                                canonicalDestRoot = canonicalDestRoot,
                                linkPath = destinationPath,
                                rawLinkTarget = entry.linkName,
                                allowAbsoluteSymlinks = allowAbsoluteSymlinks,
                            )
                        }

                        entry.isLink -> {
                            extractHardLink(canonicalDestRoot, destinationPath, entry.linkName)
                        }

                        entry.isFile -> {
                            totalBytesExtracted = extractRegularFile(
                                tarIn = tarIn,
                                entry = entry,
                                destinationPath = destinationPath,
                                buffer = buffer,
                                currentTotalBytes = totalBytesExtracted,
                                maxTotalBytes = maxTotalBytes,
                            )
                        }

                        else -> {
                            skippedSpecialEntries += 1
                        }
                    }
                }
            }
        }

        return ExtractionStats(
            entriesProcessed = entriesProcessed,
            bytesExtracted = totalBytesExtracted,
            skippedSpecialEntries = skippedSpecialEntries,
        )
    }

    private fun extractDirectory(destinationPath: Path) {
        if (Files.isSymbolicLink(destinationPath)) {
            throw TarSecurityException(
                "Refusing to extract directory over existing symbolic link: $destinationPath"
            )
        }
        if (Files.exists(destinationPath, LinkOption.NOFOLLOW_LINKS) &&
            !Files.isDirectory(destinationPath, LinkOption.NOFOLLOW_LINKS)
        ) {
            throw TarSecurityException(
                "Refusing to extract directory over non-directory entry: $destinationPath"
            )
        }
        Files.createDirectories(destinationPath)
        val dirFile = destinationPath.toFile()
        dirFile.setReadable(true, true)
        dirFile.setWritable(true, true)
        dirFile.setExecutable(true, true)
    }

    private fun extractSymbolicLink(
        canonicalDestRoot: Path,
        linkPath: Path,
        rawLinkTarget: String?,
        allowAbsoluteSymlinks: Boolean,
    ) {
        val linkTarget = rawLinkTarget
            ?: throw TarSecurityException("Symbolic link entry '$linkPath' has null target.")
        if (linkTarget.isBlank() || containsUnsafePathChars(linkTarget)) {
            throw TarSecurityException("Symbolic link target contains unsafe characters: '$linkTarget'")
        }

        val linkParent = linkPath.parent
            ?: throw TarSecurityException("Symbolic link path has no parent: $linkPath")
        Files.createDirectories(linkParent)

        if (linkTarget.startsWith("/")) {
            if (!allowAbsoluteSymlinks) {
                throw TarSecurityException(
                    "Absolute symbolic links are disallowed for this archive: '$linkTarget'"
                )
            }
            val relativeFromRoot = linkTarget.trimStart('/')
            if (relativeFromRoot.isEmpty()) {
                throw TarSecurityException(
                    "Absolute symbolic link targeting root '/' is disallowed."
                )
            }
            if (relativeFromRoot.split('/').any { it == ".." }) {
                throw TarSecurityException(
                    "Absolute symbolic link escapes rootfs via '..': '$linkTarget'"
                )
            }
            val resolvedInsideRoot = canonicalDestRoot.resolve(relativeFromRoot).normalize()
            if (!resolvedInsideRoot.startsWith(canonicalDestRoot)) {
                throw TarSecurityException(
                    "Absolute symbolic link target escapes destination root: '$linkTarget'"
                )
            }
            resolveSymlinkTargetConfined(
                canonicalDestRoot = canonicalDestRoot,
                startDir = canonicalDestRoot,
                rawTarget = relativeFromRoot,
                remainingHops = MAX_SYMLINK_HOPS,
            )
        } else {
            val lexicalTarget = linkParent.resolve(linkTarget).normalize()
            if (!lexicalTarget.startsWith(canonicalDestRoot)) {
                throw TarSecurityException(
                    "Relative symbolic link target escapes destination root: '$linkTarget'"
                )
            }
            // Reject non-leading '..' (e.g. a/b/l1/../..) which can escape via chained symlinks
            // regardless of tar entry ordering, and walk on-disk symlinks step-by-step.
            val segments = linkTarget.split('/').filter { it.isNotEmpty() && it != "." }
            var sawNonParentSegment = false
            for (seg in segments) {
                if (seg == "..") {
                    if (sawNonParentSegment) {
                        throw TarSecurityException(
                            "Relative symbolic link contains non-leading '..' segment (potential chained symlink escape): '$linkTarget'"
                        )
                    }
                } else {
                    sawNonParentSegment = true
                }
            }
            resolveSymlinkTargetConfined(
                canonicalDestRoot = canonicalDestRoot,
                startDir = linkParent,
                rawTarget = linkTarget,
                remainingHops = MAX_SYMLINK_HOPS,
            )
        }

        if (Files.exists(linkPath, LinkOption.NOFOLLOW_LINKS) || Files.isSymbolicLink(linkPath)) {
            if (Files.isDirectory(linkPath, LinkOption.NOFOLLOW_LINKS)) {
                throw TarSecurityException(
                    "Refusing to replace existing directory with symbolic link: $linkPath"
                )
            }
            Files.delete(linkPath)
        }

        Files.createSymbolicLink(linkPath, Paths.get(linkTarget))
    }

    /**
     * Resolves a symlink target step-by-step inside [canonicalDestRoot], following any already-extracted
     * symlinks encountered along the path (up to [remainingHops]) and throwing [TarSecurityException]
     * if any step escapes [canonicalDestRoot] or forms a cycle.
     */
    private fun resolveSymlinkTargetConfined(
        canonicalDestRoot: Path,
        startDir: Path,
        rawTarget: String,
        remainingHops: Int,
    ): Path {
        if (remainingHops < 0) {
            throw TarSecurityException("Symbolic link chain exceeds maximum hop depth ($MAX_SYMLINK_HOPS).")
        }

        var current = if (rawTarget.startsWith("/")) canonicalDestRoot else startDir
        val trimmed = if (rawTarget.startsWith("/")) rawTarget.trimStart('/') else rawTarget
        val segments = trimmed.split('/')

        for (index in segments.indices) {
            val segment = segments[index]
            if (segment.isEmpty() || segment == ".") continue

            if (segment == "..") {
                if (current == canonicalDestRoot) {
                    throw TarSecurityException(
                        "Symbolic link target escapes destination root during resolution: '$rawTarget'"
                    )
                }
                val parent = current.parent
                    ?: throw TarSecurityException("Symbolic link resolution escaped filesystem root.")
                if (!parent.startsWith(canonicalDestRoot)) {
                    throw TarSecurityException(
                        "Symbolic link target escapes destination root: '$rawTarget'"
                    )
                }
                current = parent
                continue
            }

            current = current.resolve(segment)
            if (!current.startsWith(canonicalDestRoot)) {
                throw TarSecurityException(
                    "Symbolic link target escapes destination root: '$rawTarget'"
                )
            }

            if (Files.isSymbolicLink(current)) {
                val hasMoreSegments = segments.drop(index + 1).any { it.isNotEmpty() && it != "." }
                val nestedTarget = Files.readSymbolicLink(current).toString()
                if (hasMoreSegments) {
                    throw TarSecurityException(
                        "Refusing to create symbolic link traversing through existing symlink '$current': '$rawTarget'"
                    )
                }
                current = resolveSymlinkTargetConfined(
                    canonicalDestRoot = canonicalDestRoot,
                    startDir = current.parent ?: canonicalDestRoot,
                    rawTarget = nestedTarget,
                    remainingHops = remainingHops - 1,
                )
            }
        }

        if (!current.startsWith(canonicalDestRoot)) {
            throw TarSecurityException("Symbolic link target escapes destination root: '$rawTarget'")
        }
        return current
    }

    private fun extractHardLink(
        canonicalDestRoot: Path,
        linkPath: Path,
        rawLinkTarget: String?,
    ) {
        val rawTarget = rawLinkTarget
            ?: throw TarSecurityException("Hard link entry '$linkPath' has null target.")
        val cleanTargetRel = sanitizeArchiveEntryPath(rawTarget)
        if (cleanTargetRel.isEmpty()) {
            throw TarSecurityException("Hard link target must not be empty: '$rawTarget'")
        }

        val targetPath = resolveConfinedPath(canonicalDestRoot, cleanTargetRel)
        ensureNoSymlinkAncestors(canonicalDestRoot, targetPath)

        if (!Files.exists(targetPath, LinkOption.NOFOLLOW_LINKS) ||
            Files.isSymbolicLink(targetPath) ||
            !Files.isRegularFile(targetPath, LinkOption.NOFOLLOW_LINKS)
        ) {
            throw TarSecurityException(
                "Hard link target must be an existing regular file inside rootfs: '$rawTarget'"
            )
        }

        val realTarget = targetPath.toRealPath()
        if (!realTarget.startsWith(canonicalDestRoot)) {
            throw TarSecurityException(
                "Hard link target resolves outside destination root: '$rawTarget'"
            )
        }

        val linkParent = linkPath.parent
            ?: throw TarSecurityException("Hard link path has no parent: $linkPath")
        Files.createDirectories(linkParent)

        if (Files.exists(linkPath, LinkOption.NOFOLLOW_LINKS) || Files.isSymbolicLink(linkPath)) {
            if (Files.isDirectory(linkPath, LinkOption.NOFOLLOW_LINKS)) {
                throw TarSecurityException(
                    "Refusing to replace existing directory with hard link: $linkPath"
                )
            }
            Files.delete(linkPath)
        }

        Files.createLink(linkPath, realTarget)
    }

    private fun extractRegularFile(
        tarIn: TarArchiveInputStream,
        entry: TarArchiveEntry,
        destinationPath: Path,
        buffer: ByteArray,
        currentTotalBytes: Long,
        maxTotalBytes: Long,
    ): Long {
        if (entry.size < 0L) {
            throw TarSecurityException("Archive entry '${entry.name}' has negative size.")
        }
        if (entry.size > maxTotalBytes || currentTotalBytes > maxTotalBytes - entry.size) {
            throw TarSecurityException(
                "Archive extraction would exceed maximum allowed size ($maxTotalBytes bytes)."
            )
        }

        val parent = destinationPath.parent
            ?: throw TarSecurityException("Entry path has no parent: $destinationPath")
        Files.createDirectories(parent)

        if (Files.isSymbolicLink(destinationPath)) {
            throw TarSecurityException(
                "Refusing to write regular file over existing symbolic link: $destinationPath"
            )
        }
        if (Files.isDirectory(destinationPath, LinkOption.NOFOLLOW_LINKS)) {
            throw TarSecurityException(
                "Refusing to overwrite directory with regular file: $destinationPath"
            )
        }

        var updatedTotal = currentTotalBytes
        var entryBytes = 0L
        val outFile = destinationPath.toFile()

        try {
            outFile.outputStream().use { output ->
                while (true) {
                    val read = tarIn.read(buffer)
                    if (read == -1) break
                    if (read > 0) {
                        entryBytes += read
                        updatedTotal += read
                        if (updatedTotal > maxTotalBytes || entryBytes > entry.size) {
                            throw TarSecurityException(
                                "Archive extraction exceeded maximum allowed size ($maxTotalBytes bytes)."
                            )
                        }
                        output.write(buffer, 0, read)
                    }
                }
                output.flush()
            }
        } catch (t: Throwable) {
            runCatching { outFile.delete() }
            throw t
        }

        applySafeFilePermissions(outFile, entry.mode)
        return updatedTotal
    }

    private fun applySafeFilePermissions(file: File, tarMode: Int) {
        // Mask out setuid/setgid/sticky bits strictly; keep only standard rwx bits.
        val safeMode = tarMode and 0x1FF
        val worldReadable = (safeMode and NON_OWNER_READ_MASK) != 0
        file.setReadable(false, false)
        file.setReadable(true, !worldReadable)
        file.setWritable(false, false)
        file.setWritable(true, true)
        if ((safeMode and EXEC_BITS_MASK) != 0) {
            val ownerOnlyExec = (safeMode and NON_OWNER_EXEC_MASK) == 0
            file.setExecutable(false, false)
            file.setExecutable(true, ownerOnlyExec)
        } else {
            file.setExecutable(false, false)
        }
    }

    private fun sanitizeArchiveEntryPath(rawName: String): String {
        if (containsUnsafePathChars(rawName)) {
            throw TarSecurityException("Archive entry name contains unsafe characters: '$rawName'")
        }
        if (rawName.startsWith("/")) {
            throw TarSecurityException("Absolute archive entry path is disallowed: '$rawName'")
        }

        var trimmed = rawName
        while (trimmed.startsWith("./")) {
            trimmed = trimmed.removePrefix("./")
        }
        trimmed = trimmed.trimEnd('/')
        if (trimmed.isEmpty() || trimmed == ".") {
            return ""
        }

        val segments = trimmed.split('/')
        for (segment in segments) {
            if (segment == "..") {
                throw TarSecurityException(
                    "Archive entry attempts path traversal via '..': '$rawName'"
                )
            }
            if (segment.isEmpty() || segment == ".") {
                throw TarSecurityException(
                    "Archive entry contains non-canonical path segment: '$rawName'"
                )
            }
        }

        return trimmed
    }

    private fun resolveConfinedPath(canonicalDestRoot: Path, cleanRelativePath: String): Path {
        val resolved = canonicalDestRoot.resolve(cleanRelativePath).normalize()
        if (!resolved.startsWith(canonicalDestRoot)) {
            throw TarSecurityException(
                "Resolved path '$resolved' escapes destination root '$canonicalDestRoot'."
            )
        }
        return resolved
    }

    private fun ensureNoSymlinkAncestors(canonicalDestRoot: Path, targetPath: Path) {
        val relativeParent = canonicalDestRoot.relativize(targetPath).parent ?: return
        var current = canonicalDestRoot
        for (component in relativeParent) {
            current = current.resolve(component)
            if (Files.isSymbolicLink(current)) {
                throw TarSecurityException(
                    "Refusing to traverse symbolic link ancestor '$current' while extracting '$targetPath'."
                )
            }
            if (Files.exists(current, LinkOption.NOFOLLOW_LINKS)) {
                val realCurrent = current.toRealPath()
                if (!realCurrent.startsWith(canonicalDestRoot)) {
                    throw TarSecurityException(
                        "Ancestor '$current' resolves outside destination root '$canonicalDestRoot'."
                    )
                }
            }
        }
    }

    private fun containsUnsafePathChars(path: String): Boolean {
        return path.any { ch ->
            ch == '\u0000' || ch == '\\' || ch.isISOControl()
        }
    }
}

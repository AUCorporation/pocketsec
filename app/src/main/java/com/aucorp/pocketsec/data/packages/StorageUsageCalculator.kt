package com.aucorp.pocketsec.data.packages

import java.io.File
import java.io.IOException
import java.nio.file.FileVisitResult
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.SimpleFileVisitor
import java.nio.file.attribute.BasicFileAttributes

/**
 * Computes disk usage for files and directories without ever following symbolic links.
 */
object StorageUsageCalculator {

    /**
     * Returns total regular-file bytes under [path], returning `0L` for missing paths or symlinks.
     */
    fun calculateSizeBytes(path: File): Long {
        val root = path.toPath()
        if (!Files.exists(root, LinkOption.NOFOLLOW_LINKS) || Files.isSymbolicLink(root)) {
            return 0L
        }
        if (Files.isRegularFile(root, LinkOption.NOFOLLOW_LINKS)) {
            return runCatching { Files.size(root) }.getOrDefault(0L)
        }
        if (!Files.isDirectory(root, LinkOption.NOFOLLOW_LINKS)) {
            return 0L
        }

        var totalBytes = 0L
        runCatching {
            Files.walkFileTree(
                root,
                object : SimpleFileVisitor<Path>() {
                    override fun visitFile(file: Path, attrs: BasicFileAttributes): FileVisitResult {
                        if (attrs.isRegularFile && !attrs.isSymbolicLink) {
                            totalBytes += attrs.size()
                        }
                        return FileVisitResult.CONTINUE
                    }

                    override fun visitFileFailed(file: Path, exc: IOException): FileVisitResult {
                        return FileVisitResult.CONTINUE
                    }
                }
            )
        }
        return totalBytes
    }

    /**
     * Computes combined disk usage across [paths], deduplicating identical canonical targets
     * and ignoring symlinks.
     */
    fun calculateTotalBytes(paths: Iterable<File>): Long {
        val seen = HashSet<Path>()
        var total = 0L
        for (file in paths) {
            val nioPath = file.toPath()
            if (!Files.exists(nioPath, LinkOption.NOFOLLOW_LINKS) || Files.isSymbolicLink(nioPath)) {
                continue
            }
            val canonical = runCatching { nioPath.toRealPath() }.getOrNull() ?: continue
            if (seen.add(canonical)) {
                total += calculateSizeBytes(file)
            }
        }
        return total
    }
}

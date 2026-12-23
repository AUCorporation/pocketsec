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
 * Aggregated app-private storage usage metrics shown in the Logs & System tab.
 */
data class StorageBreakdown(
    val alpineRootfsBytes: Long = 0L,
    val installedModulesBytes: Long = 0L,
    val wordlistsBytes: Long = 0L,
    val savedLogsBytes: Long = 0L,
    val perModuleBytes: Map<String, Long> = emptyMap(),
    val ephemeralBytes: Long = 0L,
) {
    val totalAppManagedBytes: Long
        get() = alpineRootfsBytes + savedLogsBytes
}

/**
 * Computes disk usage for files and directories without ever following symbolic links.
 */
object StorageUsageCalculator {

    private const val WORDLISTS_REL_PATH: String = "usr/share/wordlists"
    private const val USER_WORDLISTS_REL_PATH: String = "work/wordlists/user"
    private const val EPHEMERAL_REL_PATH: String = "work/.ephemeral"

    /**
     * Computes a symlink-safe [StorageBreakdown] across rootfs, bundled + user wordlists,
     * ephemeral workspace copies, installed modules, and logs.
     */
    fun calculateBreakdown(
        rootfsDir: File,
        logsDir: File,
        installedModules: List<InstalledModuleRecord>,
    ): StorageBreakdown {
        val alpineRootfsBytes = calculateSizeBytes(rootfsDir)
        val savedLogsBytes = calculateSizeBytes(logsDir)
        val wordlistsBytes = calculateTotalBytes(
            listOf(
                File(rootfsDir, WORDLISTS_REL_PATH),
                File(rootfsDir, USER_WORDLISTS_REL_PATH),
            )
        )
        val ephemeralBytes = calculateSizeBytes(File(rootfsDir, EPHEMERAL_REL_PATH))

        val perModule = LinkedHashMap<String, Long>(installedModules.size)
        val allModuleFiles = mutableListOf<File>()
        for (record in installedModules) {
            val files = record.installedPaths.map(::File)
            perModule[record.moduleId] = calculateTotalBytes(files)
            allModuleFiles.addAll(files)
        }
        val installedModulesBytes = calculateTotalBytes(allModuleFiles)

        return StorageBreakdown(
            alpineRootfsBytes = alpineRootfsBytes,
            installedModulesBytes = installedModulesBytes,
            wordlistsBytes = wordlistsBytes,
            savedLogsBytes = savedLogsBytes,
            perModuleBytes = perModule,
            ephemeralBytes = ephemeralBytes,
        )
    }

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

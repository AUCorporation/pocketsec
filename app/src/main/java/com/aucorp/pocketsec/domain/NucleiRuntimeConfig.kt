package com.aucorp.pocketsec.domain

import java.io.File
import java.nio.file.DirectoryNotEmptyException
import java.nio.file.FileAlreadyExistsException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.StandardOpenOption
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * Pure-JVM, symlink-safe management of Nuclei's offline `.nuclei-ignore` config file inside the
 * Alpine rootfs (`/root/.config/nuclei/.nuclei-ignore`).
 *
 * Creating a minimal empty ignore file silences Nuclei's cosmetic stderr warning
 * (`Could not read nuclei-ignore file: ... no such file or directory`) during offline `-duc` runs
 * without ever overwriting user-edited ignore rules or following symlinks outside `rootfsDir`.
 */
object NucleiRuntimeConfig {

    const val RELATIVE_CONFIG_DIR: String = "root/.config/nuclei"
    const val IGNORE_FILE_NAME: String = ".nuclei-ignore"
    const val DEFAULT_IGNORE_YAML: String = "tags: []\nfiles: []\n"

    private val CONFIG_DIR_SEGMENTS: List<String> = listOf("root", ".config", "nuclei")

    /**
     * Ensures `<rootfsDir>/root/.config/nuclei/.nuclei-ignore` exists as a confined regular file.
     *
     * Returns `true` if a valid confined regular `.nuclei-ignore` already exists (preserved
     * untouched) or was atomically created with [DEFAULT_IGNORE_YAML]; returns `false` if any
     * symlink escape, non-directory/special-file conflict, or I/O error occurs. Never throws.
     */
    fun ensureNucleiIgnoreFile(rootfsDir: File): Boolean = runCatching {
        if (!rootfsDir.exists() || !rootfsDir.isDirectory) return false
        val canonicalRootfs = rootfsDir.canonicalFile

        var current = canonicalRootfs
        for (segment in CONFIG_DIR_SEGMENTS) {
            current = File(current, segment)
            val currentPath = current.toPath()
            if (Files.isSymbolicLink(currentPath)) return false

            if (Files.exists(currentPath, LinkOption.NOFOLLOW_LINKS)) {
                if (!Files.isDirectory(currentPath, LinkOption.NOFOLLOW_LINKS)) return false
            } else {
                try {
                    Files.createDirectory(currentPath)
                } catch (_: FileAlreadyExistsException) {
                    if (Files.isSymbolicLink(currentPath) ||
                        !Files.isDirectory(currentPath, LinkOption.NOFOLLOW_LINKS)
                    ) {
                        return false
                    }
                }
            }

            if (Files.isSymbolicLink(currentPath)) return false
            if (!isStrictlyInside(current.canonicalFile, canonicalRootfs)) return false
        }

        val ignorePath = current.toPath().resolve(IGNORE_FILE_NAME)
        if (Files.isSymbolicLink(ignorePath)) return false

        if (Files.exists(ignorePath, LinkOption.NOFOLLOW_LINKS)) {
            return Files.isRegularFile(ignorePath, LinkOption.NOFOLLOW_LINKS) &&
                isStrictlyInside(ignorePath.toFile().canonicalFile, canonicalRootfs)
        }

        try {
            Files.write(
                ignorePath,
                DEFAULT_IGNORE_YAML.toByteArray(Charsets.UTF_8),
                StandardOpenOption.CREATE_NEW,
                StandardOpenOption.WRITE,
            )
        } catch (_: FileAlreadyExistsException) {
            return !Files.isSymbolicLink(ignorePath) &&
                Files.isRegularFile(ignorePath, LinkOption.NOFOLLOW_LINKS) &&
                isStrictlyInside(ignorePath.toFile().canonicalFile, canonicalRootfs)
        }

        if (Files.isSymbolicLink(ignorePath)) return false
        val ignoreFile = ignorePath.toFile()
        if (!isStrictlyInside(ignoreFile.canonicalFile, canonicalRootfs)) return false

        ignoreFile.setReadable(true, false)
        ignoreFile.setWritable(false, false)
        ignoreFile.setWritable(true, true)
        ignoreFile.setExecutable(false, false)
        true
    }.getOrDefault(false)

    /**
     * Runs [ensureNucleiIgnoreFile] on [ioDispatcher] (defaults to [Dispatchers.IO]).
     */
    suspend fun ensureNucleiIgnoreFileAsync(
        rootfsDir: File,
        ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
    ): Boolean = withContext(ioDispatcher) {
        ensureNucleiIgnoreFile(rootfsDir)
    }

    /**
     * Safely removes `<rootfsDir>/root/.config/nuclei/.nuclei-ignore` and removes the
     * `root/.config/nuclei` directory ONLY if it is empty. Never follows symlinks and never
     * deletes `root/.config` or `root`. Never throws.
     */
    fun cleanupNucleiIgnoreFile(rootfsDir: File) {
        runCatching {
            if (!rootfsDir.exists() || !rootfsDir.isDirectory) return
            val canonicalRootfs = rootfsDir.canonicalFile

            var current = canonicalRootfs
            for (segment in CONFIG_DIR_SEGMENTS) {
                current = File(current, segment)
                val currentPath = current.toPath()
                if (Files.isSymbolicLink(currentPath)) return
                if (!Files.isDirectory(currentPath, LinkOption.NOFOLLOW_LINKS)) return
                if (!isStrictlyInside(current.canonicalFile, canonicalRootfs)) return
            }

            val nucleiPath = current.toPath()
            val ignorePath = nucleiPath.resolve(IGNORE_FILE_NAME)
            if (!Files.isSymbolicLink(ignorePath) &&
                Files.isRegularFile(ignorePath, LinkOption.NOFOLLOW_LINKS) &&
                isStrictlyInside(ignorePath.toFile().canonicalFile, canonicalRootfs)
            ) {
                Files.deleteIfExists(ignorePath)
            }

            try {
                if (!Files.isSymbolicLink(nucleiPath) &&
                    Files.isDirectory(nucleiPath, LinkOption.NOFOLLOW_LINKS) &&
                    isStrictlyInside(current.canonicalFile, canonicalRootfs)
                ) {
                    Files.deleteIfExists(nucleiPath)
                }
            } catch (_: DirectoryNotEmptyException) {
                // Keep non-empty nuclei directory when user config files are present.
            }
        }
    }

    private fun isStrictlyInside(candidate: File, boundary: File): Boolean {
        val boundaryPath = boundary.path
        val prefix = if (boundaryPath.endsWith(File.separator)) boundaryPath else boundaryPath + File.separator
        return candidate.path.startsWith(prefix)
    }
}

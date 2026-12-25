package com.aucorp.pocketsec.core.bootstrap

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.channelFlow
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.io.File
import java.io.IOException
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.FileVisitResult
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.SimpleFileVisitor
import java.nio.file.StandardCopyOption
import java.nio.file.attribute.BasicFileAttributes

/**
 * Lifecycle states emitted while bootstrapping the embedded Alpine Linux minirootfs.
 */
sealed class BootstrapState {
    data object Idle : BootstrapState()
    data class Downloading(val bytesDownloaded: Long, val totalBytes: Long?) : BootstrapState()
    data object Verifying : BootstrapState()
    data object Extracting : BootstrapState()
    data object Configuring : BootstrapState()
    data class Ready(val rootfsDir: File, val version: String, val abi: String) : BootstrapState()
    data class Failed(val message: String, val cause: Throwable? = null) : BootstrapState()
}

/**
 * Downloads, SHA-256 verifies, safely extracts, and configures the Alpine Linux `minirootfs`
 * inside app-private storage (`filesDir/rootfs`).
 */
class AlpineBootstrapManager(
    private val filesDir: File,
    private val downloader: HttpsDownloader = HttpUrlConnectionDownloader(),
    private val extractor: SafeTarExtractor = SafeTarExtractor,
    private val dispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val procMountsFile: File = File("/proc/mounts"),
) {

    private val bootstrapMutex = Mutex()

    val rootfsDir: File
        get() = File(filesDir, ROOTFS_DIR_NAME)

    /**
     * Returns true if a verified rootfs directory and version marker exist (optionally matching [expectedSpec]).
     */
    fun isBootstrapped(expectedSpec: AlpineReleaseSpec? = null): Boolean {
        if (!rootfsDir.isDirectory) return false
        val marker = File(rootfsDir, VERSION_MARKER_FILE)
        val markerPath = marker.toPath()
        if (Files.isSymbolicLink(markerPath) || !Files.isRegularFile(markerPath, LinkOption.NOFOLLOW_LINKS)) {
            return false
        }
        if (expectedSpec == null) return true
        val content = runCatching { marker.readText(Charsets.UTF_8).trim() }.getOrNull()
        return content == markerValue(expectedSpec)
    }

    /**
     * Bootstraps the pinned Alpine minirootfs matching [androidAbi].
     */
    fun bootstrap(
        androidAbi: String,
        forceReinstall: Boolean = false,
    ): Flow<BootstrapState> {
        val spec = AlpineReleaseCatalog.forAbi(androidAbi)
            ?: return channelFlow {
                send(BootstrapState.Idle)
                send(
                    BootstrapState.Failed(
                        message = "Unsupported Android ABI '$androidAbi'. Supported: ${AlpineReleaseCatalog.supportedAbis().joinToString()}",
                        cause = IllegalArgumentException("Unsupported ABI: $androidAbi"),
                    )
                )
            }
        return bootstrap(spec = spec, forceReinstall = forceReinstall)
    }

    /**
     * Bootstraps the given [spec], emitting progress states from download through atomic promotion.
     *
     * Serialized via [bootstrapMutex] so concurrent callers cannot clobber staging directories.
     */
    fun bootstrap(
        spec: AlpineReleaseSpec,
        forceReinstall: Boolean = false,
    ): Flow<BootstrapState> = channelFlow {
        bootstrapMutex.withLock {
            send(BootstrapState.Idle)

            if (!forceReinstall && isBootstrapped(spec)) {
                send(BootstrapState.Ready(rootfsDir, spec.version, spec.androidAbi))
                return@withLock
            }

            if (forceReinstall && rootfsDir.exists() && hasActiveMountsUnderRootfs(rootfsDir, procMountsFile)) {
                val err = IllegalStateException(
                    "Refusing to reinstall Alpine rootfs while active mounts exist under ${rootfsDir.canonicalPath} (/dev or /proc)."
                )
                send(BootstrapState.Failed(err.message ?: "Active rootfs mounts detected", err))
                return@withLock
            }

            if (!filesDir.exists() && !filesDir.mkdirs()) {
                send(BootstrapState.Failed("Failed to create filesDir: ${filesDir.path}"))
                return@withLock
            }

            val archiveFile = File(filesDir, "alpine-minirootfs-${spec.version}-${spec.alpineArch}.tar.gz")
            val stagingDir = File(filesDir, STAGING_DIR_NAME)
            val backupDir = File(filesDir, BACKUP_DIR_NAME)

            deletePathSafely(stagingDir)
            deletePathSafely(backupDir)
            runCatching { archiveFile.delete() }

            try {
                send(BootstrapState.Downloading(bytesDownloaded = 0L, totalBytes = spec.sizeBytes))

                val maxDownloadBytes = maxOf(spec.sizeBytes * 2L, MIN_DOWNLOAD_CAP_BYTES)
                downloader.downloadVerified(
                    url = spec.url,
                    destinationFile = archiveFile,
                    expectedSha256 = spec.sha256,
                    maxBytes = maxDownloadBytes,
                ) { progress ->
                    trySend(
                        BootstrapState.Downloading(
                            bytesDownloaded = progress.bytesDownloaded,
                            totalBytes = progress.totalBytes ?: spec.sizeBytes,
                        )
                    )
                }

                send(BootstrapState.Verifying)
                // Defense-in-depth: always verify SHA-256 directly before extraction and delete on mismatch.
                Sha256Verifier.verifyOrThrow(
                    file = archiveFile,
                    expectedSha256 = spec.sha256,
                    deleteOnFailure = true,
                )

                send(BootstrapState.Extracting)
                if (!stagingDir.mkdirs()) {
                    throw IOException("Failed to create staging directory: ${stagingDir.path}")
                }
                extractor.extractTarGz(archiveFile = archiveFile, destinationDir = stagingDir)

                send(BootstrapState.Configuring)
                configureRootfs(stagingDir, spec)
                if (forceReinstall && rootfsDir.exists()) {
                    preserveUserWordlists(sourceRootfsDir = rootfsDir, stagingRootfsDir = stagingDir)
                }

                promoteStagingToRootfs(stagingDir = stagingDir, backupDir = backupDir)
                send(BootstrapState.Ready(rootfsDir, spec.version, spec.androidAbi))
            } catch (ce: CancellationException) {
                deletePathSafely(stagingDir)
                throw ce
            } catch (e: Exception) {
                deletePathSafely(stagingDir)
                send(
                    BootstrapState.Failed(
                        message = e.message ?: e::class.java.simpleName,
                        cause = e,
                    )
                )
            } finally {
                // Always remove the downloaded tarball to conserve storage on low-end devices.
                runCatching { archiveFile.delete() }
                deletePathSafely(backupDir)
            }
        }
    }.flowOn(dispatcher)

    /**
     * Safely deletes the Alpine rootfs and temporary staging/backup directories under [bootstrapMutex].
     *
     * Refuses to proceed if `/proc/mounts` reports active mounts under `rootfs`.
     */
    suspend fun resetEnvironment(): Result<Unit> = withContext(dispatcher) {
        bootstrapMutex.withLock {
            try {
                if (rootfsDir.exists() && hasActiveMountsUnderRootfs(rootfsDir, procMountsFile)) {
                    return@withLock Result.failure(
                        IllegalStateException(
                            "Refusing to reset Alpine environment while active mounts exist under ${rootfsDir.canonicalPath}."
                        )
                    )
                }
                deletePathSafely(rootfsDir)
                deletePathSafely(File(filesDir, STAGING_DIR_NAME))
                deletePathSafely(File(filesDir, BACKUP_DIR_NAME))
                Result.success(Unit)
            } catch (ce: CancellationException) {
                throw ce
            } catch (e: Exception) {
                Result.failure(e)
            }
        }
    }

    private fun configureRootfs(stagingDir: File, spec: AlpineReleaseSpec) {
        val etcDir = ensureNonSymlinkDir(stagingDir, "etc")
        val resolvConf = File(etcDir, "resolv.conf")
        val resolvPath = resolvConf.toPath()
        if (Files.isSymbolicLink(resolvPath)) {
            Files.delete(resolvPath)
        }
        resolvConf.writeText(DEFAULT_RESOLV_CONF, Charsets.UTF_8)

        val apkDir = ensureNonSymlinkDir(etcDir, "apk")
        val repositoriesFile = File(apkDir, "repositories")
        if (Files.isSymbolicLink(repositoriesFile.toPath())) {
            throw SecurityException("Refusing to write apk repositories over symbolic link: ${repositoriesFile.path}")
        }
        repositoriesFile.writeText(DEFAULT_APK_REPOSITORIES, Charsets.UTF_8)

        val tmpDir = ensureNonSymlinkDir(stagingDir, "tmp")
        tmpDir.setReadable(true, false)
        tmpDir.setWritable(true, false)
        tmpDir.setExecutable(true, false)

        ensureNonSymlinkDir(stagingDir, "root")
        ensureNonSymlinkDir(stagingDir, "work")

        // Static chdir helper used by RootChrootExecutionBackend so BusyBox chroot honors workingDirectory
        // cleanly without invoking `sh -c`.
        val usrDir = ensureNonSymlinkDir(stagingDir, "usr")
        val usrLocalDir = ensureNonSymlinkDir(usrDir, "local")
        val usrLocalBinDir = ensureNonSymlinkDir(usrLocalDir, "bin")
        val chdirHelper = File(usrLocalBinDir, CHDIR_HELPER_FILE_NAME)
        if (Files.isSymbolicLink(chdirHelper.toPath())) {
            throw SecurityException("Refusing to write chdir helper over symbolic link: ${chdirHelper.path}")
        }
        chdirHelper.writeText(CHDIR_HELPER_SCRIPT, Charsets.UTF_8)
        chdirHelper.setReadable(true, false)
        chdirHelper.setExecutable(true, false)
        chdirHelper.setWritable(false, false)

        val marker = File(stagingDir, VERSION_MARKER_FILE)
        if (Files.isSymbolicLink(marker.toPath())) {
            throw SecurityException("Refusing to write version marker over symbolic link: ${marker.path}")
        }
        marker.writeText("${markerValue(spec)}\n", Charsets.UTF_8)
    }

    /**
     * Safely copies regular, non-symlink user wordlists from `rootfs/work/wordlists/user/`
     * into `staging/work/wordlists/user/` during a reinstall, refusing symlinks at every path segment.
     */
    private fun preserveUserWordlists(sourceRootfsDir: File, stagingRootfsDir: File) {
        val canonicalSourceRoot = runCatching { sourceRootfsDir.toPath().toRealPath() }.getOrNull() ?: return
        var sourceUserDir = canonicalSourceRoot
        for (segment in USER_WORDLISTS_SEGMENTS) {
            sourceUserDir = sourceUserDir.resolve(segment)
            if (!Files.exists(sourceUserDir, LinkOption.NOFOLLOW_LINKS)) {
                return
            }
            if (Files.isSymbolicLink(sourceUserDir) || !Files.isDirectory(sourceUserDir, LinkOption.NOFOLLOW_LINKS)) {
                return
            }
            val realSegment = runCatching { sourceUserDir.toRealPath() }.getOrNull() ?: return
            if (!realSegment.startsWith(canonicalSourceRoot)) {
                return
            }
        }

        val regularFiles = mutableListOf<Path>()
        Files.newDirectoryStream(sourceUserDir).use { stream ->
            for (entry in stream) {
                if (Files.isSymbolicLink(entry) || !Files.isRegularFile(entry, LinkOption.NOFOLLOW_LINKS)) {
                    continue
                }
                val realEntry = runCatching { entry.toRealPath() }.getOrNull() ?: continue
                if (!realEntry.startsWith(canonicalSourceRoot)) {
                    continue
                }
                regularFiles.add(entry)
            }
        }
        if (regularFiles.isEmpty()) return

        var destDir = stagingRootfsDir
        for (segment in USER_WORDLISTS_SEGMENTS) {
            destDir = ensureNonSymlinkDir(destDir, segment)
        }
        val canonicalDestDir = destDir.toPath().toRealPath()

        for (srcFile in regularFiles) {
            val fileName = srcFile.fileName?.toString() ?: continue
            if (fileName.isBlank() ||
                fileName == "." ||
                fileName == ".." ||
                fileName.contains('/') ||
                fileName.contains('\\') ||
                fileName.contains('\u0000')
            ) {
                continue
            }
            val destPath = canonicalDestDir.resolve(fileName).normalize()
            if (!destPath.startsWith(canonicalDestDir) || destPath == canonicalDestDir) {
                continue
            }
            if (Files.isSymbolicLink(destPath)) {
                continue
            }
            Files.copy(
                srcFile,
                destPath,
                StandardCopyOption.REPLACE_EXISTING,
                LinkOption.NOFOLLOW_LINKS,
            )
            destPath.toFile().setReadable(true, false)
        }
    }

    private fun ensureNonSymlinkDir(parent: File, name: String): File {
        val dir = File(parent, name)
        val path = dir.toPath()
        if (Files.isSymbolicLink(path)) {
            throw SecurityException("Refusing to configure symbolic link directory: ${dir.path}")
        }
        if (Files.exists(path, LinkOption.NOFOLLOW_LINKS) && !Files.isDirectory(path, LinkOption.NOFOLLOW_LINKS)) {
            throw IOException("Expected directory but found non-directory at: ${dir.path}")
        }
        if (!dir.exists() && !dir.mkdirs()) {
            throw IOException("Failed to create directory: ${dir.path}")
        }
        return dir
    }

    private fun promoteStagingToRootfs(stagingDir: File, backupDir: File) {
        val target = rootfsDir
        if (target.exists()) {
            moveDirectory(target, backupDir)
        }
        try {
            moveDirectory(stagingDir, target)
        } catch (t: Throwable) {
            // Roll back previous working rootfs if promotion failed.
            if (!target.exists() && backupDir.exists()) {
                runCatching { moveDirectory(backupDir, target) }
            }
            throw t
        }
    }

    private fun moveDirectory(source: File, target: File) {
        try {
            Files.move(
                source.toPath(),
                target.toPath(),
                StandardCopyOption.ATOMIC_MOVE,
            )
        } catch (_: AtomicMoveNotSupportedException) {
            if (!source.renameTo(target)) {
                Files.move(source.toPath(), target.toPath())
            }
        }
    }

    private fun markerValue(spec: AlpineReleaseSpec): String = "${spec.version}:${spec.androidAbi}"

    companion object {
        const val ROOTFS_DIR_NAME: String = "rootfs"
        const val STAGING_DIR_NAME: String = "rootfs.tmp"
        private const val BACKUP_DIR_NAME: String = "rootfs.old"
        const val VERSION_MARKER_FILE: String = ".pocketsec-alpine-version"
        const val DEFAULT_RESOLV_CONF: String = "nameserver 9.9.9.9\nnameserver 1.1.1.1\n"
        const val DEFAULT_APK_REPOSITORIES: String =
            "https://dl-cdn.alpinelinux.org/alpine/v3.21/main\nhttps://dl-cdn.alpinelinux.org/alpine/v3.21/community\n"
        const val CHDIR_HELPER_FILE_NAME: String = "pocketsec-chdir"
        const val CHDIR_HELPER_SCRIPT: String =
            "#!/bin/sh\nset -eu\ncd -- \"\$1\"\nshift\nexec \"\$@\"\n"
        private val USER_WORDLISTS_SEGMENTS: List<String> = listOf("work", "wordlists", "user")
        private const val MIN_DOWNLOAD_CAP_BYTES: Long = 32L * 1024L * 1024L

        internal fun hasActiveMountsUnderRootfs(rootfsDir: File, procMountsFile: File): Boolean {
            if (!procMountsFile.isFile || !procMountsFile.canRead()) return false
            val canonicalRootfs = runCatching { rootfsDir.canonicalPath }.getOrNull() ?: return false
            val prefix = canonicalRootfs.trimEnd('/') + "/"
            val lines = runCatching { procMountsFile.readLines(Charsets.UTF_8) }.getOrNull() ?: return false
            for (line in lines) {
                val fields = line.split(' ')
                if (fields.size < 2) continue
                val mountPoint = fields[1].replace("\\040", " ")
                if (mountPoint == canonicalRootfs || mountPoint.startsWith(prefix)) {
                    return true
                }
            }
            return false
        }

        /**
         * Recursively deletes [target] without ever following symbolic links.
         */
        internal fun deletePathSafely(target: File) {
            val rootPath = target.toPath()
            if (!Files.exists(rootPath, LinkOption.NOFOLLOW_LINKS) && !Files.isSymbolicLink(rootPath)) {
                return
            }
            if (Files.isSymbolicLink(rootPath) || !Files.isDirectory(rootPath, LinkOption.NOFOLLOW_LINKS)) {
                runCatching { Files.deleteIfExists(rootPath) }
                return
            }
            runCatching {
                Files.walkFileTree(
                    rootPath,
                    object : SimpleFileVisitor<Path>() {
                        override fun visitFile(file: Path, attrs: BasicFileAttributes): FileVisitResult {
                            runCatching { Files.deleteIfExists(file) }
                            return FileVisitResult.CONTINUE
                        }

                        override fun visitFileFailed(file: Path, exc: IOException): FileVisitResult {
                            runCatching { Files.deleteIfExists(file) }
                            return FileVisitResult.CONTINUE
                        }

                        override fun postVisitDirectory(dir: Path, exc: IOException?): FileVisitResult {
                            runCatching { Files.deleteIfExists(dir) }
                            return FileVisitResult.CONTINUE
                        }
                    }
                )
            }
        }
    }
}

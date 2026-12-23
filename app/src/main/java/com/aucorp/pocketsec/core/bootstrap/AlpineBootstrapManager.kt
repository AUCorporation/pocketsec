package com.aucorp.pocketsec.core.bootstrap

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.channelFlow
import kotlinx.coroutines.flow.flowOn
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
) {

    val rootfsDir: File
        get() = File(filesDir, ROOTFS_DIR_NAME)

    /**
     * Returns true if a verified rootfs directory and version marker exist (optionally matching [expectedSpec]).
     */
    fun isBootstrapped(expectedSpec: AlpineReleaseSpec? = null): Boolean {
        if (!rootfsDir.isDirectory) return false
        val marker = File(rootfsDir, VERSION_MARKER_FILE)
        if (!marker.isFile) return false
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
     */
    fun bootstrap(
        spec: AlpineReleaseSpec,
        forceReinstall: Boolean = false,
    ): Flow<BootstrapState> = channelFlow {
        send(BootstrapState.Idle)

        if (!forceReinstall && isBootstrapped(spec)) {
            send(BootstrapState.Ready(rootfsDir, spec.version, spec.androidAbi))
            return@channelFlow
        }

        if (!filesDir.exists() && !filesDir.mkdirs()) {
            send(BootstrapState.Failed("Failed to create filesDir: ${filesDir.path}"))
            return@channelFlow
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
    }.flowOn(dispatcher)

    private fun configureRootfs(stagingDir: File, spec: AlpineReleaseSpec) {
        val etcDir = File(stagingDir, "etc")
        if (!etcDir.exists() && !etcDir.mkdirs()) {
            throw IOException("Failed to create /etc inside rootfs staging directory.")
        }

        val resolvConf = File(etcDir, "resolv.conf")
        val resolvPath = resolvConf.toPath()
        if (Files.isSymbolicLink(resolvPath)) {
            Files.delete(resolvPath)
        }
        resolvConf.writeText(DEFAULT_RESOLV_CONF, Charsets.UTF_8)

        val tmpDir = File(stagingDir, "tmp")
        if (!tmpDir.exists() && !tmpDir.mkdirs()) {
            throw IOException("Failed to create /tmp inside rootfs staging directory.")
        }
        tmpDir.setReadable(true, false)
        tmpDir.setWritable(true, false)
        tmpDir.setExecutable(true, false)

        val rootHome = File(stagingDir, "root")
        if (!rootHome.exists() && !rootHome.mkdirs()) {
            throw IOException("Failed to create /root inside rootfs staging directory.")
        }

        val workDir = File(stagingDir, "work")
        if (!workDir.exists() && !workDir.mkdirs()) {
            throw IOException("Failed to create /work inside rootfs staging directory.")
        }

        val marker = File(stagingDir, VERSION_MARKER_FILE)
        marker.writeText("${markerValue(spec)}\n", Charsets.UTF_8)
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
        private const val MIN_DOWNLOAD_CAP_BYTES: Long = 32L * 1024L * 1024L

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
                            Files.deleteIfExists(file)
                            return FileVisitResult.CONTINUE
                        }

                        override fun postVisitDirectory(dir: Path, exc: IOException?): FileVisitResult {
                            Files.deleteIfExists(dir)
                            return FileVisitResult.CONTINUE
                        }
                    }
                )
            }
        }
    }
}

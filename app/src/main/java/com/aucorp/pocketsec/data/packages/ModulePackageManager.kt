package com.aucorp.pocketsec.data.packages

import com.aucorp.pocketsec.core.ExecutionConfig
import com.aucorp.pocketsec.core.ExecutionMode
import com.aucorp.pocketsec.core.bootstrap.AlpineBootstrapManager
import com.aucorp.pocketsec.core.bootstrap.HttpsDownloader
import com.aucorp.pocketsec.core.bootstrap.SafeTarExtractor
import com.aucorp.pocketsec.core.bootstrap.TarSecurityException
import com.aucorp.pocketsec.core.execution.ExecutionBackend
import com.aucorp.pocketsec.core.execution.ExecutionEvent
import com.aucorp.pocketsec.core.execution.LogLine
import com.aucorp.pocketsec.core.execution.RingBufferLogStore
import com.aucorp.pocketsec.domain.model.ArchiveFormat
import com.aucorp.pocketsec.domain.model.ArtifactSpec
import com.aucorp.pocketsec.domain.model.InstallSource
import com.aucorp.pocketsec.domain.model.ToolManifest
import java.io.BufferedInputStream
import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.util.zip.ZipInputStream

/**
 * Thrown when installing or uninstalling a PocketSec module fails validation or execution.
 */
class PackageOperationException(
    message: String,
    cause: Throwable? = null,
) : IOException(message, cause)

/**
 * Installs, removes, and measures disk usage for modular PocketSec tools across all four
 * declarative [InstallSource] backends (`alpine_apk`, `static_binary`, `python_pip`, `wordlist_pack`).
 */
class ModulePackageManager(
    private val rootfsDir: File,
    private val cacheDir: File,
    private val executionBackend: ExecutionBackend,
    private val downloader: HttpsDownloader,
    private val installedStore: InstalledModulesStore,
    private val deviceAbi: String,
    private val extractor: SafeTarExtractor = SafeTarExtractor,
    private val clock: () -> Long = System::currentTimeMillis,
) {

    /**
     * Installs [manifest] and persists its [InstalledModuleRecord] on success.
     */
    suspend fun install(
        manifest: ToolManifest,
        executionMode: ExecutionMode = executionBackend.mode,
    ): InstalledModuleRecord {
        validateModuleId(manifest.id)
        validateBinaryName(manifest.binary)

        val installedPaths = when (manifest.installSource) {
            InstallSource.ALPINE_APK -> installAlpineApk(manifest, executionMode)
            InstallSource.STATIC_BINARY -> installStaticBinary(manifest)
            InstallSource.PYTHON_PIP -> installPythonPip(manifest, executionMode)
            InstallSource.WORDLIST_PACK -> installWordlistPack(manifest)
        }

        val record = InstalledModuleRecord(
            moduleId = manifest.id,
            installSource = manifest.installSource,
            installedPaths = installedPaths,
            installedAtEpochMs = clock(),
        )
        installedStore.put(record)
        return record
    }

    /**
     * Uninstalls [manifest] and removes its persisted [InstalledModuleRecord].
     */
    suspend fun uninstall(
        manifest: ToolManifest,
        executionMode: ExecutionMode = executionBackend.mode,
    ) {
        validateModuleId(manifest.id)
        validateBinaryName(manifest.binary)

        when (manifest.installSource) {
            InstallSource.ALPINE_APK -> uninstallAlpineApk(manifest, executionMode)
            InstallSource.STATIC_BINARY -> uninstallStaticBinary(manifest)
            InstallSource.PYTHON_PIP -> uninstallPythonPip(manifest, executionMode)
            InstallSource.WORDLIST_PACK -> uninstallWordlistPack(manifest)
        }
        installedStore.remove(manifest.id)
    }

    fun isInstalled(moduleId: String): Boolean = installedStore.isInstalled(moduleId)

    fun listInstalled(): Map<String, InstalledModuleRecord> = installedStore.getAll()

    fun calculateModuleDiskUsageBytes(moduleId: String): Long {
        val record = installedStore.get(moduleId) ?: return 0L
        return StorageUsageCalculator.calculateTotalBytes(record.installedPaths.map(::File))
    }

    fun calculateTotalRootfsBytes(): Long = StorageUsageCalculator.calculateSizeBytes(rootfsDir)

    private suspend fun installAlpineApk(
        manifest: ToolManifest,
        executionMode: ExecutionMode,
    ): List<String> {
        val command = buildApkInstallCommand(manifest.packages)
        runInRootfsChecked(command, executionMode, "apk install for '${manifest.id}'")
        return discoverInstalledBinaryPaths(manifest.binary)
    }

    private suspend fun uninstallAlpineApk(
        manifest: ToolManifest,
        executionMode: ExecutionMode,
    ) {
        val command = buildApkUninstallCommand(manifest.packages)
        runInRootfsChecked(command, executionMode, "apk uninstall for '${manifest.id}'")
    }

    private suspend fun installPythonPip(
        manifest: ToolManifest,
        executionMode: ExecutionMode,
    ): List<String> {
        ensureSharedPythonLayer(executionMode)
        val command = buildPipInstallCommand(manifest.packages)
        runInRootfsChecked(command, executionMode, "pip install for '${manifest.id}'")
        return discoverInstalledBinaryPaths(manifest.binary)
    }

    private suspend fun uninstallPythonPip(
        manifest: ToolManifest,
        executionMode: ExecutionMode,
    ) {
        val command = buildPipUninstallCommand(manifest.packages)
        runInRootfsChecked(command, executionMode, "pip uninstall for '${manifest.id}'")
    }

    private suspend fun ensureSharedPythonLayer(executionMode: ExecutionMode) {
        val pythonReadyMarker = File(rootfsDir, PYTHON_LAYER_MARKER)
        val pythonBin = File(rootfsDir, "usr/bin/python3")
        if (pythonReadyMarker.isFile && pythonBin.isFile) {
            return
        }
        val command = buildApkInstallCommand(SHARED_PYTHON_PACKAGES)
        runInRootfsChecked(command, executionMode, "install shared Python 3 runtime")
        if (rootfsDir.isDirectory) {
            pythonReadyMarker.writeText("ready\n", Charsets.UTF_8)
        }
    }

    private suspend fun installStaticBinary(manifest: ToolManifest): List<String> {
        val artifact = resolveArtifactForAbi(manifest)
        val workDir = createTempWorkDir("bin-${manifest.id}")
        val downloadedFile = File(workDir, "${manifest.id}.artifact")
        val extractDir = File(workDir, "extract")

        try {
            downloader.downloadVerified(
                url = artifact.url,
                destinationFile = downloadedFile,
                expectedSha256 = artifact.sha256,
                maxBytes = DEFAULT_STATIC_BINARY_MAX_BYTES,
            )

            val sourceBinary = when (artifact.archiveFormat) {
                ArchiveFormat.RAW -> downloadedFile
                ArchiveFormat.TAR_GZ -> {
                    extractDir.mkdirs()
                    extractor.extractTarGz(
                        archiveFile = downloadedFile,
                        destinationDir = extractDir,
                        allowAbsoluteSymlinks = false,
                    )
                    resolveConfinedEntryFile(extractDir, artifact.entryPath ?: manifest.binary)
                }

                ArchiveFormat.ZIP -> {
                    extractDir.mkdirs()
                    extractZipSafely(downloadedFile, extractDir)
                    resolveConfinedEntryFile(extractDir, artifact.entryPath ?: manifest.binary)
                }
            }

            val binDir = resolveConfinedRootfsDir(LOCAL_BIN_REL_DIR)
            if (!binDir.exists() && !binDir.mkdirs()) {
                throw PackageOperationException("Failed to create ${binDir.path}.")
            }

            val targetBinary = resolveConfinedFile(binDir, manifest.binary)
            if (Files.isSymbolicLink(targetBinary.toPath())) {
                throw PackageOperationException(
                    "Refusing to overwrite symbolic link at ${targetBinary.path}."
                )
            }

            Files.copy(
                sourceBinary.toPath(),
                targetBinary.toPath(),
                StandardCopyOption.REPLACE_EXISTING,
            )
            targetBinary.setReadable(true, false)
            targetBinary.setWritable(true, true)
            targetBinary.setExecutable(true, false)

            return listOf(targetBinary.absolutePath)
        } finally {
            AlpineBootstrapManager.deletePathSafely(workDir)
        }
    }

    private fun uninstallStaticBinary(manifest: ToolManifest) {
        val binDir = resolveConfinedRootfsDir(LOCAL_BIN_REL_DIR)
        if (!binDir.isDirectory) return
        val targetBinary = resolveConfinedFile(binDir, manifest.binary)
        val targetPath = targetBinary.toPath()
        if (!Files.isSymbolicLink(targetPath) && Files.isRegularFile(targetPath, LinkOption.NOFOLLOW_LINKS)) {
            Files.deleteIfExists(targetPath)
        }
    }

    private suspend fun installWordlistPack(manifest: ToolManifest): List<String> {
        val artifact = resolveArtifactForAbi(manifest)
        val workDir = createTempWorkDir("wordlist-${manifest.id}")
        val downloadedFile = File(workDir, "${manifest.id}.pack")
        val wordlistsRoot = resolveConfinedRootfsDir(WORDLISTS_REL_DIR)
        if (!wordlistsRoot.exists() && !wordlistsRoot.mkdirs()) {
            throw PackageOperationException("Failed to create ${wordlistsRoot.path}.")
        }
        val stagingDir = resolveConfinedFile(wordlistsRoot, ".${manifest.id}.staging")
        AlpineBootstrapManager.deletePathSafely(stagingDir)

        try {
            downloader.downloadVerified(
                url = artifact.url,
                destinationFile = downloadedFile,
                expectedSha256 = artifact.sha256,
                maxBytes = DEFAULT_WORDLIST_MAX_BYTES,
            )

            if (!stagingDir.mkdirs()) {
                throw PackageOperationException("Failed to create staging directory: ${stagingDir.path}")
            }
            when (artifact.archiveFormat) {
                ArchiveFormat.TAR_GZ -> extractor.extractTarGz(
                    archiveFile = downloadedFile,
                    destinationDir = stagingDir,
                    allowAbsoluteSymlinks = false,
                )
                ArchiveFormat.ZIP -> extractZipSafely(downloadedFile, stagingDir)
                ArchiveFormat.RAW -> {
                    val fileName = sanitizeSingleFileName(artifact.entryPath ?: "${manifest.id}.txt")
                    val dest = File(stagingDir, fileName)
                    Files.copy(
                        downloadedFile.toPath(),
                        dest.toPath(),
                        StandardCopyOption.REPLACE_EXISTING,
                    )
                }
            }

            val targetDir = resolveConfinedFile(wordlistsRoot, manifest.id)
            AlpineBootstrapManager.deletePathSafely(targetDir)
            if (!stagingDir.renameTo(targetDir)) {
                Files.move(stagingDir.toPath(), targetDir.toPath())
            }

            return listOf(targetDir.absolutePath)
        } finally {
            AlpineBootstrapManager.deletePathSafely(workDir)
            AlpineBootstrapManager.deletePathSafely(stagingDir)
        }
    }

    private fun uninstallWordlistPack(manifest: ToolManifest) {
        val wordlistsRoot = resolveConfinedRootfsDir(WORDLISTS_REL_DIR)
        if (!wordlistsRoot.isDirectory) return
        val targetDir = resolveConfinedFile(wordlistsRoot, manifest.id)
        AlpineBootstrapManager.deletePathSafely(targetDir)
    }

    private suspend fun runInRootfsChecked(
        command: List<String>,
        executionMode: ExecutionMode,
        operationDescription: String,
    ) {
        val config = ExecutionConfig(
            mode = executionMode,
            workingDirectory = ExecutionConfig.DEFAULT_WORKING_DIRECTORY,
            rootfsPath = rootfsDir.canonicalPath,
        )
        val logStore = RingBufferLogStore(maxLines = 200)
        var exitCode = -1
        executionBackend.execute(command, config, logStore).collect { event ->
            if (event is ExecutionEvent.Exited) {
                exitCode = event.exitCode
            }
        }
        if (exitCode != 0) {
            val tail = logStore.snapshot().takeLast(10).joinToString(" | ", transform = LogLine::text)
            throw PackageOperationException(
                "Failed to $operationDescription (exit $exitCode): $tail"
            )
        }
    }

    private fun resolveArtifactForAbi(manifest: ToolManifest): ArtifactSpec {
        return manifest.artifacts?.forAbi(deviceAbi)
            ?: throw PackageOperationException(
                "No downloadable artifact configured for module '${manifest.id}' and ABI '$deviceAbi'."
            )
    }

    private fun createTempWorkDir(prefix: String): File {
        val downloadsRoot = File(cacheDir, "pkg_work")
        if (!downloadsRoot.exists() && !downloadsRoot.mkdirs()) {
            throw PackageOperationException("Failed to create package cache directory: ${downloadsRoot.path}")
        }
        val dir = File(downloadsRoot, "$prefix-${System.nanoTime()}")
        if (!dir.mkdirs()) {
            throw PackageOperationException("Failed to create temporary work directory: ${dir.path}")
        }
        return dir
    }

    private fun discoverInstalledBinaryPaths(binary: String): List<String> {
        val candidates = listOf(
            File(rootfsDir, "usr/local/bin/$binary"),
            File(rootfsDir, "usr/bin/$binary"),
            File(rootfsDir, "bin/$binary"),
        )
        return candidates
            .filter { file ->
                val path = file.toPath()
                !Files.isSymbolicLink(path) && Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)
            }
            .map { it.absolutePath }
    }

    private fun resolveConfinedRootfsDir(relativeDir: String): File {
        val canonicalRootfs = rootfsDir.canonicalFile
        val target = File(canonicalRootfs, relativeDir)
        ensureNoSymlinkAncestors(canonicalRootfs.toPath(), target.toPath())
        if (Files.isSymbolicLink(target.toPath())) {
            throw PackageOperationException("Refusing to traverse leaf symbolic link: ${target.path}")
        }
        val resolved = target.toPath().normalize()
        if (!resolved.startsWith(canonicalRootfs.toPath())) {
            throw PackageOperationException("Path '$relativeDir' escapes rootfs.")
        }
        return resolved.toFile()
    }

    private fun resolveConfinedFile(parentDir: File, childName: String): File {
        val canonicalParent = parentDir.canonicalFile
        val target = File(canonicalParent, childName)
        val normalized = target.toPath().normalize()
        if (!normalized.startsWith(canonicalParent.toPath()) || normalized == canonicalParent.toPath()) {
            throw PackageOperationException("Path '$childName' escapes ${canonicalParent.path}.")
        }
        return normalized.toFile()
    }

    private fun resolveConfinedEntryFile(extractDir: File, rawEntryPath: String): File {
        if (rawEntryPath.isBlank() ||
            rawEntryPath.startsWith("/") ||
            rawEntryPath.contains('\u0000') ||
            rawEntryPath.contains('\\') ||
            rawEntryPath.split('/').any { it == ".." || it.isEmpty() }
        ) {
            throw PackageOperationException("Unsafe archive entry_path: '$rawEntryPath'")
        }
        val canonicalRoot = extractDir.toPath().toRealPath()
        val candidate = canonicalRoot.resolve(rawEntryPath).normalize()
        if (!candidate.startsWith(canonicalRoot)) {
            throw PackageOperationException("Archive entry_path escapes extraction directory: '$rawEntryPath'")
        }
        ensureNoSymlinkAncestors(canonicalRoot, candidate)
        if (!Files.exists(candidate, LinkOption.NOFOLLOW_LINKS) ||
            Files.isSymbolicLink(candidate) ||
            !Files.isRegularFile(candidate, LinkOption.NOFOLLOW_LINKS)
        ) {
            throw PackageOperationException("Expected binary entry '$rawEntryPath' not found as regular file.")
        }
        return candidate.toFile()
    }

    private fun sanitizeSingleFileName(rawName: String): String {
        val name = rawName.substringAfterLast('/')
        if (!BINARY_NAME_REGEX.matches(name) || name == "." || name == "..") {
            throw PackageOperationException("Unsafe filename '$rawName'.")
        }
        return name
    }

    private fun extractZipSafely(
        zipFile: File,
        destinationDir: File,
        maxEntries: Int = SafeTarExtractor.DEFAULT_MAX_ENTRIES,
        maxTotalBytes: Long = SafeTarExtractor.DEFAULT_MAX_TOTAL_BYTES,
    ) {
        val canonicalDestRoot = destinationDir.toPath().toRealPath()
        var entries = 0
        var totalBytes = 0L
        val buffer = ByteArray(8192)

        ZipInputStream(BufferedInputStream(zipFile.inputStream(), 8192)).use { zipIn ->
            while (true) {
                val entry = zipIn.nextEntry ?: break
                entries += 1
                if (entries > maxEntries) {
                    throw TarSecurityException("ZIP archive exceeds maximum entry count ($maxEntries).")
                }

                val name = entry.name
                if (name.startsWith("/") || name.contains('\u0000') || name.contains('\\')) {
                    throw TarSecurityException("Unsafe ZIP entry name: '$name'")
                }
                val clean = name.removePrefix("./").trimEnd('/')
                if (clean.isEmpty() || clean == ".") {
                    zipIn.closeEntry()
                    continue
                }
                if (clean.split('/').any { it == ".." || it == "." || it.isEmpty() }) {
                    throw TarSecurityException("ZIP entry attempts path traversal: '$name'")
                }

                val destPath = canonicalDestRoot.resolve(clean).normalize()
                if (!destPath.startsWith(canonicalDestRoot)) {
                    throw TarSecurityException("ZIP entry escapes destination root: '$name'")
                }
                ensureNoSymlinkAncestors(canonicalDestRoot, destPath)

                if (entry.isDirectory) {
                    Files.createDirectories(destPath)
                } else {
                    destPath.parent?.let { Files.createDirectories(it) }
                    if (Files.isSymbolicLink(destPath)) {
                        throw TarSecurityException("Refusing to overwrite symlink during ZIP extraction: $destPath")
                    }
                    val outFile = destPath.toFile()
                    outFile.outputStream().use { out ->
                        while (true) {
                            val read = zipIn.read(buffer)
                            if (read == -1) break
                            if (read > 0) {
                                totalBytes += read
                                if (totalBytes > maxTotalBytes) {
                                    throw TarSecurityException(
                                        "ZIP extraction exceeded maximum allowed size ($maxTotalBytes bytes)."
                                    )
                                }
                                out.write(buffer, 0, read)
                            }
                        }
                        out.flush()
                    }
                }
                zipIn.closeEntry()
            }
        }
    }

    private fun ensureNoSymlinkAncestors(canonicalRoot: Path, targetPath: Path) {
        val relativeParent = canonicalRoot.relativize(targetPath).parent ?: return
        var current = canonicalRoot
        for (component in relativeParent) {
            current = current.resolve(component)
            if (Files.isSymbolicLink(current)) {
                throw TarSecurityException("Refusing to traverse symbolic link ancestor: $current")
            }
        }
    }

    companion object {
        private val MODULE_ID_REGEX = Regex("^[a-z0-9-]+$")
        private val BINARY_NAME_REGEX = Regex("^[a-zA-Z0-9][a-zA-Z0-9._-]*$")
        private val PACKAGE_NAME_REGEX = Regex("^[a-zA-Z0-9][a-zA-Z0-9._+-]*$")

        private const val LOCAL_BIN_REL_DIR = "usr/local/bin"
        private const val WORDLISTS_REL_DIR = "usr/share/wordlists"
        private const val PYTHON_LAYER_MARKER = ".pocketsec-python3-ready"
        private const val DEFAULT_STATIC_BINARY_MAX_BYTES = 100L * 1024L * 1024L
        private const val DEFAULT_WORDLIST_MAX_BYTES = 150L * 1024L * 1024L

        val SHARED_PYTHON_PACKAGES: List<String> = listOf("python3", "py3-pip")

        /**
         * Validates every package name against `^[a-zA-Z0-9][a-zA-Z0-9._+-]*$` (rejecting leading `-`
         * option injection like `--allow-untrusted`).
         */
        fun validatePackageNames(packages: List<String>): List<String> {
            require(packages.isNotEmpty()) { "Package list must not be empty." }
            for (pkg in packages) {
                require(PACKAGE_NAME_REGEX.matches(pkg) && !pkg.contains('\u0000')) {
                    "Invalid package name '$pkg': must match ^[a-zA-Z0-9][a-zA-Z0-9._+-]*$."
                }
            }
            return packages
        }

        fun buildApkInstallCommand(packages: List<String>): List<String> {
            val validated = validatePackageNames(packages)
            return listOf("apk", "add", "--no-cache", "--") + validated
        }

        fun buildApkUninstallCommand(packages: List<String>): List<String> {
            val validated = validatePackageNames(packages)
            return listOf("apk", "del", "--") + validated
        }

        fun buildPipInstallCommand(packages: List<String>): List<String> {
            val validated = validatePackageNames(packages)
            return listOf(
                "python3",
                "-m",
                "pip",
                "install",
                "--no-cache-dir",
                "--break-system-packages",
                "--",
            ) + validated
        }

        fun buildPipUninstallCommand(packages: List<String>): List<String> {
            val validated = validatePackageNames(packages)
            return listOf("python3", "-m", "pip", "uninstall", "-y", "--") + validated
        }

        private fun validateModuleId(moduleId: String) {
            require(MODULE_ID_REGEX.matches(moduleId)) {
                "Invalid module id '$moduleId'."
            }
        }

        private fun validateBinaryName(binary: String) {
            require(BINARY_NAME_REGEX.matches(binary) && binary != "." && binary != "..") {
                "Invalid binary name '$binary'."
            }
        }
    }
}

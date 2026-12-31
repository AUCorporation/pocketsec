package com.aucorp.pocketsec.data.packages

import com.aucorp.pocketsec.core.ExecutionConfig
import com.aucorp.pocketsec.core.ExecutionMode
import com.aucorp.pocketsec.core.bootstrap.AlpineBootstrapManager
import com.aucorp.pocketsec.core.bootstrap.DownloadProgress
import com.aucorp.pocketsec.core.bootstrap.HttpsDownloader
import com.aucorp.pocketsec.core.bootstrap.SafeTarExtractor
import com.aucorp.pocketsec.core.bootstrap.Sha256Verifier
import com.aucorp.pocketsec.core.bootstrap.TarSecurityException
import com.aucorp.pocketsec.core.execution.ExecutionBackend
import com.aucorp.pocketsec.core.execution.ExecutionEvent
import com.aucorp.pocketsec.core.execution.RingBufferLogStore
import com.aucorp.pocketsec.domain.ApkInstallProgressParser
import com.aucorp.pocketsec.domain.InstallProgressThrottler
import com.aucorp.pocketsec.domain.ModuleInstallPhase
import com.aucorp.pocketsec.domain.ModuleInstallProgress
import com.aucorp.pocketsec.domain.NucleiRuntimeConfig
import com.aucorp.pocketsec.domain.model.ArchiveFormat
import com.aucorp.pocketsec.domain.model.ArtifactSpec
import com.aucorp.pocketsec.domain.model.InstallSource
import com.aucorp.pocketsec.domain.model.ModuleType
import com.aucorp.pocketsec.domain.model.ToolManifest
import java.io.BufferedInputStream
import java.io.File
import java.io.IOException
import java.nio.file.FileVisitResult
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.SimpleFileVisitor
import java.nio.file.StandardCopyOption
import java.nio.file.attribute.BasicFileAttributes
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
    private val onBeforeUninstall: (suspend (ToolManifest) -> Unit)? = null,
) {

    /**
     * Installs [manifest] and persists its [InstalledModuleRecord] on success,
     * emitting throttled real progress updates via [onProgress].
     */
    suspend fun install(
        manifest: ToolManifest,
        executionMode: ExecutionMode = executionBackend.mode,
        onProgress: (ModuleInstallProgress) -> Unit = {},
    ): InstalledModuleRecord {
        validateModuleId(manifest.id)
        if (manifest.installSource != InstallSource.WORDLIST_PACK && manifest.moduleType != ModuleType.RESOURCE) {
            requireValidBinaryName(manifest)
        } else {
            manifest.binary?.let(::validateBinaryName)
        }

        val throttler = InstallProgressThrottler(onEmit = onProgress)
        throttler.emit(ModuleInstallProgress(phase = ModuleInstallPhase.PREPARING, fraction = null))

        val installedPaths = when (manifest.installSource) {
            InstallSource.ALPINE_APK -> installAlpineApk(manifest, executionMode, throttler)
            InstallSource.STATIC_BINARY -> installStaticBinary(manifest, executionMode, throttler)
            InstallSource.PYTHON_PIP -> installPythonPip(manifest, executionMode, throttler)
            InstallSource.PYTHON_DATASET -> installPythonDataset(manifest, executionMode, throttler)
            InstallSource.WORDLIST_PACK -> installWordlistPack(manifest, throttler)
        }

        val record = InstalledModuleRecord(
            moduleId = manifest.id,
            installSource = manifest.installSource,
            installedPaths = installedPaths,
            installedAtEpochMs = clock(),
        )
        installedStore.put(record)
        throttler.emit(
            ModuleInstallProgress(
                phase = ModuleInstallPhase.FINALIZING,
                fraction = if (manifest.installSource == InstallSource.PYTHON_PIP) null else 1.0f,
            )
        )
        return record
    }

    /**
     * Uninstalls [manifest] with shared-package protection and post-uninstall verification,
     * removing its persisted [InstalledModuleRecord] strictly after verified removal succeeds.
     */
    suspend fun uninstall(
        manifest: ToolManifest,
        executionMode: ExecutionMode = executionBackend.mode,
        installedManifestsById: Map<String, ToolManifest> = emptyMap(),
    ) {
        validateModuleId(manifest.id)
        if (manifest.installSource != InstallSource.WORDLIST_PACK && manifest.moduleType != ModuleType.RESOURCE) {
            requireValidBinaryName(manifest)
        } else {
            manifest.binary?.let(::validateBinaryName)
        }

        onBeforeUninstall?.invoke(manifest)

        val existingRecord = installedStore.get(manifest.id)
        val installedIds = installedStore.getAll().keys
        val binaryShared = isBinarySharedByOtherInstalled(
            manifest = manifest,
            installedModuleIds = installedIds,
            manifestsById = installedManifestsById,
        )

        when (manifest.installSource) {
            InstallSource.ALPINE_APK -> uninstallAlpineApk(
                manifest = manifest,
                executionMode = executionMode,
                installedIds = installedIds,
                installedManifestsById = installedManifestsById,
                binaryShared = binaryShared,
            )
            InstallSource.STATIC_BINARY -> uninstallStaticBinary(
                manifest = manifest,
                executionMode = executionMode,
                installedIds = installedIds,
                installedManifestsById = installedManifestsById,
                existingRecord = existingRecord,
                binaryShared = binaryShared,
            )
            InstallSource.PYTHON_PIP -> uninstallPythonPip(manifest, executionMode, binaryShared)
            InstallSource.PYTHON_DATASET -> uninstallPythonDataset(manifest, existingRecord, binaryShared)
            InstallSource.WORDLIST_PACK -> uninstallWordlistPack(manifest, existingRecord)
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

    /**
     * Reconciles persisted [InstalledModuleRecord]s against the actual filesystem state inside
     * [rootfsDir], removing any stale/ghost entries and returning the removed module IDs.
     */
    fun reconcileInstalledModules(manifestsById: Map<String, ToolManifest>): Set<String> {
        val markerPath = File(rootfsDir, AlpineBootstrapManager.VERSION_MARKER_FILE).toPath()
        val isBootstrapped = rootfsDir.isDirectory &&
            !Files.isSymbolicLink(markerPath) &&
            Files.isRegularFile(markerPath, LinkOption.NOFOLLOW_LINKS)

        val currentRecords = installedStore.getAll()
        if (!isBootstrapped) {
            if (currentRecords.isNotEmpty()) {
                installedStore.clear()
            }
            return currentRecords.keys
        }

        val apkDb = StorageUsageCalculator.parseApkInstalledDb(rootfsDir)
        val removedIds = LinkedHashSet<String>()

        for ((moduleId, record) in currentRecords) {
            val manifest = manifestsById[moduleId]
            if (!isModulePresentInRootfs(record, manifest, apkDb)) {
                installedStore.remove(moduleId)
                removedIds.add(moduleId)
            }
        }

        return removedIds
    }

    /**
     * Removes cached files and subdirectories inside pip/apk/tmp cache directories within [rootfsDir],
     * preserving the directories themselves, never following symlinks, and never touching APK metadata.
     */
    internal fun cleanupRuntimeCaches() {
        val canonicalRootfs = runCatching { rootfsDir.toPath().toRealPath() }.getOrNull() ?: return
        for (segments in RUNTIME_CACHE_DIR_SEGMENTS) {
            var current = canonicalRootfs
            var valid = true
            for (segment in segments) {
                current = current.resolve(segment)
                if (!Files.exists(current, LinkOption.NOFOLLOW_LINKS) ||
                    Files.isSymbolicLink(current) ||
                    !Files.isDirectory(current, LinkOption.NOFOLLOW_LINKS)
                ) {
                    valid = false
                    break
                }
            }
            if (!valid) continue
            val realDir = runCatching { current.toRealPath() }.getOrNull() ?: continue
            if (!realDir.startsWith(canonicalRootfs)) continue

            runCatching {
                Files.newDirectoryStream(realDir).use { stream ->
                    for (child in stream) {
                        AlpineBootstrapManager.deletePathSafely(child.toFile())
                    }
                }
            }
        }
    }

    private fun isModulePresentInRootfs(
        record: InstalledModuleRecord,
        manifest: ToolManifest?,
        apkDb: Map<String, ApkPackageEntry>,
    ): Boolean {
        return when (record.installSource) {
            InstallSource.ALPINE_APK -> {
                if (manifest != null && manifest.packages.isNotEmpty() && apkDb.isNotEmpty()) {
                    manifest.packages.all { it in apkDb }
                } else {
                    (manifest?.binary?.let { discoverInstalledBinaryPaths(it).isNotEmpty() } == true) ||
                        hasAnyRecordedConfinedFile(record.installedPaths, excludeBusybox = true)
                }
            }

            InstallSource.PYTHON_PIP -> {
                val pythonPresent = StorageUsageCalculator.resolveConfinedRegularFile(
                    rootfsDir = rootfsDir,
                    candidate = File(rootfsDir, "usr/bin/python3"),
                    excludeBusybox = true,
                ) != null
                if (!pythonPresent) {
                    false
                } else {
                    (manifest != null && StorageUsageCalculator.discoverPythonPipFiles(rootfsDir, manifest).isNotEmpty()) ||
                        (manifest?.binary?.let { discoverInstalledBinaryPaths(it).isNotEmpty() } == true) ||
                        hasAnyRecordedConfinedFile(record.installedPaths, excludeBusybox = true)
                }
            }

            InstallSource.PYTHON_DATASET -> {
                val pythonPresent = StorageUsageCalculator.resolveConfinedRegularFile(
                    rootfsDir = rootfsDir,
                    candidate = File(rootfsDir, "usr/bin/python3"),
                    excludeBusybox = true,
                ) != null
                val scriptPresent = manifest?.binary?.let { bin ->
                    StorageUsageCalculator.resolveConfinedRegularFile(
                        rootfsDir = rootfsDir,
                        candidate = File(rootfsDir, "$LOCAL_BIN_REL_DIR/$bin"),
                        excludeBusybox = true,
                    ) != null
                } ?: hasAnyRecordedConfinedFile(record.installedPaths, excludeBusybox = true)
                val datasetDir = File(rootfsDir, "$POCKETSEC_DATA_REL_DIR/${record.moduleId}")
                pythonPresent && scriptPresent && StorageUsageCalculator.hasAnyRegularFile(datasetDir)
            }

            InstallSource.STATIC_BINARY -> {
                val binaryOrRecordedPresent =
                    (manifest?.binary?.let { discoverInstalledBinaryPaths(it).isNotEmpty() } == true) ||
                        hasAnyRecordedConfinedFile(record.installedPaths, excludeBusybox = true)
                if (!binaryOrRecordedPresent) {
                    false
                } else if (manifest != null && "python3" in manifest.packages) {
                    StorageUsageCalculator.resolveConfinedRegularFile(
                        rootfsDir = rootfsDir,
                        candidate = File(rootfsDir, "usr/bin/python3"),
                        excludeBusybox = true,
                    ) != null
                } else {
                    true
                }
            }

            InstallSource.WORDLIST_PACK -> {
                val targetDir = if (manifest != null) {
                    runCatching { resolveResourceTargetDir(manifest) }.getOrNull()
                } else {
                    File(rootfsDir, "$WORDLISTS_REL_DIR/${record.moduleId}")
                }
                (targetDir != null && StorageUsageCalculator.hasAnyRegularFile(targetDir)) ||
                    record.installedPaths.any { StorageUsageCalculator.hasAnyRegularFile(File(it)) }
            }
        }
    }

    private fun hasAnyRecordedConfinedFile(
        installedPaths: List<String>,
        excludeBusybox: Boolean,
    ): Boolean {
        return installedPaths.any { rawPath ->
            StorageUsageCalculator.resolveConfinedRegularFile(
                rootfsDir = rootfsDir,
                candidate = File(rawPath),
                excludeBusybox = excludeBusybox,
            ) != null
        }
    }

    private suspend fun installAlpineApk(
        manifest: ToolManifest,
        executionMode: ExecutionMode,
        throttler: InstallProgressThrottler,
    ): List<String> {
        val command = buildApkInstallCommand(manifest.packages)
        try {
            runInRootfsChecked(
                command = command,
                executionMode = executionMode,
                operationDescription = "apk install for '${manifest.id}'",
                onOutputLine = { line ->
                    ApkInstallProgressParser.parseApkLine(line)?.let(throttler::emit)
                },
            )
            return StorageUsageCalculator.discoverModuleFilePaths(rootfsDir, manifest)
                .ifEmpty { manifest.binary?.let(::discoverInstalledBinaryPaths).orEmpty() }
        } finally {
            cleanupRuntimeCaches()
        }
    }

    private suspend fun uninstallAlpineApk(
        manifest: ToolManifest,
        executionMode: ExecutionMode,
        installedIds: Set<String>,
        installedManifestsById: Map<String, ToolManifest>,
        binaryShared: Boolean,
    ) {
        val exclusivePackages = computeExclusiveApkPackages(
            manifest = manifest,
            installedModuleIds = installedIds,
            manifestsById = installedManifestsById,
        )

        try {
            val apkDb = StorageUsageCalculator.parseApkInstalledDb(rootfsDir)
            val packagesToRemove = if (apkDb.isNotEmpty()) {
                exclusivePackages.filter { it in apkDb }
            } else {
                exclusivePackages
            }

            if (packagesToRemove.isNotEmpty()) {
                val command = buildApkUninstallCommand(packagesToRemove)
                runInRootfsChecked(command, executionMode, "apk uninstall for '${manifest.id}'")

                // Post-uninstall verification: prevent ghost uninstalls where apk exits 0 yet files survive.
                val postApkDb = StorageUsageCalculator.parseApkInstalledDb(rootfsDir)
                if (postApkDb.isNotEmpty()) {
                    val remaining = packagesToRemove.filter { it in postApkDb }
                    if (remaining.isNotEmpty()) {
                        throw PackageOperationException(
                            "Failed to uninstall '${manifest.id}': package(s) [${remaining.joinToString()}] " +
                                "still present in Alpine APK database after 'apk del --no-network'."
                        )
                    }
                }

                val binary = manifest.binary
                if (binary != null && !binaryShared && discoverInstalledBinaryPaths(binary).isNotEmpty()) {
                    throw PackageOperationException(
                        "Failed to uninstall '${manifest.id}': binary '$binary' still exists inside " +
                            "Alpine rootfs after 'apk del --no-network'."
                    )
                }
            } else {
                // Package already absent from apkDb (e.g., partial prior state) or all packages shared.
                val binary = manifest.binary
                if (binary != null && !binaryShared && exclusivePackages.isNotEmpty()) {
                    cleanupOrVerifyStrayExclusiveBinary(
                        moduleId = manifest.id,
                        binary = binary,
                        apkDb = apkDb,
                    )
                }
            }
        } finally {
            cleanupRuntimeCaches()
        }
    }

    private fun cleanupOrVerifyStrayExclusiveBinary(
        moduleId: String,
        binary: String,
        apkDb: Map<String, ApkPackageEntry>,
    ) {
        val ownedPaths = HashSet<String>()
        for (entry in apkDb.values) {
            ownedPaths.addAll(entry.filePaths)
        }

        val candidateRelPaths = listOf(
            "usr/local/bin/$binary",
            "usr/bin/$binary",
            "bin/$binary",
        )
        for (relPath in candidateRelPaths) {
            val candidate = File(rootfsDir, relPath)
            val resolved = StorageUsageCalculator.resolveConfinedRegularFile(
                rootfsDir = rootfsDir,
                candidate = candidate,
                excludeBusybox = true,
            ) ?: continue
            if (relPath in ownedPaths) {
                continue
            }
            val candPath = candidate.toPath()
            if (!Files.isSymbolicLink(candPath) && Files.isRegularFile(candPath, LinkOption.NOFOLLOW_LINKS)) {
                deleteConfinedFileOrSymlink(candidate)
            } else if (Files.isSymbolicLink(candPath) && resolved.name != "busybox") {
                // Remove unowned stray symlink inside rootfs without following target.
                deleteConfinedFileOrSymlink(candidate)
            }
        }

        if (discoverInstalledBinaryPaths(binary).isNotEmpty()) {
            throw PackageOperationException(
                "Failed to uninstall '$moduleId': binary '$binary' still exists inside Alpine rootfs."
            )
        }
    }

    private suspend fun installPythonPip(
        manifest: ToolManifest,
        executionMode: ExecutionMode,
        throttler: InstallProgressThrottler,
    ): List<String> {
        try {
            ensureSharedPythonLayer(executionMode, throttler)
            val command = buildPipInstallCommand(manifest.packages)
            runInRootfsChecked(
                command = command,
                executionMode = executionMode,
                operationDescription = "pip install for '${manifest.id}'",
                onOutputLine = { line ->
                    ApkInstallProgressParser.parsePipLine(line)?.let(throttler::emit)
                },
            )
            return StorageUsageCalculator.discoverModuleFilePaths(rootfsDir, manifest)
                .ifEmpty { manifest.binary?.let(::discoverInstalledBinaryPaths).orEmpty() }
        } finally {
            cleanupRuntimeCaches()
        }
    }

    private suspend fun uninstallPythonPip(
        manifest: ToolManifest,
        executionMode: ExecutionMode,
        binaryShared: Boolean,
    ) {
        val command = buildPipUninstallCommand(manifest.packages)
        try {
            runInRootfsChecked(command, executionMode, "pip uninstall for '${manifest.id}'")
            val binary = manifest.binary
            if (binary != null && !binaryShared && discoverInstalledBinaryPaths(binary).isNotEmpty()) {
                throw PackageOperationException(
                    "Failed to uninstall '${manifest.id}': binary '$binary' still exists inside " +
                        "Alpine rootfs after pip uninstall."
                )
            }
        } finally {
            cleanupRuntimeCaches()
        }
    }

    private suspend fun ensureSharedPythonLayer(
        executionMode: ExecutionMode,
        throttler: InstallProgressThrottler,
    ) {
        val pythonReadyMarker = File(rootfsDir, PYTHON_LAYER_MARKER)
        val pythonBin = File(rootfsDir, "usr/bin/python3")
        if (pythonReadyMarker.isFile && pythonBin.isFile) {
            return
        }
        throttler.emit(ModuleInstallProgress(phase = ModuleInstallPhase.INSTALLING_PACKAGES, fraction = null))
        val command = buildApkInstallCommand(SHARED_PYTHON_PACKAGES)
        runInRootfsChecked(
            command = command,
            executionMode = executionMode,
            operationDescription = "install shared Python 3 runtime",
            onOutputLine = { line ->
                ApkInstallProgressParser.parseApkLine(line)?.let(throttler::emit)
            },
        )
        if (rootfsDir.isDirectory) {
            pythonReadyMarker.writeText("ready\n", Charsets.UTF_8)
        }
    }

    private suspend fun installStaticBinary(
        manifest: ToolManifest,
        executionMode: ExecutionMode,
        throttler: InstallProgressThrottler,
    ): List<String> {
        val binaryName = requireValidBinaryName(manifest)
        val artifact = resolveArtifactForAbi(manifest)

        if (manifest.packages.isNotEmpty()) {
            val apkDb = StorageUsageCalculator.parseApkInstalledDb(rootfsDir)
            val pythonPresent = StorageUsageCalculator.resolveConfinedRegularFile(
                rootfsDir = rootfsDir,
                candidate = File(rootfsDir, "usr/bin/python3"),
                excludeBusybox = true,
            ) != null
            val missingPackages = manifest.packages.filter { pkg ->
                when {
                    pkg == "python3" && pythonPresent -> false
                    apkDb.isNotEmpty() && pkg in apkDb -> false
                    else -> true
                }
            }
            if (missingPackages.isNotEmpty()) {
                try {
                    throttler.emit(
                        ModuleInstallProgress(
                            phase = ModuleInstallPhase.INSTALLING_PACKAGES,
                            fraction = null,
                        )
                    )
                    val command = buildApkInstallCommand(missingPackages)
                    runInRootfsChecked(
                        command = command,
                        executionMode = executionMode,
                        operationDescription = "install runtime packages for '${manifest.id}'",
                        onOutputLine = { line ->
                            ApkInstallProgressParser.parseApkLine(line)?.let(throttler::emit)
                        },
                    )
                } finally {
                    cleanupRuntimeCaches()
                }
            }
        }

        val workDir = createTempWorkDir("bin-${manifest.id}")
        val downloadedFile = File(workDir, "${manifest.id}.artifact")
        val extractDir = File(workDir, "extract")

        try {
            downloader.downloadVerified(
                url = artifact.url,
                destinationFile = downloadedFile,
                expectedSha256 = artifact.sha256,
                maxBytes = DEFAULT_STATIC_BINARY_MAX_BYTES,
                onProgress = { dp -> emitDownloadProgress(throttler, dp, maxFraction = 0.80f) },
            )
            throttler.emit(
                ModuleInstallProgress(
                    phase = ModuleInstallPhase.VERIFYING,
                    fraction = 0.82f,
                )
            )
            // Defense-in-depth SHA-256 verification before archive extraction.
            Sha256Verifier.verifyOrThrow(
                file = downloadedFile,
                expectedSha256 = artifact.sha256,
                deleteOnFailure = true,
            )

            val sourceBinary = when (artifact.archiveFormat) {
                ArchiveFormat.RAW -> {
                    throttler.emit(
                        ModuleInstallProgress(
                            phase = ModuleInstallPhase.EXTRACTING,
                            fraction = 0.95f,
                        )
                    )
                    downloadedFile
                }
                ArchiveFormat.TAR_GZ -> {
                    extractDir.mkdirs()
                    extractor.extractTarGz(
                        archiveFile = downloadedFile,
                        destinationDir = extractDir,
                        allowAbsoluteSymlinks = false,
                        onProgress = { read, total ->
                            emitExtractionProgress(
                                throttler = throttler,
                                bytesRead = read,
                                totalBytes = total,
                                minFraction = 0.85f,
                                maxFraction = 0.99f,
                            )
                        },
                    )
                    resolveConfinedEntryFile(extractDir, artifact.entryPath ?: binaryName)
                }

                ArchiveFormat.ZIP -> {
                    extractDir.mkdirs()
                    extractZipSafely(
                        zipFile = downloadedFile,
                        destinationDir = extractDir,
                        onProgress = { read, total ->
                            emitExtractionProgress(
                                throttler = throttler,
                                bytesRead = read,
                                totalBytes = total,
                                minFraction = 0.85f,
                                maxFraction = 0.99f,
                            )
                        },
                    )
                    resolveConfinedEntryFile(extractDir, artifact.entryPath ?: binaryName)
                }
            }

            val binDir = resolveConfinedRootfsDir(LOCAL_BIN_REL_DIR)
            if (!binDir.exists() && !binDir.mkdirs()) {
                throw PackageOperationException("Failed to create ${binDir.path}.")
            }

            val targetBinary = resolveConfinedFile(binDir, binaryName)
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

            val installed = mutableListOf(targetBinary.absolutePath)

            val licenseEntry = artifact.licenseEntryPath
            if (licenseEntry != null && artifact.archiveFormat != ArchiveFormat.RAW) {
                val sourceLicense = resolveConfinedEntryFile(extractDir, licenseEntry)
                val licenseDir = resolveConfinedRootfsDir("$POCKETSEC_LICENSES_REL_DIR/${manifest.id}")
                if (!licenseDir.exists() && !licenseDir.mkdirs()) {
                    throw PackageOperationException("Failed to create ${licenseDir.path}.")
                }
                val targetLicense = resolveConfinedFile(licenseDir, "LICENSE")
                if (Files.isSymbolicLink(targetLicense.toPath())) {
                    throw PackageOperationException(
                        "Refusing to overwrite symbolic link at ${targetLicense.path}."
                    )
                }
                Files.copy(
                    sourceLicense.toPath(),
                    targetLicense.toPath(),
                    StandardCopyOption.REPLACE_EXISTING,
                )
                targetLicense.setReadable(true, false)
                targetLicense.setWritable(true, true)
                targetLicense.setExecutable(false, false)
                installed.add(targetLicense.absolutePath)
            } else {
                val externalLicenseArtifact = manifest.artifacts?.license
                if (externalLicenseArtifact != null && artifact.archiveFormat == ArchiveFormat.RAW) {
                    val downloadedLicense = File(workDir, "${manifest.id}.license")
                    downloader.downloadVerified(
                        url = externalLicenseArtifact.url,
                        destinationFile = downloadedLicense,
                        expectedSha256 = externalLicenseArtifact.sha256,
                        maxBytes = DEFAULT_LICENSE_MAX_BYTES,
                    )
                    Sha256Verifier.verifyOrThrow(
                        file = downloadedLicense,
                        expectedSha256 = externalLicenseArtifact.sha256,
                        deleteOnFailure = true,
                    )
                    val licenseDir = resolveConfinedRootfsDir("$POCKETSEC_LICENSES_REL_DIR/${manifest.id}")
                    if (!licenseDir.exists() && !licenseDir.mkdirs()) {
                        throw PackageOperationException("Failed to create ${licenseDir.path}.")
                    }
                    val licenseFileName = sanitizeSingleFileName(externalLicenseArtifact.entryPath ?: "LICENSE")
                    val targetLicense = resolveConfinedFile(licenseDir, licenseFileName)
                    if (Files.isSymbolicLink(targetLicense.toPath())) {
                        throw PackageOperationException(
                            "Refusing to overwrite symbolic link at ${targetLicense.path}."
                        )
                    }
                    Files.copy(
                        downloadedLicense.toPath(),
                        targetLicense.toPath(),
                        StandardCopyOption.REPLACE_EXISTING,
                    )
                    targetLicense.setReadable(true, false)
                    targetLicense.setWritable(true, true)
                    targetLicense.setExecutable(false, false)
                    installed.add(targetLicense.absolutePath)
                }
            }

            if (manifest.id == "nuclei") {
                NucleiRuntimeConfig.ensureNucleiIgnoreFile(rootfsDir)
            }

            return installed
        } finally {
            AlpineBootstrapManager.deletePathSafely(workDir)
        }
    }

    private suspend fun uninstallStaticBinary(
        manifest: ToolManifest,
        executionMode: ExecutionMode,
        installedIds: Set<String>,
        installedManifestsById: Map<String, ToolManifest>,
        existingRecord: InstalledModuleRecord?,
        binaryShared: Boolean,
    ) {
        val binaryName = requireValidBinaryName(manifest)

        // Remove exclusive APK runtime dependencies FIRST so a failed `apk del` never leaves
        // the binary/license half-deleted while preserving the installed record.
        if (manifest.packages.isNotEmpty()) {
            val exclusivePackages = computeExclusiveApkPackages(
                manifest = manifest,
                installedModuleIds = installedIds,
                manifestsById = installedManifestsById,
            )
            if (exclusivePackages.isNotEmpty()) {
                val apkDb = StorageUsageCalculator.parseApkInstalledDb(rootfsDir)
                val packagesToRemove = if (apkDb.isNotEmpty()) {
                    exclusivePackages.filter { it in apkDb }
                } else {
                    exclusivePackages
                }
                if (packagesToRemove.isNotEmpty()) {
                    try {
                        val command = buildApkUninstallCommand(packagesToRemove)
                        runInRootfsChecked(command, executionMode, "apk uninstall runtime packages for '${manifest.id}'")
                    } finally {
                        cleanupRuntimeCaches()
                    }
                }
            }
        }

        if (!binaryShared) {
            val binDir = resolveConfinedRootfsDir(LOCAL_BIN_REL_DIR)
            if (binDir.isDirectory) {
                val targetBinary = resolveConfinedFile(binDir, binaryName)
                deleteConfinedFileOrSymlink(targetBinary)
            }
        }
        val licenseDir = resolveConfinedRootfsDir("$POCKETSEC_LICENSES_REL_DIR/${manifest.id}")
        AlpineBootstrapManager.deletePathSafely(licenseDir)
        val protectedRelativePaths = if (binaryShared) {
            setOf("$LOCAL_BIN_REL_DIR/$binaryName")
        } else {
            emptySet()
        }
        cleanupRecordedConfinedFiles(
            record = existingRecord,
            deleteDirectories = false,
            protectedRelativePaths = protectedRelativePaths,
        )
        if (manifest.id == "nuclei") {
            NucleiRuntimeConfig.cleanupNucleiIgnoreFile(rootfsDir)
        }
    }

    private suspend fun installPythonDataset(
        manifest: ToolManifest,
        executionMode: ExecutionMode,
        throttler: InstallProgressThrottler,
    ): List<String> {
        val binaryName = requireValidBinaryName(manifest)
        val datasetArtifact = manifest.artifacts?.noarch
            ?: throw PackageOperationException(
                "No noarch dataset artifact configured for module '${manifest.id}'."
            )

        val pythonPresent = StorageUsageCalculator.resolveConfinedRegularFile(
            rootfsDir = rootfsDir,
            candidate = File(rootfsDir, "usr/bin/python3"),
            excludeBusybox = true,
        ) != null
        if (!pythonPresent && manifest.packages.isNotEmpty()) {
            try {
                throttler.emit(
                    ModuleInstallProgress(
                        phase = ModuleInstallPhase.INSTALLING_PACKAGES,
                        fraction = null,
                    )
                )
                val command = buildApkInstallCommand(manifest.packages)
                runInRootfsChecked(
                    command = command,
                    executionMode = executionMode,
                    operationDescription = "install runtime packages for '${manifest.id}'",
                    onOutputLine = { line ->
                        ApkInstallProgressParser.parseApkLine(line)?.let(throttler::emit)
                    },
                )
            } finally {
                cleanupRuntimeCaches()
            }
        }

        val workDir = createTempWorkDir("dataset-${manifest.id}")
        val downloadedDataset = File(workDir, "${manifest.id}.dataset")
        val downloadedLicense = File(workDir, "${manifest.id}.license")

        try {
            downloader.downloadVerified(
                url = datasetArtifact.url,
                destinationFile = downloadedDataset,
                expectedSha256 = datasetArtifact.sha256,
                maxBytes = DEFAULT_DATASET_MAX_BYTES,
                onProgress = { dp -> emitDownloadProgress(throttler, dp, maxFraction = 0.80f) },
            )
            throttler.emit(
                ModuleInstallProgress(
                    phase = ModuleInstallPhase.VERIFYING,
                    fraction = 0.82f,
                )
            )
            Sha256Verifier.verifyOrThrow(
                file = downloadedDataset,
                expectedSha256 = datasetArtifact.sha256,
                deleteOnFailure = true,
            )

            throttler.emit(
                ModuleInstallProgress(
                    phase = ModuleInstallPhase.EXTRACTING,
                    fraction = 0.92f,
                )
            )
            val dataDir = resolveConfinedRootfsDir("$POCKETSEC_DATA_REL_DIR/${manifest.id}")
            if (!dataDir.exists() && !dataDir.mkdirs()) {
                throw PackageOperationException("Failed to create ${dataDir.path}.")
            }

            val datasetFileName = sanitizeSingleFileName(datasetArtifact.entryPath ?: "${manifest.id}.csv")
            val targetDataset = resolveConfinedFile(dataDir, datasetFileName)
            if (Files.isSymbolicLink(targetDataset.toPath())) {
                throw PackageOperationException("Refusing to overwrite symbolic link at ${targetDataset.path}.")
            }
            Files.copy(
                downloadedDataset.toPath(),
                targetDataset.toPath(),
                StandardCopyOption.REPLACE_EXISTING,
            )
            targetDataset.setReadable(true, false)
            targetDataset.setWritable(true, true)
            targetDataset.setExecutable(false, false)

            val installed = mutableListOf<String>()

            val binDir = resolveConfinedRootfsDir(LOCAL_BIN_REL_DIR)
            if (!binDir.exists() && !binDir.mkdirs()) {
                throw PackageOperationException("Failed to create ${binDir.path}.")
            }
            val targetScript = resolveConfinedFile(binDir, binaryName)
            if (Files.isSymbolicLink(targetScript.toPath())) {
                throw PackageOperationException("Refusing to overwrite symbolic link at ${targetScript.path}.")
            }
            targetScript.writeText(SearchSploitRunnerScript.SCRIPT_CONTENT, Charsets.UTF_8)
            targetScript.setReadable(true, false)
            targetScript.setWritable(true, true)
            targetScript.setExecutable(true, false)

            installed.add(targetScript.absolutePath)
            installed.add(targetDataset.absolutePath)

            val licenseArtifact = manifest.artifacts.license
            if (licenseArtifact != null) {
                downloader.downloadVerified(
                    url = licenseArtifact.url,
                    destinationFile = downloadedLicense,
                    expectedSha256 = licenseArtifact.sha256,
                    maxBytes = DEFAULT_LICENSE_MAX_BYTES,
                )
                Sha256Verifier.verifyOrThrow(
                    file = downloadedLicense,
                    expectedSha256 = licenseArtifact.sha256,
                    deleteOnFailure = true,
                )
                val licenseFileName = sanitizeSingleFileName(licenseArtifact.entryPath ?: "LICENSE.md")
                val targetLicense = resolveConfinedFile(dataDir, licenseFileName)
                if (Files.isSymbolicLink(targetLicense.toPath())) {
                    throw PackageOperationException("Refusing to overwrite symbolic link at ${targetLicense.path}.")
                }
                Files.copy(
                    downloadedLicense.toPath(),
                    targetLicense.toPath(),
                    StandardCopyOption.REPLACE_EXISTING,
                )
                targetLicense.setReadable(true, false)
                targetLicense.setWritable(true, true)
                targetLicense.setExecutable(false, false)
                installed.add(targetLicense.absolutePath)
            }

            return installed
        } finally {
            AlpineBootstrapManager.deletePathSafely(workDir)
        }
    }

    private fun uninstallPythonDataset(
        manifest: ToolManifest,
        existingRecord: InstalledModuleRecord?,
        binaryShared: Boolean,
    ) {
        val binaryName = requireValidBinaryName(manifest)
        if (!binaryShared) {
            val binDir = resolveConfinedRootfsDir(LOCAL_BIN_REL_DIR)
            if (binDir.isDirectory) {
                val targetScript = resolveConfinedFile(binDir, binaryName)
                deleteConfinedFileOrSymlink(targetScript)
            }
        }
        val dataDir = resolveConfinedRootfsDir("$POCKETSEC_DATA_REL_DIR/${manifest.id}")
        AlpineBootstrapManager.deletePathSafely(dataDir)
        val licenseDir = resolveConfinedRootfsDir("$POCKETSEC_LICENSES_REL_DIR/${manifest.id}")
        AlpineBootstrapManager.deletePathSafely(licenseDir)
        val protectedRelativePaths = if (binaryShared) {
            setOf("$LOCAL_BIN_REL_DIR/$binaryName")
        } else {
            emptySet()
        }
        cleanupRecordedConfinedFiles(
            record = existingRecord,
            deleteDirectories = false,
            protectedRelativePaths = protectedRelativePaths,
        )
    }

    internal fun resolveResourceTargetDir(manifest: ToolManifest): File {
        val customRel = manifest.resourceTargetDir
        if (customRel != null) {
            require(customRel in ToolManifest.ALLOWED_RESOURCE_TARGET_DIRS) {
                "Unsupported resource_target_dir '$customRel' for module '${manifest.id}'."
            }
            require(
                !customRel.startsWith("/") &&
                    !customRel.contains('\u0000') &&
                    !customRel.contains('\\') &&
                    customRel.split('/').none { it.isEmpty() || it == "." || it == ".." }
            ) {
                "Invalid resource_target_dir '$customRel'."
            }
            return resolveConfinedRootfsDir(customRel)
        }
        val wordlistsRoot = resolveConfinedRootfsDir(WORDLISTS_REL_DIR)
        return resolveConfinedFile(wordlistsRoot, manifest.id)
    }

    private suspend fun installWordlistPack(
        manifest: ToolManifest,
        throttler: InstallProgressThrottler,
    ): List<String> {
        val artifact = resolveArtifactForAbi(manifest)
        val workDir = createTempWorkDir("wordlist-${manifest.id}")
        val downloadedFile = File(workDir, "${manifest.id}.pack")
        val targetDir = resolveResourceTargetDir(manifest)
        val parentDir = targetDir.parentFile
            ?: throw PackageOperationException("Resource target '${targetDir.path}' has no parent directory.")
        if (!parentDir.exists() && !parentDir.mkdirs()) {
            throw PackageOperationException("Failed to create ${parentDir.path}.")
        }
        val stagingDir = resolveConfinedFile(parentDir, ".${targetDir.name}.staging")
        AlpineBootstrapManager.deletePathSafely(stagingDir)

        try {
            downloader.downloadVerified(
                url = artifact.url,
                destinationFile = downloadedFile,
                expectedSha256 = artifact.sha256,
                maxBytes = DEFAULT_WORDLIST_MAX_BYTES,
                onProgress = { dp -> emitDownloadProgress(throttler, dp, maxFraction = 0.80f) },
            )
            throttler.emit(
                ModuleInstallProgress(
                    phase = ModuleInstallPhase.VERIFYING,
                    fraction = 0.82f,
                )
            )
            // Defense-in-depth SHA-256 verification before archive extraction.
            Sha256Verifier.verifyOrThrow(
                file = downloadedFile,
                expectedSha256 = artifact.sha256,
                deleteOnFailure = true,
            )

            if (!stagingDir.mkdirs()) {
                throw PackageOperationException("Failed to create staging directory: ${stagingDir.path}")
            }
            when (artifact.archiveFormat) {
                ArchiveFormat.TAR_GZ -> extractor.extractTarGz(
                    archiveFile = downloadedFile,
                    destinationDir = stagingDir,
                    allowAbsoluteSymlinks = false,
                    onProgress = { read, total ->
                        emitExtractionProgress(
                            throttler = throttler,
                            bytesRead = read,
                            totalBytes = total,
                            minFraction = 0.85f,
                            maxFraction = 0.98f,
                        )
                    },
                )
                ArchiveFormat.ZIP -> extractZipSafely(
                    zipFile = downloadedFile,
                    destinationDir = stagingDir,
                    onProgress = { read, total ->
                        emitExtractionProgress(
                            throttler = throttler,
                            bytesRead = read,
                            totalBytes = total,
                            minFraction = 0.85f,
                            maxFraction = 0.98f,
                        )
                    },
                )
                ArchiveFormat.RAW -> {
                    throttler.emit(
                        ModuleInstallProgress(
                            phase = ModuleInstallPhase.EXTRACTING,
                            fraction = 0.95f,
                        )
                    )
                    val fileName = sanitizeSingleFileName(artifact.entryPath ?: "${manifest.id}.txt")
                    val dest = File(stagingDir, fileName)
                    Files.copy(
                        downloadedFile.toPath(),
                        dest.toPath(),
                        StandardCopyOption.REPLACE_EXISTING,
                    )
                }
            }

            val sourceToMove: File = if (manifest.resourceTargetDir != null) {
                // For structured resource packs (e.g., GitHub tarballs like nuclei-templates-10.5.5/),
                // unwrap a single non-symlink top-level wrapper directory and preserve all YAML/JSON/LICENSE files.
                unwrapSingleTopLevelDirOrSelf(stagingDir)
            } else {
                pruneNonWordlistArtifacts(stagingDir)
                stagingDir
            }

            AlpineBootstrapManager.deletePathSafely(targetDir)
            if (!sourceToMove.renameTo(targetDir)) {
                Files.move(sourceToMove.toPath(), targetDir.toPath())
            }

            return listOf(targetDir.absolutePath)
        } finally {
            AlpineBootstrapManager.deletePathSafely(workDir)
            AlpineBootstrapManager.deletePathSafely(stagingDir)
        }
    }

    private fun unwrapSingleTopLevelDirOrSelf(stagingDir: File): File {
        val children = ArrayList<Path>(2)
        Files.newDirectoryStream(stagingDir.toPath()).use { stream ->
            for (child in stream) {
                children.add(child)
                if (children.size > 1) break
            }
        }
        if (children.size == 1) {
            val only = children[0]
            if (!Files.isSymbolicLink(only) && Files.isDirectory(only, LinkOption.NOFOLLOW_LINKS)) {
                return only.toFile()
            }
        }
        return stagingDir
    }

    /**
     * Prunes C source and autotools build artifacts from an extracted wordlist pack staging dir
     * while preserving `wordlists/` directories and `LICENSE*`/`COPYING*` files for license compliance.
     */
    private fun pruneNonWordlistArtifacts(stagingDir: File) {
        val canonicalStaging = runCatching { stagingDir.toPath().toRealPath() }.getOrNull() ?: return
        runCatching {
            Files.walkFileTree(
                canonicalStaging,
                object : SimpleFileVisitor<Path>() {
                    override fun preVisitDirectory(dir: Path, attrs: BasicFileAttributes): FileVisitResult {
                        if (dir == canonicalStaging) return FileVisitResult.CONTINUE
                        if (attrs.isSymbolicLink || !dir.startsWith(canonicalStaging)) {
                            return FileVisitResult.SKIP_SUBTREE
                        }
                        val dirNameLower = dir.fileName?.toString()?.lowercase() ?: return FileVisitResult.CONTINUE
                        if (dirNameLower == "wordlists") {
                            return FileVisitResult.SKIP_SUBTREE
                        }
                        if (dirNameLower in PRUNABLE_WORDLIST_BUILD_DIRS) {
                            AlpineBootstrapManager.deletePathSafely(dir.toFile())
                            return FileVisitResult.SKIP_SUBTREE
                        }
                        return FileVisitResult.CONTINUE
                    }

                    override fun visitFile(file: Path, attrs: BasicFileAttributes): FileVisitResult {
                        if (attrs.isSymbolicLink || !attrs.isRegularFile || !file.startsWith(canonicalStaging)) {
                            return FileVisitResult.CONTINUE
                        }
                        val fileName = file.fileName?.toString() ?: return FileVisitResult.CONTINUE
                        val upper = fileName.uppercase()
                        if (upper.startsWith("LICENSE") || upper.startsWith("LICENCE") || upper.startsWith("COPYING")) {
                            return FileVisitResult.CONTINUE
                        }
                        if (isPrunableBuildArtifactFile(fileName)) {
                            runCatching { Files.deleteIfExists(file) }
                        }
                        return FileVisitResult.CONTINUE
                    }

                    override fun visitFileFailed(file: Path, exc: IOException): FileVisitResult {
                        return FileVisitResult.CONTINUE
                    }
                }
            )
        }
    }

    private fun uninstallWordlistPack(
        manifest: ToolManifest,
        existingRecord: InstalledModuleRecord?,
    ) {
        val targetDir = resolveResourceTargetDir(manifest)
        AlpineBootstrapManager.deletePathSafely(targetDir)
        cleanupRecordedConfinedFiles(existingRecord, deleteDirectories = true)
    }

    private fun deleteConfinedFileOrSymlink(file: File) {
        val (_, target) = resolveConfinedLeafPath(file) ?: return
        if (target.fileName?.toString() == "busybox") {
            return
        }
        if (Files.isSymbolicLink(target) || Files.isRegularFile(target, LinkOption.NOFOLLOW_LINKS)) {
            Files.deleteIfExists(target)
        }
    }

    private fun cleanupRecordedConfinedFiles(
        record: InstalledModuleRecord?,
        deleteDirectories: Boolean,
        protectedRelativePaths: Set<String> = emptySet(),
    ) {
        if (record == null) return
        for (rawPath in record.installedPaths) {
            val (canonicalRootfs, target) = runCatching { resolveConfinedLeafPath(File(rawPath)) }
                .getOrNull() ?: continue
            if (target.fileName?.toString() == "busybox") continue
            val rel = canonicalRootfs.relativize(target).toString().replace(File.separatorChar, '/')
            if (rel in protectedRelativePaths) continue
            if (Files.isSymbolicLink(target) || Files.isRegularFile(target, LinkOption.NOFOLLOW_LINKS)) {
                runCatching { Files.deleteIfExists(target) }
            } else if (deleteDirectories && Files.isDirectory(target, LinkOption.NOFOLLOW_LINKS)) {
                if (rel.startsWith("$WORDLISTS_REL_DIR/") ||
                    rel.startsWith("$POCKETSEC_DATA_REL_DIR/") ||
                    rel in ToolManifest.ALLOWED_RESOURCE_TARGET_DIRS
                ) {
                    AlpineBootstrapManager.deletePathSafely(target.toFile())
                }
            }
        }
    }

    private fun resolveConfinedLeafPath(file: File): Pair<Path, Path>? {
        val canonicalRootfs = runCatching { rootfsDir.toPath().toRealPath() }.getOrNull() ?: return null
        val rawRoot = rootfsDir.toPath().toAbsolutePath().normalize()
        val rawTarget = file.toPath().toAbsolutePath().normalize()
        val relative = when {
            rawTarget.startsWith(canonicalRootfs) -> canonicalRootfs.relativize(rawTarget)
            rawTarget.startsWith(rawRoot) -> rawRoot.relativize(rawTarget)
            else -> return null
        }
        val target = canonicalRootfs.resolve(relative).normalize()
        if (!target.startsWith(canonicalRootfs) || target == canonicalRootfs) {
            return null
        }
        ensureNoSymlinkAncestors(canonicalRootfs, target)
        return canonicalRootfs to target
    }

    private suspend fun runInRootfsChecked(
        command: List<String>,
        executionMode: ExecutionMode,
        operationDescription: String,
        onOutputLine: (String) -> Unit = {},
    ) {
        val config = ExecutionConfig(
            mode = executionMode,
            workingDirectory = ExecutionConfig.DEFAULT_WORKING_DIRECTORY,
            rootfsPath = rootfsDir.canonicalPath,
        )
        val logStore = RingBufferLogStore(maxLines = 200)
        var exitCode = -1
        executionBackend.execute(command, config, logStore).collect { event ->
            when (event) {
                is ExecutionEvent.Output -> onOutputLine(event.line.text)
                is ExecutionEvent.Exited -> exitCode = event.exitCode
            }
        }
        if (exitCode != 0) {
            val tail = logStore.snapshot()
                .takeLast(10)
                .map { it.text.trim() }
                .filter { it.isNotEmpty() }
                .joinToString(" | ")
            throw PackageOperationException(
                formatProcessFailureMessage(operationDescription, exitCode, tail)
            )
        }
    }

    internal fun formatProcessFailureMessage(
        description: String,
        exitCode: Int,
        tail: String,
    ): String {
        val trimmedTail = tail.trim()
        if (exitCode in 129..192) {
            val sig = exitCode - 128
            val sigName = posixSignalName(sig)
            return if (trimmedTail.isEmpty()) {
                "Failed to $description (exit $exitCode: terminated by signal $sig ($sigName))"
            } else {
                "Failed to $description (exit $exitCode: terminated by signal $sig ($sigName)): $trimmedTail"
            }
        }
        return if (trimmedTail.isEmpty()) {
            "Failed to $description (exit $exitCode: no output captured)"
        } else {
            "Failed to $description (exit $exitCode): $trimmedTail"
        }
    }

    private fun posixSignalName(sig: Int): String = when (sig) {
        1 -> "SIGHUP"
        2 -> "SIGINT"
        3 -> "SIGQUIT"
        4 -> "SIGILL"
        6 -> "SIGABRT"
        7 -> "SIGBUS"
        8 -> "SIGFPE"
        9 -> "SIGKILL"
        11 -> "SIGSEGV"
        13 -> "SIGPIPE"
        15 -> "SIGTERM"
        31 -> "SIGSYS"
        else -> "SIG$sig"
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
        val resolvedByCanonical = LinkedHashMap<Path, String>()
        for (candidate in candidates) {
            val candPath = candidate.toPath()
            if (!Files.exists(candPath, LinkOption.NOFOLLOW_LINKS) && !Files.isSymbolicLink(candPath)) {
                continue
            }
            val resolved = StorageUsageCalculator.resolveConfinedRegularFile(
                rootfsDir = rootfsDir,
                candidate = candidate,
                excludeBusybox = true,
            ) ?: continue
            val canonical = runCatching { resolved.toPath().toRealPath() }.getOrNull() ?: continue
            val preferred = if (!Files.isSymbolicLink(candPath)) {
                candidate.absolutePath
            } else {
                resolved.absolutePath
            }
            resolvedByCanonical.putIfAbsent(canonical, preferred)
        }
        return resolvedByCanonical.values.toList()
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

    private fun emitDownloadProgress(
        throttler: InstallProgressThrottler,
        dp: DownloadProgress,
        maxFraction: Float = 0.80f,
    ) {
        val total = dp.totalBytes
        val done = dp.bytesDownloaded.coerceAtLeast(0L)
        val fraction = if (total != null && total > 0L) {
            (done.toDouble() / total.toDouble()).toFloat().coerceIn(0f, 1f) * maxFraction
        } else {
            null
        }
        throttler.emit(
            ModuleInstallProgress(
                phase = ModuleInstallPhase.DOWNLOADING,
                fraction = fraction,
                bytesDone = done,
                bytesTotal = total?.takeIf { it > 0L },
            )
        )
    }

    private fun emitExtractionProgress(
        throttler: InstallProgressThrottler,
        bytesRead: Long,
        totalBytes: Long,
        minFraction: Float,
        maxFraction: Float,
    ) {
        val done = bytesRead.coerceAtLeast(0L)
        val fraction = if (totalBytes > 0L) {
            val ratio = (done.toDouble() / totalBytes.toDouble()).toFloat().coerceIn(0f, 1f)
            minFraction + ratio * (maxFraction - minFraction)
        } else {
            null
        }
        throttler.emit(
            ModuleInstallProgress(
                phase = ModuleInstallPhase.EXTRACTING,
                fraction = fraction,
                bytesDone = done,
                bytesTotal = totalBytes.takeIf { it > 0L },
            )
        )
    }

    private fun extractZipSafely(
        zipFile: File,
        destinationDir: File,
        maxEntries: Int = SafeTarExtractor.DEFAULT_MAX_ENTRIES,
        maxTotalBytes: Long = SafeTarExtractor.DEFAULT_MAX_TOTAL_BYTES,
        onProgress: (bytesRead: Long, totalBytes: Long) -> Unit = { _, _ -> },
    ) {
        val canonicalDestRoot = destinationDir.toPath().toRealPath()
        var entries = 0
        var totalBytes = 0L
        val buffer = ByteArray(8192)
        val archiveBytes = zipFile.length().coerceAtLeast(0L)

        zipFile.inputStream().use { rawInput ->
            val countingInput = SafeTarExtractor.wrapCountingInputStream(
                input = rawInput,
                totalBytes = archiveBytes,
                onBytesRead = onProgress,
            )
            ZipInputStream(BufferedInputStream(countingInput, 8192)).use { zipIn ->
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
        if (archiveBytes > 0L) {
            onProgress(archiveBytes, archiveBytes)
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
        private const val POCKETSEC_DATA_REL_DIR = "usr/local/share/pocketsec"
        private const val POCKETSEC_LICENSES_REL_DIR = "usr/local/share/pocketsec/licenses"
        private const val PYTHON_LAYER_MARKER = ".pocketsec-python3-ready"
        private const val DEFAULT_STATIC_BINARY_MAX_BYTES = 100L * 1024L * 1024L
        private const val DEFAULT_DATASET_MAX_BYTES = 50L * 1024L * 1024L
        private const val DEFAULT_LICENSE_MAX_BYTES = 2L * 1024L * 1024L
        private const val DEFAULT_WORDLIST_MAX_BYTES = 150L * 1024L * 1024L

        private val RUNTIME_CACHE_DIR_SEGMENTS: List<List<String>> = listOf(
            listOf("root", ".cache", "pip"),
            listOf("var", "cache", "apk"),
            listOf("tmp"),
            listOf("var", "tmp"),
        )

        private val PRUNABLE_WORDLIST_BUILD_DIRS: Set<String> = setOf(
            "src",
            "m4",
            "autom4te.cache",
            "build",
            "web2dic",
            "utils",
            "debian",
            ".git",
            ".github",
        )

        private val PRUNABLE_WORDLIST_BUILD_EXTENSIONS: Set<String> = setOf(
            "c",
            "h",
            "cc",
            "cpp",
            "hpp",
            "o",
            "a",
            "lo",
            "la",
            "am",
            "in",
            "m4",
            "mk",
            "sh",
        )

        private val PRUNABLE_WORDLIST_BUILD_EXACT_FILES: Set<String> = setOf(
            "configure",
            "aclocal.m4",
            "depcomp",
            "install-sh",
            "missing",
            "config.sub",
            "config.guess",
            "ltmain.sh",
            "compile",
            "test-driver",
            "config.h",
            "config.status",
            "config.log",
        )

        private fun isPrunableBuildArtifactFile(fileName: String): Boolean {
            val lower = fileName.lowercase()
            if (lower in PRUNABLE_WORDLIST_BUILD_EXACT_FILES || lower.startsWith("makefile")) {
                return true
            }
            val dotIdx = lower.lastIndexOf('.')
            if (dotIdx > 0) {
                val ext = lower.substring(dotIdx + 1)
                if (ext in PRUNABLE_WORDLIST_BUILD_EXTENSIONS) {
                    return true
                }
            }
            return false
        }

        private fun requireValidBinaryName(manifest: ToolManifest): String {
            val binary = manifest.binary
                ?: throw IllegalArgumentException(
                    "Manifest '${manifest.id}' must declare a non-null binary for ${manifest.installSource}."
                )
            validateBinaryName(binary)
            return binary
        }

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

        /**
         * Returns the ordered, deduplicated subset of [manifest.packages] NOT explicitly declared
         * by any other currently-installed module across all [InstallSource] types.
         */
        fun computeExclusiveApkPackages(
            manifest: ToolManifest,
            installedModuleIds: Set<String>,
            manifestsById: Map<String, ToolManifest>,
        ): List<String> {
            val sharedByOtherInstalled = HashSet<String>()
            for (otherId in installedModuleIds) {
                if (otherId == manifest.id) continue
                val otherManifest = manifestsById[otherId] ?: continue
                sharedByOtherInstalled.addAll(otherManifest.packages)
                if (otherManifest.installSource == InstallSource.PYTHON_PIP ||
                    otherManifest.installSource == InstallSource.PYTHON_DATASET
                ) {
                    sharedByOtherInstalled.addAll(SHARED_PYTHON_PACKAGES)
                }
            }
            val exclusive = LinkedHashSet<String>(manifest.packages.size)
            for (pkg in manifest.packages) {
                if (pkg !in sharedByOtherInstalled) {
                    exclusive.add(pkg)
                }
            }
            return exclusive.toList()
        }

        internal fun isBinarySharedByOtherInstalled(
            manifest: ToolManifest,
            installedModuleIds: Set<String>,
            manifestsById: Map<String, ToolManifest>,
        ): Boolean {
            val binary = manifest.binary?.takeIf { it.isNotBlank() } ?: return false
            return installedModuleIds.any { otherId ->
                otherId != manifest.id && manifestsById[otherId]?.binary == binary
            }
        }

        fun buildApkInstallCommand(packages: List<String>): List<String> {
            val validated = validatePackageNames(packages)
            return listOf("apk", "add", "--no-cache", "--") + validated
        }

        fun buildApkUninstallCommand(packages: List<String>): List<String> {
            val validated = validatePackageNames(packages)
            return listOf("apk", "del", "--no-network", "--") + validated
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

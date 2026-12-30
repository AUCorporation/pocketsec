package com.aucorp.pocketsec.data.packages

import com.aucorp.pocketsec.domain.model.InstallSource
import com.aucorp.pocketsec.domain.model.ToolManifest
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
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
 *
 * Partition invariant: `alpineRootfsBytes + installedModulesBytes + wordlistsBytes == totalRootfsBytes`,
 * so `totalAppManagedBytes == totalRootfsBytes + savedLogsBytes` with zero double-counting.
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
        get() = alpineRootfsBytes + installedModulesBytes + wordlistsBytes + savedLogsBytes
}

internal data class ApkPackageEntry(
    val name: String,
    val dependencies: Set<String>,
    val provides: Set<String>,
    val filePaths: List<String>,
)

/**
 * Computes disk usage for files and directories without ever following symbolic links outside
 * the app-private Alpine rootfs, and attributes APK / Python pip / static binary / wordlist
 * module files without double-counting.
 */
object StorageUsageCalculator {

    private const val WORDLISTS_REL_PATH: String = "usr/share/wordlists"
    private const val USER_WORDLISTS_REL_PATH: String = "work/wordlists/user"
    private const val EPHEMERAL_REL_PATH: String = "work/.ephemeral"
    private const val POCKETSEC_DATA_REL_PATH: String = "usr/local/share/pocketsec"
    private const val POCKETSEC_LICENSES_REL_PATH: String = "usr/local/share/pocketsec/licenses"
    private const val APK_INSTALLED_DB_REL_PATH: String = "lib/apk/db/installed"
    private const val MAX_SYMLINK_HOPS: Int = 8

    private val PEP503_NORMALIZE_REGEX = Regex("[-_.]+")

    private val BASE_AND_SHARED_APK_PACKAGES: Set<String> = setOf(
        "alpine-baselayout",
        "alpine-baselayout-data",
        "alpine-keys",
        "alpine-release",
        "apk-tools",
        "busybox",
        "busybox-binsh",
        "ca-certificates",
        "ca-certificates-bundle",
        "libc-utils",
        "libcrypto3",
        "libgcc",
        "libssl3",
        "libstdc++",
        "musl",
        "musl-utils",
        "ncurses-libs",
        "ncurses-terminfo-base",
        "openssl",
        "perl",
        "py3-pip",
        "python3",
        "readline",
        "scanelf",
        "ssl_client",
        "zlib",
    )

    /**
     * Computes a symlink-safe, non-double-counted [StorageBreakdown] across rootfs, bundled + user
     * wordlists, ephemeral workspace copies, installed modules, and logs.
     */
    fun calculateBreakdown(
        rootfsDir: File,
        logsDir: File,
        installedModules: List<InstalledModuleRecord>,
        manifestsById: Map<String, ToolManifest> = emptyMap(),
    ): StorageBreakdown {
        val totalRootfsBytes = calculateSizeBytes(rootfsDir)
        val savedLogsBytes = calculateSizeBytes(logsDir)
        val ephemeralBytes = calculateSizeBytes(File(rootfsDir, EPHEMERAL_REL_PATH))

        val canonicalRootfs = runCatching { rootfsDir.toPath().toRealPath() }.getOrNull()

        val wordlistFiles = LinkedHashMap<Path, Long>()
        collectRegularFilesUnder(File(rootfsDir, WORDLISTS_REL_PATH), wordlistFiles)
        collectRegularFilesUnder(File(rootfsDir, USER_WORDLISTS_REL_PATH), wordlistFiles)
        val wordlistsBytes = wordlistFiles.values.sum()

        val apkDb = parseApkInstalledDb(rootfsDir)
        val apkOwnersByModule = computeApkPackageAttribution(installedModules, manifestsById, apkDb)

        val perModule = LinkedHashMap<String, Long>(installedModules.size)
        val allModuleFilesInRootfs = LinkedHashMap<Path, Long>()

        for (record in installedModules) {
            val manifest = manifestsById[record.moduleId]
            val moduleFiles = collectModuleFiles(
                rootfsDir = rootfsDir,
                record = record,
                manifest = manifest,
                apkDb = apkDb,
                attributedApkPackages = apkOwnersByModule[record.moduleId].orEmpty(),
            )
            perModule[record.moduleId] = moduleFiles.values.sum()

            if (canonicalRootfs != null) {
                for ((path, size) in moduleFiles) {
                    if (path.startsWith(canonicalRootfs)) {
                        allModuleFilesInRootfs.putIfAbsent(path, size)
                    }
                }
            }
        }

        val installedModuleNonWordlistFiles = LinkedHashMap<Path, Long>()
        for ((path, size) in allModuleFilesInRootfs) {
            if (path !in wordlistFiles) {
                installedModuleNonWordlistFiles[path] = size
            }
        }
        val installedModulesBytes = installedModuleNonWordlistFiles.values.sum()

        val attributedRootfsBytes = wordlistsBytes + installedModulesBytes
        val alpineRootfsBytes = (totalRootfsBytes - attributedRootfsBytes).coerceAtLeast(0L)

        return StorageBreakdown(
            alpineRootfsBytes = alpineRootfsBytes,
            installedModulesBytes = installedModulesBytes,
            wordlistsBytes = wordlistsBytes,
            savedLogsBytes = savedLogsBytes,
            perModuleBytes = perModule.toMap(),
            ephemeralBytes = ephemeralBytes,
        )
    }

    /**
     * Off-main-thread wrapper executing [calculateBreakdown] on [ioDispatcher].
     */
    suspend fun calculateBreakdownAsync(
        rootfsDir: File,
        logsDir: File,
        installedModules: List<InstalledModuleRecord>,
        manifestsById: Map<String, ToolManifest> = emptyMap(),
        ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
    ): StorageBreakdown = withContext(ioDispatcher) {
        calculateBreakdown(
            rootfsDir = rootfsDir,
            logsDir = logsDir,
            installedModules = installedModules,
            manifestsById = manifestsById,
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

    /**
     * Resolves [candidate] (which may be a relative or container-absolute symlink inside [rootfsDir],
     * e.g., `/usr/bin/r2 -> radare2` or `/usr/bin/r2 -> /usr/bin/radare2`) strictly inside [rootfsDir].
     *
     * Returns the resolved regular file or `null` if missing, escaping [rootfsDir], looping, or
     * resolving to BusyBox when [excludeBusybox] is true.
     */
    internal fun resolveConfinedRegularFile(
        rootfsDir: File,
        candidate: File,
        excludeBusybox: Boolean = false,
    ): File? {
        val canonicalRootfs = runCatching { rootfsDir.toPath().toRealPath() }.getOrNull() ?: return null
        val rawRoot = rootfsDir.toPath().toAbsolutePath().normalize()
        val rawCand = candidate.toPath().toAbsolutePath().normalize()

        val relativePath = when {
            rawCand.startsWith(rawRoot) -> rawRoot.relativize(rawCand).toString()
            rawCand.startsWith(canonicalRootfs) -> canonicalRootfs.relativize(rawCand).toString()
            else -> return null
        }

        val resolved = resolveConfinedRelativePath(canonicalRootfs, relativePath) ?: return null
        if (excludeBusybox && resolved.fileName?.toString() == "busybox") {
            return null
        }
        return resolved.toFile()
    }

    /**
     * Discovers all regular, rootfs-confined files belonging to [manifest] for recording in
     * `InstalledModuleRecord.installedPaths` at install time.
     */
    internal fun discoverModuleFilePaths(
        rootfsDir: File,
        manifest: ToolManifest,
    ): List<String> {
        val result = LinkedHashMap<Path, String>()
        when (manifest.installSource) {
            InstallSource.ALPINE_APK -> {
                val apkDb = parseApkInstalledDb(rootfsDir)
                val ownedPackages = collectSingleModuleApkPackages(manifest, apkDb)
                for (pkgName in ownedPackages) {
                    val entry = apkDb[pkgName] ?: continue
                    for (relPath in entry.filePaths) {
                        val resolved = resolveConfinedRegularFile(
                            rootfsDir = rootfsDir,
                            candidate = File(rootfsDir, relPath),
                            excludeBusybox = true,
                        ) ?: continue
                        val canonical = runCatching { resolved.toPath().toRealPath() }.getOrNull() ?: continue
                        result.putIfAbsent(canonical, resolved.absolutePath)
                    }
                }
                addConfinedBinaries(rootfsDir, manifest.binary, result)
            }

            InstallSource.PYTHON_PIP -> {
                val pipFiles = discoverPythonPipFiles(rootfsDir, manifest)
                for (path in pipFiles.keys) {
                    result.putIfAbsent(path, path.toFile().absolutePath)
                }
                addConfinedBinaries(rootfsDir, manifest.binary, result)
            }

            InstallSource.STATIC_BINARY -> {
                addConfinedBinaries(rootfsDir, manifest.binary, result)
                val licenseFiles = LinkedHashMap<Path, Long>()
                collectRegularFilesUnder(File(rootfsDir, "$POCKETSEC_LICENSES_REL_PATH/${manifest.id}"), licenseFiles)
                for (path in licenseFiles.keys) {
                    result.putIfAbsent(path, path.toFile().absolutePath)
                }
            }

            InstallSource.PYTHON_DATASET -> {
                addConfinedBinaries(rootfsDir, manifest.binary, result)
                val datasetFiles = LinkedHashMap<Path, Long>()
                collectRegularFilesUnder(File(rootfsDir, "$POCKETSEC_DATA_REL_PATH/${manifest.id}"), datasetFiles)
                for (path in datasetFiles.keys) {
                    result.putIfAbsent(path, path.toFile().absolutePath)
                }
            }

            InstallSource.WORDLIST_PACK -> {
                val relDir = manifest.resourceTargetDir
                    ?.takeIf { it in ToolManifest.ALLOWED_RESOURCE_TARGET_DIRS }
                    ?: "$WORDLISTS_REL_PATH/${manifest.id}"
                val dir = File(rootfsDir, relDir)
                val dirPath = dir.toPath()
                if (Files.isDirectory(dirPath, LinkOption.NOFOLLOW_LINKS) && !Files.isSymbolicLink(dirPath)) {
                    val canonical = runCatching { dirPath.toRealPath() }.getOrNull()
                    if (canonical != null) {
                        result[canonical] = dir.absolutePath
                    }
                }
            }
        }
        return result.values.toList()
    }

    /**
     * Parses Alpine's `lib/apk/db/installed` without following symlinks.
     */
    internal fun parseApkInstalledDb(rootfsDir: File): Map<String, ApkPackageEntry> {
        val dbFile = File(rootfsDir, APK_INSTALLED_DB_REL_PATH)
        val dbPath = dbFile.toPath()
        if (!Files.exists(dbPath, LinkOption.NOFOLLOW_LINKS) ||
            Files.isSymbolicLink(dbPath) ||
            !Files.isRegularFile(dbPath, LinkOption.NOFOLLOW_LINKS)
        ) {
            return emptyMap()
        }

        val canonicalRootfs = runCatching { rootfsDir.toPath().toRealPath() }.getOrNull() ?: return emptyMap()
        val realDbPath = runCatching { dbPath.toRealPath() }.getOrNull() ?: return emptyMap()
        if (!realDbPath.startsWith(canonicalRootfs)) {
            return emptyMap()
        }

        val entries = LinkedHashMap<String, ApkPackageEntry>()
        var currentName: String? = null
        var currentDir = ""
        val currentDeps = LinkedHashSet<String>()
        val currentProvides = LinkedHashSet<String>()
        val currentFiles = mutableListOf<String>()

        fun flushStanza() {
            val name = currentName
            if (!name.isNullOrBlank()) {
                entries[name] = ApkPackageEntry(
                    name = name,
                    dependencies = currentDeps.toSet(),
                    provides = currentProvides.toSet(),
                    filePaths = currentFiles.toList(),
                )
            }
            currentName = null
            currentDir = ""
            currentDeps.clear()
            currentProvides.clear()
            currentFiles.clear()
        }

        runCatching {
            dbFile.bufferedReader(Charsets.UTF_8).useLines { lines ->
                for (rawLine in lines) {
                    if (rawLine.isEmpty()) {
                        flushStanza()
                        continue
                    }
                    if (rawLine.length < 2 || rawLine[1] != ':') continue
                    val key = rawLine[0]
                    val value = rawLine.substring(2)
                    when (key) {
                        'P' -> currentName = value.trim()
                        'F' -> currentDir = value.trim().trim('/')
                        'R' -> {
                            val fileName = value.trim()
                            if (fileName.isNotEmpty()) {
                                val rel = if (currentDir.isEmpty()) fileName else "$currentDir/$fileName"
                                currentFiles.add(rel)
                            }
                        }
                        'D' -> {
                            for (token in value.split(' ')) {
                                val normalized = normalizeApkDepToken(token)
                                if (normalized != null) {
                                    currentDeps.add(normalized)
                                }
                            }
                        }
                        'p' -> {
                            for (token in value.split(' ')) {
                                val normalized = normalizeApkDepToken(token)
                                if (normalized != null) {
                                    currentProvides.add(normalized)
                                }
                            }
                        }
                    }
                }
                flushStanza()
            }
        }
        return entries
    }

    /**
     * Discovers regular, rootfs-confined files belonging to a `PYTHON_PIP` module across
     * `usr/lib/python3.x/site-packages` (via PEP-503 `.dist-info/RECORD` + package dirs/modules)
     * plus confined launcher binaries.
     */
    internal fun discoverPythonPipFiles(
        rootfsDir: File,
        manifest: ToolManifest,
    ): Map<Path, Long> {
        val canonicalRootfs = runCatching { rootfsDir.toPath().toRealPath() }.getOrNull() ?: return emptyMap()
        val files = LinkedHashMap<Path, Long>()

        val normalizedTargets = buildSet {
            for (pkg in manifest.packages) {
                add(normalizePep503(pkg))
            }
            manifest.binary?.takeIf { it.isNotBlank() }?.let { add(normalizePep503(it)) }
            add(normalizePep503(manifest.id))
        }

        val usrLibDir = resolveNonSymlinkSubdir(canonicalRootfs, listOf("usr", "lib"))
        if (usrLibDir != null) {
            runCatching {
                Files.newDirectoryStream(usrLibDir).use { libStream ->
                    for (pyDir in libStream) {
                        val pyDirName = pyDir.fileName?.toString() ?: continue
                        if (!pyDirName.startsWith("python3")) continue
                        if (Files.isSymbolicLink(pyDir) || !Files.isDirectory(pyDir, LinkOption.NOFOLLOW_LINKS)) {
                            continue
                        }
                        val sitePackages = pyDir.resolve("site-packages")
                        if (Files.isSymbolicLink(sitePackages) ||
                            !Files.isDirectory(sitePackages, LinkOption.NOFOLLOW_LINKS)
                        ) {
                            continue
                        }
                        val realSitePackages = runCatching { sitePackages.toRealPath() }.getOrNull() ?: continue
                        if (!realSitePackages.startsWith(canonicalRootfs)) continue

                        scanSitePackagesForTargets(
                            canonicalRootfs = canonicalRootfs,
                            sitePackagesDir = realSitePackages,
                            normalizedTargets = normalizedTargets,
                            outFiles = files,
                        )
                    }
                }
            }
        }

        manifest.binary?.takeIf { it.isNotBlank() }?.let { binary ->
            for (relBin in listOf(
                "usr/local/bin/$binary",
                "usr/bin/$binary",
                "bin/$binary",
            )) {
                val resolved = resolveConfinedRegularFile(
                    rootfsDir = rootfsDir,
                    candidate = File(rootfsDir, relBin),
                    excludeBusybox = true,
                ) ?: continue
                recordRegularFile(resolved.toPath(), files)
            }
        }

        return files
    }

    internal fun hasAnyRegularFile(dir: File): Boolean {
        val root = dir.toPath()
        if (!Files.exists(root, LinkOption.NOFOLLOW_LINKS) ||
            Files.isSymbolicLink(root) ||
            !Files.isDirectory(root, LinkOption.NOFOLLOW_LINKS)
        ) {
            return false
        }
        var found = false
        runCatching {
            Files.walkFileTree(
                root,
                object : SimpleFileVisitor<Path>() {
                    override fun visitFile(file: Path, attrs: BasicFileAttributes): FileVisitResult {
                        if (attrs.isRegularFile && !attrs.isSymbolicLink) {
                            found = true
                            return FileVisitResult.TERMINATE
                        }
                        return FileVisitResult.CONTINUE
                    }

                    override fun visitFileFailed(file: Path, exc: IOException): FileVisitResult {
                        return FileVisitResult.CONTINUE
                    }
                }
            )
        }
        return found
    }

    private fun collectModuleFiles(
        rootfsDir: File,
        record: InstalledModuleRecord,
        manifest: ToolManifest?,
        apkDb: Map<String, ApkPackageEntry>,
        attributedApkPackages: Set<String>,
    ): Map<Path, Long> {
        val files = LinkedHashMap<Path, Long>()

        when (record.installSource) {
            InstallSource.ALPINE_APK -> {
                for (pkgName in attributedApkPackages) {
                    val entry = apkDb[pkgName] ?: continue
                    for (relPath in entry.filePaths) {
                        val resolved = resolveConfinedRegularFile(
                            rootfsDir = rootfsDir,
                            candidate = File(rootfsDir, relPath),
                            excludeBusybox = true,
                        ) ?: continue
                        recordRegularFile(resolved.toPath(), files)
                    }
                }
                manifest?.binary?.takeIf { it.isNotBlank() }?.let { binary ->
                    for (relBin in listOf(
                        "usr/local/bin/$binary",
                        "usr/bin/$binary",
                        "bin/$binary",
                    )) {
                        val resolved = resolveConfinedRegularFile(
                            rootfsDir = rootfsDir,
                            candidate = File(rootfsDir, relBin),
                            excludeBusybox = true,
                        ) ?: continue
                        recordRegularFile(resolved.toPath(), files)
                    }
                }
                collectFromRecordedPaths(rootfsDir, record.installedPaths, files, excludeBusybox = true)
            }

            InstallSource.PYTHON_PIP -> {
                if (manifest != null) {
                    files.putAll(discoverPythonPipFiles(rootfsDir, manifest))
                }
                collectFromRecordedPaths(rootfsDir, record.installedPaths, files, excludeBusybox = true)
            }

            InstallSource.STATIC_BINARY -> {
                manifest?.binary?.takeIf { it.isNotBlank() }?.let { binary ->
                    for (relBin in listOf(
                        "usr/local/bin/$binary",
                        "usr/bin/$binary",
                    )) {
                        val resolved = resolveConfinedRegularFile(
                            rootfsDir = rootfsDir,
                            candidate = File(rootfsDir, relBin),
                            excludeBusybox = true,
                        ) ?: continue
                        recordRegularFile(resolved.toPath(), files)
                    }
                }
                collectRegularFilesUnder(File(rootfsDir, "$POCKETSEC_LICENSES_REL_PATH/${record.moduleId}"), files)
                collectFromRecordedPaths(rootfsDir, record.installedPaths, files, excludeBusybox = true)
            }

            InstallSource.PYTHON_DATASET -> {
                manifest?.binary?.takeIf { it.isNotBlank() }?.let { binary ->
                    val resolved = resolveConfinedRegularFile(
                        rootfsDir = rootfsDir,
                        candidate = File(rootfsDir, "usr/local/bin/$binary"),
                        excludeBusybox = true,
                    )
                    if (resolved != null) {
                        recordRegularFile(resolved.toPath(), files)
                    }
                }
                collectRegularFilesUnder(File(rootfsDir, "$POCKETSEC_DATA_REL_PATH/${record.moduleId}"), files)
                collectFromRecordedPaths(rootfsDir, record.installedPaths, files, excludeBusybox = true)
            }

            InstallSource.WORDLIST_PACK -> {
                val relDir = manifest?.resourceTargetDir
                    ?.takeIf { it in ToolManifest.ALLOWED_RESOURCE_TARGET_DIRS }
                    ?: "$WORDLISTS_REL_PATH/${record.moduleId}"
                collectRegularFilesUnder(File(rootfsDir, relDir), files)
                collectFromRecordedPaths(rootfsDir, record.installedPaths, files, excludeBusybox = false)
            }
        }

        return files
    }

    private fun computeApkPackageAttribution(
        installedModules: List<InstalledModuleRecord>,
        manifestsById: Map<String, ToolManifest>,
        apkDb: Map<String, ApkPackageEntry>,
    ): Map<String, Set<String>> {
        if (apkDb.isEmpty()) return emptyMap()

        val providerIndex = HashMap<String, MutableSet<String>>()
        for (entry in apkDb.values) {
            providerIndex.getOrPut(entry.name) { LinkedHashSet() }.add(entry.name)
            for (provided in entry.provides) {
                providerIndex.getOrPut(provided) { LinkedHashSet() }.add(entry.name)
            }
        }

        val apkModules = installedModules.mapNotNull { record ->
            if (record.installSource != InstallSource.ALPINE_APK) return@mapNotNull null
            val manifest = manifestsById[record.moduleId] ?: return@mapNotNull null
            record.moduleId to manifest
        }
        if (apkModules.isEmpty()) return emptyMap()

        val directPackagesByModule = LinkedHashMap<String, Set<String>>()
        val allDirectPackages = HashSet<String>()
        for ((moduleId, manifest) in apkModules) {
            val direct = manifest.packages.filter { it in apkDb }.toSet()
            directPackagesByModule[moduleId] = direct
            allDirectPackages.addAll(direct)
        }

        val baseReverseDeps = HashSet<String>()
        for (basePkg in BASE_AND_SHARED_APK_PACKAGES) {
            val entry = apkDb[basePkg] ?: continue
            baseReverseDeps.add(basePkg)
            for (dep in entry.dependencies) {
                providerIndex[dep]?.let { baseReverseDeps.addAll(it) }
            }
        }

        val candidateExtraByModule = LinkedHashMap<String, MutableSet<String>>()
        val extraClaimCounts = HashMap<String, Int>()

        for ((moduleId, manifest) in apkModules) {
            val direct = directPackagesByModule[moduleId].orEmpty()
            val extras = LinkedHashSet<String>()

            // 1. Subpackages sharing "<pkg>-" prefix (e.g., radare2-libs, nmap-nselibs, mariadb-common).
            for (pkg in manifest.packages) {
                val prefix = "$pkg-"
                for (dbPkg in apkDb.keys) {
                    if (dbPkg.startsWith(prefix) &&
                        dbPkg !in allDirectPackages &&
                        dbPkg !in BASE_AND_SHARED_APK_PACKAGES &&
                        dbPkg !in baseReverseDeps
                    ) {
                        extras.add(dbPkg)
                    }
                }
            }

            // 2. Direct non-base dependencies of direct packages + subpackages.
            val seedPackages = direct + extras
            for (seed in seedPackages) {
                val entry = apkDb[seed] ?: continue
                for (dep in entry.dependencies) {
                    val providers = providerIndex[dep] ?: continue
                    for (provider in providers) {
                        if (provider !in allDirectPackages &&
                            provider !in BASE_AND_SHARED_APK_PACKAGES &&
                            provider !in baseReverseDeps
                        ) {
                            extras.add(provider)
                        }
                    }
                }
            }

            candidateExtraByModule[moduleId] = extras
            for (extra in extras) {
                extraClaimCounts[extra] = (extraClaimCounts[extra] ?: 0) + 1
            }
        }

        val result = LinkedHashMap<String, Set<String>>(apkModules.size)
        for ((moduleId, _) in apkModules) {
            val owned = LinkedHashSet<String>()
            owned.addAll(directPackagesByModule[moduleId].orEmpty())
            for (extra in candidateExtraByModule[moduleId].orEmpty()) {
                if (extraClaimCounts[extra] == 1) {
                    owned.add(extra)
                }
            }
            result[moduleId] = owned
        }
        return result
    }

    private fun collectSingleModuleApkPackages(
        manifest: ToolManifest,
        apkDb: Map<String, ApkPackageEntry>,
    ): Set<String> {
        if (apkDb.isEmpty()) return emptySet()
        val syntheticRecord = InstalledModuleRecord(
            moduleId = manifest.id,
            installSource = manifest.installSource,
            installedPaths = emptyList(),
            installedAtEpochMs = 0L,
        )
        return computeApkPackageAttribution(
            installedModules = listOf(syntheticRecord),
            manifestsById = mapOf(manifest.id to manifest),
            apkDb = apkDb,
        )[manifest.id].orEmpty()
    }

    private fun scanSitePackagesForTargets(
        canonicalRootfs: Path,
        sitePackagesDir: Path,
        normalizedTargets: Set<String>,
        outFiles: MutableMap<Path, Long>,
    ) {
        val sitePackagesRel = canonicalRootfs.relativize(sitePackagesDir).toString()

        Files.newDirectoryStream(sitePackagesDir).use { stream ->
            for (entry in stream) {
                if (Files.isSymbolicLink(entry)) continue
                val name = entry.fileName?.toString() ?: continue

                if (name.endsWith(".dist-info") && Files.isDirectory(entry, LinkOption.NOFOLLOW_LINKS)) {
                    val distPrefix = name.removeSuffix(".dist-info").substringBefore('-')
                    if (normalizePep503(distPrefix) in normalizedTargets) {
                        collectRegularFilesUnder(entry.toFile(), outFiles)
                        parseDistInfoRecord(
                            canonicalRootfs = canonicalRootfs,
                            sitePackagesRel = sitePackagesRel,
                            recordFile = entry.resolve("RECORD"),
                            outFiles = outFiles,
                        )
                    }
                } else if (Files.isDirectory(entry, LinkOption.NOFOLLOW_LINKS)) {
                    if (normalizePep503(name) in normalizedTargets) {
                        collectRegularFilesUnder(entry.toFile(), outFiles)
                    }
                } else if (name.endsWith(".py") && Files.isRegularFile(entry, LinkOption.NOFOLLOW_LINKS)) {
                    val stem = name.removeSuffix(".py")
                    if (normalizePep503(stem) in normalizedTargets) {
                        recordRegularFile(entry, outFiles)
                    }
                }
            }
        }
    }

    private fun parseDistInfoRecord(
        canonicalRootfs: Path,
        sitePackagesRel: String,
        recordFile: Path,
        outFiles: MutableMap<Path, Long>,
    ) {
        if (!Files.exists(recordFile, LinkOption.NOFOLLOW_LINKS) ||
            Files.isSymbolicLink(recordFile) ||
            !Files.isRegularFile(recordFile, LinkOption.NOFOLLOW_LINKS)
        ) {
            return
        }
        runCatching {
            recordFile.toFile().bufferedReader(Charsets.UTF_8).useLines { lines ->
                for (rawLine in lines) {
                    val trimmed = rawLine.trim()
                    if (trimmed.isEmpty()) continue
                    val rawPath = extractRecordCsvPath(trimmed) ?: continue
                    if (rawPath.isBlank() || rawPath.contains('\u0000') || rawPath.contains('\\')) continue

                    val combinedRel = if (rawPath.startsWith("/")) {
                        rawPath.trimStart('/')
                    } else {
                        "$sitePackagesRel/$rawPath"
                    }
                    val resolved = resolveConfinedRelativePath(canonicalRootfs, combinedRel) ?: continue
                    if (resolved.fileName?.toString() == "busybox") continue
                    recordRegularFile(resolved, outFiles)
                }
            }
        }
    }

    private fun extractRecordCsvPath(line: String): String? {
        return if (line.startsWith("\"")) {
            val endQuote = line.indexOf('"', startIndex = 1)
            if (endQuote > 1) line.substring(1, endQuote) else null
        } else {
            line.substringBefore(',')
        }
    }

    private fun collectFromRecordedPaths(
        rootfsDir: File,
        installedPaths: List<String>,
        outFiles: MutableMap<Path, Long>,
        excludeBusybox: Boolean,
    ) {
        val canonicalRootfs = runCatching { rootfsDir.toPath().toRealPath() }.getOrNull() ?: return
        for (rawPath in installedPaths) {
            val file = File(rawPath)
            val nioPath = file.toPath()
            if (Files.isSymbolicLink(nioPath)) {
                val resolved = resolveConfinedRegularFile(rootfsDir, file, excludeBusybox) ?: continue
                recordRegularFile(resolved.toPath(), outFiles)
            } else if (Files.isDirectory(nioPath, LinkOption.NOFOLLOW_LINKS)) {
                val realDir = runCatching { nioPath.toRealPath() }.getOrNull() ?: continue
                if (realDir.startsWith(canonicalRootfs)) {
                    collectRegularFilesUnder(realDir.toFile(), outFiles)
                }
            } else if (Files.isRegularFile(nioPath, LinkOption.NOFOLLOW_LINKS)) {
                val resolved = resolveConfinedRegularFile(rootfsDir, file, excludeBusybox) ?: continue
                recordRegularFile(resolved.toPath(), outFiles)
            }
        }
    }

    private fun addConfinedBinaries(
        rootfsDir: File,
        binary: String?,
        out: MutableMap<Path, String>,
    ) {
        if (binary.isNullOrBlank()) return
        for (relBin in listOf(
            "usr/local/bin/$binary",
            "usr/bin/$binary",
            "bin/$binary",
        )) {
            val candidate = File(rootfsDir, relBin)
            val candPath = candidate.toPath()
            if (!Files.exists(candPath, LinkOption.NOFOLLOW_LINKS) && !Files.isSymbolicLink(candPath)) {
                continue
            }
            val resolved = resolveConfinedRegularFile(
                rootfsDir = rootfsDir,
                candidate = candidate,
                excludeBusybox = true,
            ) ?: continue
            val canonical = runCatching { resolved.toPath().toRealPath() }.getOrNull() ?: continue
            val preferredPath = if (!Files.isSymbolicLink(candPath)) {
                candidate.absolutePath
            } else {
                resolved.absolutePath
            }
            out.putIfAbsent(canonical, preferredPath)
        }
    }

    private fun collectRegularFilesUnder(
        target: File,
        outFiles: MutableMap<Path, Long>,
    ) {
        val root = target.toPath()
        if (!Files.exists(root, LinkOption.NOFOLLOW_LINKS) || Files.isSymbolicLink(root)) {
            return
        }
        if (Files.isRegularFile(root, LinkOption.NOFOLLOW_LINKS)) {
            recordRegularFile(root, outFiles)
            return
        }
        if (!Files.isDirectory(root, LinkOption.NOFOLLOW_LINKS)) {
            return
        }
        runCatching {
            Files.walkFileTree(
                root,
                object : SimpleFileVisitor<Path>() {
                    override fun visitFile(file: Path, attrs: BasicFileAttributes): FileVisitResult {
                        if (attrs.isRegularFile && !attrs.isSymbolicLink) {
                            val canonical = runCatching { file.toRealPath() }.getOrNull()
                            if (canonical != null) {
                                outFiles.putIfAbsent(canonical, attrs.size())
                            }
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

    private fun recordRegularFile(path: Path, outFiles: MutableMap<Path, Long>) {
        if (Files.isSymbolicLink(path) || !Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)) {
            return
        }
        val canonical = runCatching { path.toRealPath() }.getOrNull() ?: return
        if (canonical !in outFiles) {
            val size = runCatching { Files.size(canonical) }.getOrDefault(0L)
            outFiles[canonical] = size
        }
    }

    /**
     * Resolves a relative path inside [canonicalRootfs] following relative and container-absolute
     * symlinks strictly within [canonicalRootfs] up to [MAX_SYMLINK_HOPS] hops.
     */
    private fun resolveConfinedRelativePath(
        canonicalRootfs: Path,
        relativePath: String,
    ): Path? {
        if (relativePath.isBlank() || relativePath.contains('\u0000') || relativePath.contains('\\')) {
            return null
        }

        val queue = ArrayDeque<String>()
        for (part in relativePath.split('/')) {
            if (part.isNotEmpty() && part != ".") {
                queue.addLast(part)
            }
        }
        if (queue.isEmpty()) return null

        var current = canonicalRootfs
        var hops = 0

        while (queue.isNotEmpty()) {
            val part = queue.removeFirst()
            if (part.isEmpty() || part == ".") continue
            if (part == "..") {
                if (current == canonicalRootfs) {
                    return null
                }
                current = current.parent ?: return null
                continue
            }

            current = current.resolve(part)
            if (!current.startsWith(canonicalRootfs)) {
                return null
            }

            if (Files.isSymbolicLink(current)) {
                hops += 1
                if (hops > MAX_SYMLINK_HOPS) return null
                val linkTarget = runCatching { Files.readSymbolicLink(current).toString() }.getOrNull()
                    ?: return null
                if (linkTarget.contains('\u0000') || linkTarget.contains('\\')) return null

                current = if (linkTarget.startsWith("/")) {
                    canonicalRootfs
                } else {
                    current.parent ?: return null
                }

                val targetParts = linkTarget.trimStart('/').split('/').filter { it.isNotEmpty() && it != "." }
                for (idx in targetParts.lastIndex downTo 0) {
                    queue.addFirst(targetParts[idx])
                }
            }
        }

        if (current == canonicalRootfs ||
            Files.isSymbolicLink(current) ||
            !Files.isRegularFile(current, LinkOption.NOFOLLOW_LINKS)
        ) {
            return null
        }
        val real = runCatching { current.toRealPath() }.getOrNull() ?: return null
        if (!real.startsWith(canonicalRootfs)) {
            return null
        }
        return real
    }

    private fun resolveNonSymlinkSubdir(canonicalRootfs: Path, segments: List<String>): Path? {
        var current = canonicalRootfs
        for (segment in segments) {
            current = current.resolve(segment)
            if (!Files.exists(current, LinkOption.NOFOLLOW_LINKS) ||
                Files.isSymbolicLink(current) ||
                !Files.isDirectory(current, LinkOption.NOFOLLOW_LINKS)
            ) {
                return null
            }
        }
        val real = runCatching { current.toRealPath() }.getOrNull() ?: return null
        return if (real.startsWith(canonicalRootfs)) real else null
    }

    private fun normalizeApkDepToken(rawToken: String): String? {
        val trimmed = rawToken.trim()
        if (trimmed.isEmpty() || trimmed.startsWith("!")) return null
        val cutIndex = trimmed.indexOfFirst { it == '=' || it == '<' || it == '>' || it == '~' }
        val base = if (cutIndex >= 0) trimmed.substring(0, cutIndex) else trimmed
        return base.ifEmpty { null }
    }

    private fun normalizePep503(name: String): String {
        return PEP503_NORMALIZE_REGEX.replace(name.lowercase(), "_")
    }
}

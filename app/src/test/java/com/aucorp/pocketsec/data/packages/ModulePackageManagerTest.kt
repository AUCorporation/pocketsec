package com.aucorp.pocketsec.data.packages

import com.aucorp.pocketsec.core.ExecutionConfig
import com.aucorp.pocketsec.core.ExecutionMode
import com.aucorp.pocketsec.core.bootstrap.AlpineBootstrapManager
import com.aucorp.pocketsec.core.bootstrap.ChecksumMismatchException
import com.aucorp.pocketsec.core.bootstrap.DownloadProgress
import com.aucorp.pocketsec.core.bootstrap.HttpsDownloader
import com.aucorp.pocketsec.core.bootstrap.Sha256Verifier
import com.aucorp.pocketsec.core.bootstrap.TarSecurityException
import com.aucorp.pocketsec.core.execution.ExecutionBackend
import com.aucorp.pocketsec.core.execution.ExecutionEvent
import com.aucorp.pocketsec.core.execution.LogLine
import com.aucorp.pocketsec.core.execution.ProcessInvocation
import com.aucorp.pocketsec.core.execution.ProotExecutionBackend
import com.aucorp.pocketsec.core.execution.RingBufferLogStore
import com.aucorp.pocketsec.core.execution.RootChrootExecutionBackend
import com.aucorp.pocketsec.core.execution.StreamType
import com.aucorp.pocketsec.domain.ModuleCategory
import com.aucorp.pocketsec.domain.model.ArchiveFormat
import com.aucorp.pocketsec.domain.model.ArtifactSpec
import com.aucorp.pocketsec.domain.model.InstallSource
import com.aucorp.pocketsec.domain.model.LegalDistribution
import com.aucorp.pocketsec.domain.model.ModuleArtifacts
import com.aucorp.pocketsec.domain.model.ModuleLegal
import com.aucorp.pocketsec.domain.model.ModuleType
import com.aucorp.pocketsec.domain.model.ToolManifest
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.test.runTest
import org.apache.commons.compress.archivers.tar.TarArchiveEntry
import org.apache.commons.compress.archivers.tar.TarArchiveOutputStream
import org.apache.commons.compress.archivers.tar.TarConstants
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.file.Files
import java.nio.file.Paths
import java.util.zip.GZIPOutputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class ModulePackageManagerTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    @Test
    fun apkAndPipCommandBuildersRejectFlagInjection() {
        assertEquals(
            listOf("apk", "add", "--no-cache", "--", "nmap", "nmap-scripts"),
            ModulePackageManager.buildApkInstallCommand(listOf("nmap", "nmap-scripts")),
        )
        assertEquals(
            listOf("apk", "del", "--no-network", "--", "nmap"),
            ModulePackageManager.buildApkUninstallCommand(listOf("nmap")),
        )
        assertEquals(
            listOf(
                "python3",
                "-m",
                "pip",
                "install",
                "--no-cache-dir",
                "--break-system-packages",
                "--",
                "sqlmap",
            ),
            ModulePackageManager.buildPipInstallCommand(listOf("sqlmap")),
        )

        // Flag injection attempts must be rejected before execution.
        assertThrows(IllegalArgumentException::class.java) {
            ModulePackageManager.buildApkInstallCommand(listOf("--allow-untrusted", "nmap"))
        }
        assertThrows(IllegalArgumentException::class.java) {
            ModulePackageManager.buildApkUninstallCommand(listOf("--allow-untrusted", "nmap"))
        }
        assertThrows(IllegalArgumentException::class.java) {
            ModulePackageManager.buildApkUninstallCommand(listOf("nmap; id"))
        }
        assertThrows(IllegalArgumentException::class.java) {
            ModulePackageManager.buildPipInstallCommand(listOf("--extra-index-url", "https://evil.example"))
        }
        assertThrows(IllegalArgumentException::class.java) {
            ModulePackageManager.buildApkInstallCommand(listOf("nmap; id"))
        }
    }

    @Test
    fun installsAndUninstallsStaticBinaryWithSha256AndExecPermissions() = runTest {
        val rootfsDir = tempFolder.newFolder("rootfs-bin")
        val cacheDir = tempFolder.newFolder("cache-bin")
        val storeFile = File(tempFolder.root, "installed_bin.json")

        val binaryBytes = "#!/bin/sh\necho ffuf\n".toByteArray(Charsets.UTF_8)
        val sha256 = Sha256Verifier.computeSha256(ByteArrayInputStream(binaryBytes))

        val manager = ModulePackageManager(
            rootfsDir = rootfsDir,
            cacheDir = cacheDir,
            executionBackend = RecordingBackend(),
            downloader = FakeDownloader(mapOf("https://example.org/ffuf" to binaryBytes)),
            installedStore = InstalledModulesStore(storeFile),
            deviceAbi = "arm64-v8a",
            clock = { 1_700_000_000_000L },
        )

        val manifest = ToolManifest(
            id = "ffuf",
            name = "ffuf",
            category = ModuleCategory.WEB,
            binary = "ffuf",
            installSource = InstallSource.STATIC_BINARY,
            artifacts = ModuleArtifacts(
                arm64V8a = ArtifactSpec(
                    url = "https://example.org/ffuf",
                    sha256 = sha256,
                    archiveFormat = ArchiveFormat.RAW,
                ),
            ),
            estimatedSizeMb = 4.0,
            guidePath = "guides/ffuf.md",
            legal = TEST_LEGAL,
            parameters = emptyList(),
        )

        val record = manager.install(manifest)
        assertTrue(manager.isInstalled("ffuf"))
        assertEquals(1_700_000_000_000L, record.installedAtEpochMs)

        val installedBin = File(rootfsDir, "usr/local/bin/ffuf")
        assertTrue(installedBin.isFile)
        assertTrue("Static binary must be executable (0755)", installedBin.canExecute())
        assertEquals(binaryBytes.size.toLong(), manager.calculateModuleDiskUsageBytes("ffuf"))

        manager.uninstall(manifest)
        assertFalse(manager.isInstalled("ffuf"))
        assertFalse(installedBin.exists())
    }

    @Test
    fun pythonPipInstallsSharedPythonLayerOnceAndInstallsPipPackages() = runTest {
        val rootfsDir = tempFolder.newFolder("rootfs-py")
        val cacheDir = tempFolder.newFolder("cache-py")
        val storeFile = File(tempFolder.root, "installed_py.json")
        val backend = RecordingBackend()

        val manager = ModulePackageManager(
            rootfsDir = rootfsDir,
            cacheDir = cacheDir,
            executionBackend = backend,
            downloader = FakeDownloader(emptyMap()),
            installedStore = InstalledModulesStore(storeFile),
            deviceAbi = "arm64-v8a",
        )

        val manifest = ToolManifest(
            id = "sqlmap",
            name = "sqlmap",
            category = ModuleCategory.DATABASE,
            binary = "sqlmap",
            installSource = InstallSource.PYTHON_PIP,
            packages = listOf("sqlmap"),
            estimatedSizeMb = 12.0,
            guidePath = "guides/sqlmap.md",
            legal = TEST_LEGAL,
            parameters = emptyList(),
        )

        manager.install(manifest)
        assertEquals(2, backend.executedCommands.size)
        assertEquals(
            listOf("apk", "add", "--no-cache", "--", "python3", "py3-pip"),
            backend.executedCommands[0],
        )
        assertEquals(
            listOf("python3", "-m", "pip", "install", "--no-cache-dir", "--break-system-packages", "--", "sqlmap"),
            backend.executedCommands[1],
        )

        manager.uninstall(manifest)
        assertEquals(
            listOf("python3", "-m", "pip", "uninstall", "-y", "--", "sqlmap"),
            backend.executedCommands[2],
        )
        assertFalse(manager.isInstalled("sqlmap"))
    }

    @Test
    fun wordlistPackExtractsVerifiedArchiveAndDeletesCleanlyOnUninstall() = runTest {
        val rootfsDir = tempFolder.newFolder("rootfs-wl")
        val cacheDir = tempFolder.newFolder("cache-wl")
        val storeFile = File(tempFolder.root, "installed_wl.json")

        val wordlistBytes = "admin\nlogin\nsecret\n".toByteArray(Charsets.UTF_8)
        val licenseBytes = "GNU GENERAL PUBLIC LICENSE\nVersion 2\n".toByteArray(Charsets.UTF_8)
        val archiveBytes = buildMultiEntryTarGz(
            mapOf(
                "dirb-2.22/wordlists/common.txt" to wordlistBytes,
                "dirb-2.22/LICENSE.txt" to licenseBytes,
                "dirb-2.22/src/dirb.c" to "int main(){return 0;}\n".toByteArray(Charsets.UTF_8),
                "dirb-2.22/Makefile.am" to "SUBDIRS = src\n".toByteArray(Charsets.UTF_8),
                "dirb-2.22/configure.in" to "AC_INIT\n".toByteArray(Charsets.UTF_8),
            )
        )
        val sha256 = Sha256Verifier.computeSha256(ByteArrayInputStream(archiveBytes))

        val manager = ModulePackageManager(
            rootfsDir = rootfsDir,
            cacheDir = cacheDir,
            executionBackend = RecordingBackend(),
            downloader = FakeDownloader(mapOf("https://example.org/wordlists.tar.gz" to archiveBytes)),
            installedStore = InstalledModulesStore(storeFile),
            deviceAbi = "arm64-v8a",
        )

        val manifest = ToolManifest(
            id = "ctf-mini-wordlists",
            name = "CTF Mini Wordlists",
            moduleType = ModuleType.RESOURCE,
            category = ModuleCategory.WORDLIST,
            binary = null,
            installSource = InstallSource.WORDLIST_PACK,
            artifacts = ModuleArtifacts(
                noarch = ArtifactSpec(
                    url = "https://example.org/wordlists.tar.gz",
                    sha256 = sha256,
                    archiveFormat = ArchiveFormat.TAR_GZ,
                ),
            ),
            estimatedSizeMb = 1.0,
            guidePath = "guides/ctf-mini-wordlists.md",
            legal = TEST_LEGAL,
            parameters = emptyList(),
        )

        manager.install(manifest)
        val packDir = File(rootfsDir, "usr/share/wordlists/ctf-mini-wordlists")
        val extracted = File(packDir, "dirb-2.22/wordlists/common.txt")
        val preservedLicense = File(packDir, "dirb-2.22/LICENSE.txt")
        assertTrue(extracted.isFile)
        assertTrue("LICENSE.txt must be preserved on disk for GPL-2.0 compliance", preservedLicense.isFile)
        assertFalse("src/ directory must be pruned on install", File(packDir, "dirb-2.22/src").exists())
        assertFalse("Makefile.am must be pruned on install", File(packDir, "dirb-2.22/Makefile.am").exists())
        assertFalse("configure.in must be pruned on install", File(packDir, "dirb-2.22/configure.in").exists())
        assertEquals(
            (wordlistBytes.size + licenseBytes.size).toLong(),
            manager.calculateModuleDiskUsageBytes("ctf-mini-wordlists"),
        )

        manager.uninstall(manifest)
        assertFalse(packDir.exists())
        assertFalse(manager.isInstalled("ctf-mini-wordlists"))
    }

    @Test
    fun rejectsLeafSymlinkInRootfsTargetDirectory() = runTest {
        val rootfsDir = tempFolder.newFolder("rootfs-leaf-symlink")
        val cacheDir = tempFolder.newFolder("cache-leaf-symlink")
        val outsideDir = tempFolder.newFolder("outside-bin")
        val storeFile = File(tempFolder.root, "installed_leaf.json")

        val usrLocal = File(rootfsDir, "usr/local").apply { mkdirs() }
        Files.createSymbolicLink(File(usrLocal, "bin").toPath(), outsideDir.toPath())

        val binaryBytes = "#!/bin/sh\necho x\n".toByteArray(Charsets.UTF_8)
        val sha256 = Sha256Verifier.computeSha256(ByteArrayInputStream(binaryBytes))

        val manager = ModulePackageManager(
            rootfsDir = rootfsDir,
            cacheDir = cacheDir,
            executionBackend = RecordingBackend(),
            downloader = FakeDownloader(mapOf("https://example.org/tool" to binaryBytes)),
            installedStore = InstalledModulesStore(storeFile),
            deviceAbi = "arm64-v8a",
        )

        val manifest = ToolManifest(
            id = "tool",
            name = "Tool",
            category = ModuleCategory.WEB,
            binary = "tool",
            installSource = InstallSource.STATIC_BINARY,
            artifacts = ModuleArtifacts(
                arm64V8a = ArtifactSpec(
                    url = "https://example.org/tool",
                    sha256 = sha256,
                    archiveFormat = ArchiveFormat.RAW,
                ),
            ),
            estimatedSizeMb = 1.0,
            guidePath = "guides/tool.md",
            legal = TEST_LEGAL,
            parameters = emptyList(),
        )

        var threw = false
        try {
            manager.install(manifest)
        } catch (_: PackageOperationException) {
            threw = true
        }
        assertTrue("Installing into leaf symlink dir must fail with PackageOperationException", threw)
        assertFalse(File(outsideDir, "tool").exists())
    }

    @Test
    fun storageUsageCalculatorDoesNotFollowSymlinksOrDoubleCount() {
        val rootDir = tempFolder.newFolder("storage-root")
        val outsideFile = tempFolder.newFile("outside-large.bin").apply {
            writeBytes(ByteArray(10_000) { 0x55 })
        }

        val insideFile = File(rootDir, "inside.bin").apply {
            writeBytes(ByteArray(128) { 0x11 })
        }
        // Symlink pointing outside rootDir must NOT be followed or counted.
        Files.createSymbolicLink(File(rootDir, "link-outside").toPath(), outsideFile.toPath())
        // Symlink pointing to insideFile must NOT double-count insideFile.
        Files.createSymbolicLink(File(rootDir, "link-inside").toPath(), insideFile.toPath())

        assertEquals(128L, StorageUsageCalculator.calculateSizeBytes(rootDir))
        assertEquals(0L, StorageUsageCalculator.calculateSizeBytes(File(rootDir, "link-outside")))
    }

    @Test
    fun openBsdNetcatReplacesBusyBoxSymlinkAndContainerPathPrefersUsrBin() = runTest {
        val rootfsDir = tempFolder.newFolder("rootfs-nc")
        val cacheDir = tempFolder.newFolder("cache-nc")
        val storeFile = File(tempFolder.root, "installed_nc.json")
        val backend = RecordingBackend()

        val usrBinDir = File(rootfsDir, "usr/bin").apply { mkdirs() }
        val binDir = File(rootfsDir, "bin").apply { mkdirs() }
        File(binDir, "busybox").writeBytes(byteArrayOf(0x7F, 'E'.code.toByte(), 'L'.code.toByte(), 'F'.code.toByte()))
        val usrBinNc = File(usrBinDir, "nc")
        Files.createSymbolicLink(usrBinNc.toPath(), Paths.get("/bin/busybox"))

        val manager = ModulePackageManager(
            rootfsDir = rootfsDir,
            cacheDir = cacheDir,
            executionBackend = backend,
            downloader = FakeDownloader(emptyMap()),
            installedStore = InstalledModulesStore(storeFile),
            deviceAbi = "arm64-v8a",
        )

        val netcatManifest = ToolManifest(
            id = "netcat",
            name = "Netcat",
            category = ModuleCategory.NETWORK,
            binary = "nc",
            installSource = InstallSource.ALPINE_APK,
            packages = listOf("netcat-openbsd"),
            estimatedSizeMb = 0.4,
            guidePath = "guides/netcat.md",
            legal = TEST_LEGAL,
            parameters = emptyList(),
        )

        // BusyBox symlink at usr/bin/nc -> /bin/busybox must not be recorded as a regular installed binary.
        val beforeReplace = manager.install(netcatManifest)
        assertTrue(
            "BusyBox symlink at usr/bin/nc must be ignored by discoverInstalledBinaryPaths",
            beforeReplace.installedPaths.isEmpty(),
        )

        // Simulate `apk add netcat-openbsd` replacing usr/bin/nc with the regular OpenBSD ELF binary.
        Files.delete(usrBinNc.toPath())
        usrBinNc.writeBytes(byteArrayOf(0x7F, 'E'.code.toByte(), 'L'.code.toByte(), 'F'.code.toByte()))
        usrBinNc.setExecutable(true, false)

        val afterReplace = manager.install(netcatManifest)
        assertEquals(listOf(usrBinNc.absolutePath), afterReplace.installedPaths)

        // Both execution backends must resolve /usr/bin before /bin in DEFAULT_CONTAINER_PATH.
        val prootPathEntries = ProotExecutionBackend.DEFAULT_CONTAINER_PATH.split(":")
        val rootPathEntries = RootChrootExecutionBackend.DEFAULT_CONTAINER_PATH.split(":")
        assertTrue(prootPathEntries.indexOf("/usr/bin") in 0 until prootPathEntries.indexOf("/bin"))
        assertTrue(rootPathEntries.indexOf("/usr/bin") in 0 until rootPathEntries.indexOf("/bin"))
    }

    @Test
    fun radare2SymlinkAndApkDbAttributedAccuratelyWhileExternalSymlinkIsIgnored() = runTest {
        val rootfsDir = tempFolder.newFolder("rootfs-r2")
        val cacheDir = tempFolder.newFolder("cache-r2")
        val logsDir = tempFolder.newFolder("logs-r2")
        val storeFile = File(tempFolder.root, "installed_r2.json")

        val usrBin = File(rootfsDir, "usr/bin").apply { mkdirs() }
        val usrLib = File(rootfsDir, "usr/lib").apply { mkdirs() }
        val apkDbDir = File(rootfsDir, "lib/apk/db").apply { mkdirs() }

        val radare2Bin = File(usrBin, "radare2").apply { writeBytes(ByteArray(4_096) { 0x11 }) }
        Files.createSymbolicLink(File(usrBin, "r2").toPath(), Paths.get("radare2"))
        val r2Lib = File(usrLib, "libr_core.so").apply { writeBytes(ByteArray(24_576) { 0x22 }) }

        // External symlink attempting to escape rootfs must be ignored.
        val outsideFile = tempFolder.newFile("outside-escape.bin").apply { writeBytes(ByteArray(50_000) { 0x33 }) }
        Files.createSymbolicLink(File(usrBin, "evil-bin").toPath(), outsideFile.toPath())

        File(apkDbDir, "installed").writeText(
            """
            P:radare2
            D:radare2-libs=5.9.8-r0 musl
            F:usr/bin
            R:radare2
            R:r2

            P:radare2-libs
            p:so:libr_core.so=5.9.8
            F:usr/lib
            R:libr_core.so

            """.trimIndent(),
            Charsets.UTF_8,
        )

        val r2Manifest = ToolManifest(
            id = "radare2",
            name = "radare2",
            category = ModuleCategory.FORENSICS,
            binary = "r2",
            installSource = InstallSource.ALPINE_APK,
            packages = listOf("radare2"),
            estimatedSizeMb = 12.0,
            guidePath = "guides/radare2.md",
            legal = TEST_LEGAL,
            parameters = emptyList(),
        )

        val store = InstalledModulesStore(storeFile)
        val manager = ModulePackageManager(
            rootfsDir = rootfsDir,
            cacheDir = cacheDir,
            executionBackend = RecordingBackend(),
            downloader = FakeDownloader(emptyMap()),
            installedStore = store,
            deviceAbi = "arm64-v8a",
        )

        val record = manager.install(r2Manifest)
        assertTrue(record.installedPaths.isNotEmpty())
        val expectedBytes = radare2Bin.length() + r2Lib.length()
        assertEquals(expectedBytes, manager.calculateModuleDiskUsageBytes("radare2"))

        val breakdown = StorageUsageCalculator.calculateBreakdown(
            rootfsDir = rootfsDir,
            logsDir = logsDir,
            installedModules = listOf(record),
            manifestsById = mapOf("radare2" to r2Manifest),
        )
        assertEquals(expectedBytes, breakdown.perModuleBytes["radare2"])
        assertEquals(expectedBytes, breakdown.installedModulesBytes)

        // External symlink target must resolve to null and contribute 0 bytes.
        assertEquals(
            null,
            StorageUsageCalculator.resolveConfinedRegularFile(rootfsDir, File(usrBin, "evil-bin")),
        )
        assertEquals(0L, StorageUsageCalculator.calculateSizeBytes(File(usrBin, "evil-bin")))
    }

    @Test
    fun sqlmapPythonPipSitePackagesAndRecordAttributedAccurately() = runTest {
        val rootfsDir = tempFolder.newFolder("rootfs-sqlmap")
        val cacheDir = tempFolder.newFolder("cache-sqlmap")
        val logsDir = tempFolder.newFolder("logs-sqlmap")
        val storeFile = File(tempFolder.root, "installed_sqlmap.json")

        val usrBin = File(rootfsDir, "usr/bin").apply { mkdirs() }
        File(usrBin, "python3").writeBytes(ByteArray(1_024) { 0x01 })
        val launcher = File(usrBin, "sqlmap").apply { writeBytes(ByteArray(220) { 0x02 }) }

        val sitePackages = File(rootfsDir, "usr/lib/python3.12/site-packages").apply { mkdirs() }
        val sqlmapPkgDir = File(sitePackages, "sqlmap").apply { mkdirs() }
        val mainPy = File(sqlmapPkgDir, "sqlmap.py").apply { writeBytes(ByteArray(16_384) { 0x03 }) }
        val dataPayload = File(sqlmapPkgDir, "payloads.xml").apply { writeBytes(ByteArray(32_768) { 0x04 }) }

        val distInfo = File(sitePackages, "sqlmap-1.9.dist-info").apply { mkdirs() }
        val recordFile = File(distInfo, "RECORD").apply {
            writeText(
                """
                sqlmap/sqlmap.py,sha256=abc,16384
                sqlmap/payloads.xml,sha256=def,32768
                ../../../bin/sqlmap,sha256=ghi,220
                ../../../../../../etc/passwd,sha256=bad,100
                """.trimIndent() + "\n",
                Charsets.UTF_8,
            )
        }

        val sqlmapManifest = ToolManifest(
            id = "sqlmap",
            name = "sqlmap",
            category = ModuleCategory.DATABASE,
            binary = "sqlmap",
            installSource = InstallSource.PYTHON_PIP,
            packages = listOf("sqlmap"),
            estimatedSizeMb = 12.0,
            guidePath = "guides/sqlmap.md",
            legal = TEST_LEGAL,
            parameters = emptyList(),
        )

        val manager = ModulePackageManager(
            rootfsDir = rootfsDir,
            cacheDir = cacheDir,
            executionBackend = RecordingBackend(),
            downloader = FakeDownloader(emptyMap()),
            installedStore = InstalledModulesStore(storeFile),
            deviceAbi = "arm64-v8a",
        )

        val record = manager.install(sqlmapManifest)
        val expectedBytes = launcher.length() + mainPy.length() + dataPayload.length() + recordFile.length()

        assertEquals(expectedBytes, manager.calculateModuleDiskUsageBytes("sqlmap"))
        val breakdown = StorageUsageCalculator.calculateBreakdown(
            rootfsDir = rootfsDir,
            logsDir = logsDir,
            installedModules = listOf(record),
            manifestsById = mapOf("sqlmap" to sqlmapManifest),
        )
        assertEquals(expectedBytes, breakdown.perModuleBytes["sqlmap"])
        assertEquals(expectedBytes, breakdown.installedModulesBytes)
    }

    @Test
    fun storageBreakdownPartitionsRootfsWithoutDoubleCountingWordlistsOrModules() {
        val rootfsDir = tempFolder.newFolder("rootfs-partition")
        val logsDir = tempFolder.newFolder("logs-partition")

        // Base Alpine file (10_000 B)
        File(rootfsDir, "bin").apply { mkdirs() }
        File(rootfsDir, "bin/busybox").writeBytes(ByteArray(10_000) { 0x10 })

        // Static binary module (4_000 B)
        val ffufBin = File(rootfsDir, "usr/local/bin/ffuf").apply {
            parentFile?.mkdirs()
            writeBytes(ByteArray(4_000) { 0x20 })
        }

        // Bundled wordlist pack module (6_000 B) + User wordlist (2_500 B)
        val wlPackDir = File(rootfsDir, "usr/share/wordlists/ctf-mini-wordlists").apply { mkdirs() }
        File(wlPackDir, "common.txt").writeBytes(ByteArray(6_000) { 0x30 })
        val userWlDir = File(rootfsDir, "work/wordlists/user").apply { mkdirs() }
        File(userWlDir, "custom.txt").writeBytes(ByteArray(2_500) { 0x40 })

        // Saved log outside rootfs (1_200 B)
        File(logsDir, "scan.txt").writeBytes(ByteArray(1_200) { 0x50 })

        val ffufRecord = InstalledModuleRecord(
            moduleId = "ffuf",
            installSource = InstallSource.STATIC_BINARY,
            installedPaths = listOf(ffufBin.absolutePath),
            installedAtEpochMs = 1L,
        )
        val wlRecord = InstalledModuleRecord(
            moduleId = "ctf-mini-wordlists",
            installSource = InstallSource.WORDLIST_PACK,
            installedPaths = listOf(wlPackDir.absolutePath),
            installedAtEpochMs = 2L,
        )

        val breakdown = StorageUsageCalculator.calculateBreakdown(
            rootfsDir = rootfsDir,
            logsDir = logsDir,
            installedModules = listOf(ffufRecord, wlRecord),
        )

        val totalRootfsBytes = StorageUsageCalculator.calculateSizeBytes(rootfsDir)
        val savedLogsBytes = StorageUsageCalculator.calculateSizeBytes(logsDir)

        assertEquals(22_500L, totalRootfsBytes)
        assertEquals(1_200L, savedLogsBytes)
        assertEquals(4_000L, breakdown.perModuleBytes["ffuf"])
        assertEquals(6_000L, breakdown.perModuleBytes["ctf-mini-wordlists"])
        assertEquals(4_000L, breakdown.installedModulesBytes)
        assertEquals(8_500L, breakdown.wordlistsBytes)
        assertEquals(10_000L, breakdown.alpineRootfsBytes)
        assertEquals(
            totalRootfsBytes + savedLogsBytes,
            breakdown.alpineRootfsBytes +
                breakdown.installedModulesBytes +
                breakdown.wordlistsBytes +
                breakdown.savedLogsBytes,
        )
        assertEquals(totalRootfsBytes + savedLogsBytes, breakdown.totalAppManagedBytes)
    }

    @Test
    fun cleanupRuntimeCachesEmptiesCacheDirsWithoutDeletingDirsOrApkDbOrFollowingSymlinks() {
        val rootfsDir = tempFolder.newFolder("rootfs-cache")
        val cacheDir = tempFolder.newFolder("cache-cleanup")
        val storeFile = File(tempFolder.root, "installed_cache.json")

        val pipCache = File(rootfsDir, "root/.cache/pip").apply { mkdirs() }
        val apkCache = File(rootfsDir, "var/cache/apk").apply { mkdirs() }
        val tmpDir = File(rootfsDir, "tmp").apply { mkdirs() }
        val varTmpDir = File(rootfsDir, "var/tmp").apply { mkdirs() }
        val apkDb = File(rootfsDir, "lib/apk/db/installed").apply {
            parentFile?.mkdirs()
            writeText("P:nmap\n", Charsets.UTF_8)
        }

        File(pipCache, "wheels/pkg.whl").apply { parentFile?.mkdirs(); writeBytes(ByteArray(512)) }
        File(apkCache, "APKINDEX.tar.gz").writeBytes(ByteArray(512))
        File(tmpDir, "temp.out").writeBytes(ByteArray(256))
        File(varTmpDir, "var-temp.out").writeBytes(ByteArray(256))

        val outsideTargetDir = tempFolder.newFolder("outside-keep")
        val outsideKeepFile = File(outsideTargetDir, "keep.txt").apply { writeText("do not delete") }
        Files.createSymbolicLink(File(tmpDir, "escape-link").toPath(), outsideTargetDir.toPath())

        val manager = ModulePackageManager(
            rootfsDir = rootfsDir,
            cacheDir = cacheDir,
            executionBackend = RecordingBackend(),
            downloader = FakeDownloader(emptyMap()),
            installedStore = InstalledModulesStore(storeFile),
            deviceAbi = "arm64-v8a",
        )

        manager.cleanupRuntimeCaches()

        assertTrue(pipCache.isDirectory && pipCache.listFiles().isNullOrEmpty())
        assertTrue(apkCache.isDirectory && apkCache.listFiles().isNullOrEmpty())
        assertTrue(tmpDir.isDirectory && tmpDir.listFiles().isNullOrEmpty())
        assertTrue(varTmpDir.isDirectory && varTmpDir.listFiles().isNullOrEmpty())
        assertTrue("APK DB must never be deleted by cache cleanup", apkDb.isFile)
        assertTrue("Symlink target outside rootfs must never be deleted", outsideKeepFile.isFile)
    }

    @Test
    fun reconcileInstalledModulesPurgesGhostRecordsWhenMissingFromRootfs() {
        val rootfsDir = tempFolder.newFolder("rootfs-reconcile")
        val cacheDir = tempFolder.newFolder("cache-reconcile")
        val storeFile = File(tempFolder.root, "installed_reconcile.json")
        val store = InstalledModulesStore(storeFile)

        // Mark rootfs as bootstrapped with only ffuf actually present on disk.
        File(rootfsDir, ".pocketsec-alpine-version").writeText("3.21.10:arm64-v8a\n")
        val ffufBin = File(rootfsDir, "usr/local/bin/ffuf").apply {
            parentFile?.mkdirs()
            writeBytes(ByteArray(256) { 0x01 })
        }

        val ffufManifest = ToolManifest(
            id = "ffuf",
            name = "ffuf",
            category = ModuleCategory.WEB,
            binary = "ffuf",
            installSource = InstallSource.STATIC_BINARY,
            estimatedSizeMb = 4.0,
            guidePath = "guides/ffuf.md",
            legal = TEST_LEGAL,
            parameters = emptyList(),
        )
        val ghostNmapManifest = ToolManifest(
            id = "nmap",
            name = "Nmap",
            category = ModuleCategory.NETWORK,
            binary = "nmap",
            installSource = InstallSource.ALPINE_APK,
            packages = listOf("nmap"),
            estimatedSizeMb = 8.0,
            guidePath = "guides/nmap.md",
            legal = TEST_LEGAL,
            parameters = emptyList(),
        )
        val ghostSqlmapManifest = ToolManifest(
            id = "sqlmap",
            name = "sqlmap",
            category = ModuleCategory.DATABASE,
            binary = "sqlmap",
            installSource = InstallSource.PYTHON_PIP,
            packages = listOf("sqlmap"),
            estimatedSizeMb = 12.0,
            guidePath = "guides/sqlmap.md",
            legal = TEST_LEGAL,
            parameters = emptyList(),
        )

        store.put(InstalledModuleRecord("ffuf", InstallSource.STATIC_BINARY, listOf(ffufBin.absolutePath), 1L))
        store.put(InstalledModuleRecord("nmap", InstallSource.ALPINE_APK, listOf(File(rootfsDir, "usr/bin/nmap").absolutePath), 2L))
        store.put(InstalledModuleRecord("sqlmap", InstallSource.PYTHON_PIP, listOf(File(rootfsDir, "usr/bin/sqlmap").absolutePath), 3L))

        val manager = ModulePackageManager(
            rootfsDir = rootfsDir,
            cacheDir = cacheDir,
            executionBackend = RecordingBackend(),
            downloader = FakeDownloader(emptyMap()),
            installedStore = store,
            deviceAbi = "arm64-v8a",
        )

        val removed = manager.reconcileInstalledModules(
            manifestsById = mapOf(
                "ffuf" to ffufManifest,
                "nmap" to ghostNmapManifest,
                "sqlmap" to ghostSqlmapManifest,
            )
        )

        assertEquals(setOf("nmap", "sqlmap"), removed)
        assertTrue(manager.isInstalled("ffuf"))
        assertFalse(manager.isInstalled("nmap"))
        assertFalse(manager.isInstalled("sqlmap"))
    }

    @Test
    fun storageBreakdownMeasuresAllFiveNewAlpineModulesAccuratelyWithoutDoubleCounting() {
        val rootfsDir = tempFolder.newFolder("rootfs-5new")
        val logsDir = tempFolder.newFolder("logs-5new")

        // Base Alpine file so alpineRootfsBytes stays cleanly separated.
        File(rootfsDir, "bin/busybox").apply { parentFile?.mkdirs(); writeBytes(ByteArray(10_000) { 0x01 }) }

        // 1. hydra
        val hydraBin = File(rootfsDir, "usr/bin/hydra").apply { parentFile?.mkdirs(); writeBytes(ByteArray(8_192) { 0x02 }) }
        // 2. nikto (usr/bin/nikto.pl + etc/nikto/databases/db_tests + etc/nikto/plugins/nikto_core.plugin)
        val niktoBin = File(rootfsDir, "usr/bin/nikto.pl").apply { parentFile?.mkdirs(); writeBytes(ByteArray(2_048) { 0x03 }) }
        val niktoDb = File(rootfsDir, "etc/nikto/databases/db_tests").apply { parentFile?.mkdirs(); writeBytes(ByteArray(16_384) { 0x04 }) }
        val niktoPlugin = File(rootfsDir, "etc/nikto/plugins/nikto_core.plugin").apply { parentFile?.mkdirs(); writeBytes(ByteArray(6_144) { 0x05 }) }
        // 3. aircrack-ng
        val aircrackBin = File(rootfsDir, "usr/bin/aircrack-ng").apply { parentFile?.mkdirs(); writeBytes(ByteArray(12_288) { 0x06 }) }
        // 4. sslscan
        val sslscanBin = File(rootfsDir, "usr/bin/sslscan").apply { parentFile?.mkdirs(); writeBytes(ByteArray(5_120) { 0x07 }) }
        // 5. tcpdump
        val tcpdumpBin = File(rootfsDir, "usr/bin/tcpdump").apply { parentFile?.mkdirs(); writeBytes(ByteArray(7_168) { 0x08 }) }

        val apkDbFile = File(rootfsDir, "lib/apk/db/installed").apply {
            parentFile?.mkdirs()
            writeText(
                """
                P:hydra
                F:usr/bin
                R:hydra

                P:nikto
                F:usr/bin
                R:nikto.pl
                F:etc/nikto/databases
                R:db_tests
                F:etc/nikto/plugins
                R:nikto_core.plugin

                P:aircrack-ng
                F:usr/bin
                R:aircrack-ng

                P:sslscan
                F:usr/bin
                R:sslscan

                P:tcpdump
                F:usr/bin
                R:tcpdump

                """.trimIndent(),
                Charsets.UTF_8,
            )
        }

        fun apkManifest(id: String, binary: String, pkg: String = id) = ToolManifest(
            id = id,
            name = id,
            category = ModuleCategory.NETWORK,
            binary = binary,
            installSource = InstallSource.ALPINE_APK,
            packages = listOf(pkg),
            estimatedSizeMb = 5.0,
            guidePath = "guides/$id.md",
            legal = TEST_LEGAL,
            parameters = emptyList(),
        )

        val manifestsById = mapOf(
            "hydra" to apkManifest("hydra", "hydra"),
            "nikto" to apkManifest("nikto", "nikto.pl"),
            "aircrack-ng" to apkManifest("aircrack-ng", "aircrack-ng"),
            "sslscan" to apkManifest("sslscan", "sslscan"),
            "tcpdump" to apkManifest("tcpdump", "tcpdump"),
        )
        val records = manifestsById.keys.mapIndexed { idx, id ->
            InstalledModuleRecord(
                moduleId = id,
                installSource = InstallSource.ALPINE_APK,
                installedPaths = emptyList(),
                installedAtEpochMs = idx.toLong() + 1L,
            )
        }

        val breakdown = StorageUsageCalculator.calculateBreakdown(
            rootfsDir = rootfsDir,
            logsDir = logsDir,
            installedModules = records,
            manifestsById = manifestsById,
        )

        val expectedHydra = hydraBin.length()
        val expectedNikto = niktoBin.length() + niktoDb.length() + niktoPlugin.length()
        val expectedAircrack = aircrackBin.length()
        val expectedSslscan = sslscanBin.length()
        val expectedTcpdump = tcpdumpBin.length()
        val expectedModulesTotal = expectedHydra + expectedNikto + expectedAircrack + expectedSslscan + expectedTcpdump

        assertEquals(expectedHydra, breakdown.perModuleBytes["hydra"])
        assertEquals(expectedNikto, breakdown.perModuleBytes["nikto"])
        assertEquals(expectedAircrack, breakdown.perModuleBytes["aircrack-ng"])
        assertEquals(expectedSslscan, breakdown.perModuleBytes["sslscan"])
        assertEquals(expectedTcpdump, breakdown.perModuleBytes["tcpdump"])
        assertEquals(expectedModulesTotal, breakdown.installedModulesBytes)
        assertEquals(10_000L + apkDbFile.length(), breakdown.alpineRootfsBytes)

        val totalRootfsBytes = StorageUsageCalculator.calculateSizeBytes(rootfsDir)
        assertEquals(
            totalRootfsBytes,
            breakdown.alpineRootfsBytes + breakdown.installedModulesBytes + breakdown.wordlistsBytes,
        )
    }

    @Test
    fun subfinderZipInstallsBinaryAndPreservesLicenseTracksStorageAndCleansUpOnUninstall() = runTest {
        val rootfsDir = tempFolder.newFolder("rootfs-subfinder")
        val cacheDir = tempFolder.newFolder("cache-subfinder")
        val logsDir = tempFolder.newFolder("logs-subfinder")
        val storeFile = File(tempFolder.root, "installed_subfinder.json")

        val binaryBytes = "#!/bin/sh\necho subfinder\n".toByteArray(Charsets.UTF_8)
        val licenseBytes = "MIT License\nCopyright (c) ProjectDiscovery\n".toByteArray(Charsets.UTF_8)
        val zipBytes = buildZipArchive(
            mapOf(
                "subfinder" to binaryBytes,
                "LICENSE.md" to licenseBytes,
                "README.md" to "ignored\n".toByteArray(Charsets.UTF_8),
            )
        )
        val sha256 = Sha256Verifier.computeSha256(ByteArrayInputStream(zipBytes))

        val manifest = ToolManifest(
            id = "subfinder",
            name = "Subfinder",
            category = ModuleCategory.NETWORK,
            binary = "subfinder",
            installSource = InstallSource.STATIC_BINARY,
            artifacts = ModuleArtifacts(
                arm64V8a = ArtifactSpec(
                    url = "https://example.org/subfinder.zip",
                    sha256 = sha256,
                    archiveFormat = ArchiveFormat.ZIP,
                    entryPath = "subfinder",
                    licenseEntryPath = "LICENSE.md",
                ),
            ),
            estimatedSizeMb = 29.0,
            guidePath = "guides/subfinder.md",
            legal = TEST_LEGAL,
            parameters = emptyList(),
        )

        val store = InstalledModulesStore(storeFile)
        val manager = ModulePackageManager(
            rootfsDir = rootfsDir,
            cacheDir = cacheDir,
            executionBackend = RecordingBackend(),
            downloader = FakeDownloader(mapOf("https://example.org/subfinder.zip" to zipBytes)),
            installedStore = store,
            deviceAbi = "arm64-v8a",
        )

        val record = manager.install(manifest)
        val installedBin = File(rootfsDir, "usr/local/bin/subfinder")
        val installedLicense = File(rootfsDir, "usr/local/share/pocketsec/licenses/subfinder/LICENSE")
        assertTrue(installedBin.isFile && installedBin.canExecute())
        assertTrue("MIT LICENSE must be preserved alongside static binary", installedLicense.isFile)
        assertEquals(licenseBytes.toString(Charsets.UTF_8), installedLicense.readText(Charsets.UTF_8))

        val expectedSize = (binaryBytes.size + licenseBytes.size).toLong()
        assertEquals(expectedSize, manager.calculateModuleDiskUsageBytes("subfinder"))
        val breakdown = StorageUsageCalculator.calculateBreakdown(
            rootfsDir = rootfsDir,
            logsDir = logsDir,
            installedModules = listOf(record),
            manifestsById = mapOf("subfinder" to manifest),
        )
        assertEquals(expectedSize, breakdown.perModuleBytes["subfinder"])
        assertEquals(expectedSize, breakdown.installedModulesBytes)

        manager.uninstall(manifest)
        assertFalse(installedBin.exists())
        assertFalse(File(rootfsDir, "usr/local/share/pocketsec/licenses/subfinder").exists())
        assertFalse(manager.isInstalled("subfinder"))
    }

    @Test
    fun staticBinaryZipRejectsZipSlipAndSha256MismatchDeletesTempArtifact() = runTest {
        val rootfsDir = tempFolder.newFolder("rootfs-zipslip")
        val cacheDir = tempFolder.newFolder("cache-zipslip")
        val storeFile = File(tempFolder.root, "installed_zipslip.json")

        val maliciousZip = buildZipArchive(
            mapOf("../../evil.sh" to "pwned".toByteArray(Charsets.UTF_8))
        )
        val zipSha = Sha256Verifier.computeSha256(ByteArrayInputStream(maliciousZip))

        val zipSlipManifest = ToolManifest(
            id = "subfinder",
            name = "Subfinder",
            category = ModuleCategory.NETWORK,
            binary = "subfinder",
            installSource = InstallSource.STATIC_BINARY,
            artifacts = ModuleArtifacts(
                arm64V8a = ArtifactSpec(
                    url = "https://example.org/evil.zip",
                    sha256 = zipSha,
                    archiveFormat = ArchiveFormat.ZIP,
                    entryPath = "subfinder",
                ),
            ),
            estimatedSizeMb = 1.0,
            guidePath = "guides/subfinder.md",
            legal = TEST_LEGAL,
            parameters = emptyList(),
        )

        val manager = ModulePackageManager(
            rootfsDir = rootfsDir,
            cacheDir = cacheDir,
            executionBackend = RecordingBackend(),
            downloader = FakeDownloader(mapOf("https://example.org/evil.zip" to maliciousZip)),
            installedStore = InstalledModulesStore(storeFile),
            deviceAbi = "arm64-v8a",
        )

        var threwZipSlip = false
        try {
            manager.install(zipSlipManifest)
        } catch (_: TarSecurityException) {
            threwZipSlip = true
        }
        assertTrue("Zip-Slip traversal entry must fail with TarSecurityException", threwZipSlip)
        assertFalse(File(rootfsDir, "usr/local/bin/subfinder").exists())

        // Defense-in-depth SHA-256 mismatch check even if downloader skips verification.
        val unverifiedDownloader = object : HttpsDownloader {
            override suspend fun downloadVerified(
                url: String,
                destinationFile: File,
                expectedSha256: String,
                maxBytes: Long,
                onProgress: (DownloadProgress) -> Unit,
            ): File {
                destinationFile.parentFile?.mkdirs()
                destinationFile.writeBytes("corrupted-zip".toByteArray(Charsets.UTF_8))
                return destinationFile
            }
        }
        val badShaManager = ModulePackageManager(
            rootfsDir = rootfsDir,
            cacheDir = cacheDir,
            executionBackend = RecordingBackend(),
            downloader = unverifiedDownloader,
            installedStore = InstalledModulesStore(storeFile),
            deviceAbi = "arm64-v8a",
        )
        val badShaManifest = zipSlipManifest.copy(
            artifacts = ModuleArtifacts(
                arm64V8a = ArtifactSpec(
                    url = "https://example.org/corrupt.zip",
                    sha256 = "0".repeat(64),
                    archiveFormat = ArchiveFormat.ZIP,
                    entryPath = "subfinder",
                ),
            ),
        )
        var threwChecksum = false
        try {
            badShaManager.install(badShaManifest)
        } catch (_: ChecksumMismatchException) {
            threwChecksum = true
        }
        assertTrue("Corrupted static binary must fail with ChecksumMismatchException", threwChecksum)
        assertTrue(
            "Temporary pkg_work subdirectories must be cleaned up on failure",
            File(cacheDir, "pkg_work").listFiles().isNullOrEmpty(),
        )
    }

    @Test
    fun searchsploitPythonDatasetInstallsAccountsStorageReconcilesAndPreservesPythonOnUninstall() = runTest {
        val rootfsDir = tempFolder.newFolder("rootfs-searchsploit")
        val cacheDir = tempFolder.newFolder("cache-searchsploit")
        val logsDir = tempFolder.newFolder("logs-searchsploit")
        val storeFile = File(tempFolder.root, "installed_searchsploit.json")

        // Simulate bootstrapped rootfs with shared python3 already present.
        File(rootfsDir, ".pocketsec-alpine-version").writeText("3.21.10:arm64-v8a\n")
        val pythonBin = File(rootfsDir, "usr/bin/python3").apply {
            parentFile?.mkdirs()
            writeBytes(ByteArray(20_000) { 0x44 })
        }

        val csvBytes = "id,file,description,platform,type,verified,codes\n50592,a.txt,Log4Shell,java,webapps,1,CVE-2021-44228\n".toByteArray(Charsets.UTF_8)
        val licenseBytes = "GNU GENERAL PUBLIC LICENSE\nVersion 2\n".toByteArray(Charsets.UTF_8)
        val csvSha = Sha256Verifier.computeSha256(ByteArrayInputStream(csvBytes))
        val licSha = Sha256Verifier.computeSha256(ByteArrayInputStream(licenseBytes))

        val manifest = ToolManifest(
            id = "searchsploit",
            name = "SearchSploit (Lite)",
            category = ModuleCategory.WEB,
            binary = "pocketsec-searchsploit",
            installSource = InstallSource.PYTHON_DATASET,
            packages = listOf("python3"),
            artifacts = ModuleArtifacts(
                noarch = ArtifactSpec(
                    url = "https://example.org/files_exploits.csv",
                    sha256 = csvSha,
                    archiveFormat = ArchiveFormat.RAW,
                    entryPath = "files_exploits.csv",
                ),
                license = ArtifactSpec(
                    url = "https://example.org/LICENSE.md",
                    sha256 = licSha,
                    archiveFormat = ArchiveFormat.RAW,
                    entryPath = "LICENSE.md",
                ),
            ),
            estimatedSizeMb = 11.0,
            guidePath = "guides/searchsploit.md",
            legal = TEST_LEGAL,
            parameters = emptyList(),
        )

        val backend = RecordingBackend()
        val store = InstalledModulesStore(storeFile)
        val manager = ModulePackageManager(
            rootfsDir = rootfsDir,
            cacheDir = cacheDir,
            executionBackend = backend,
            downloader = FakeDownloader(
                mapOf(
                    "https://example.org/files_exploits.csv" to csvBytes,
                    "https://example.org/LICENSE.md" to licenseBytes,
                )
            ),
            installedStore = store,
            deviceAbi = "arm64-v8a",
        )

        val record = manager.install(manifest)
        // Since usr/bin/python3 already existed, apk add python3 should not have been invoked.
        assertTrue(backend.executedCommands.isEmpty())

        val scriptFile = File(rootfsDir, "usr/local/bin/pocketsec-searchsploit")
        val csvFile = File(rootfsDir, "usr/local/share/pocketsec/searchsploit/files_exploits.csv")
        val licenseFile = File(rootfsDir, "usr/local/share/pocketsec/searchsploit/LICENSE.md")
        assertTrue(scriptFile.isFile && scriptFile.canExecute())
        assertTrue(csvFile.isFile)
        assertTrue(licenseFile.isFile)

        // Storage accounting counts script + CSV + LICENSE only, never shared python3.
        val expectedModuleBytes = scriptFile.length() + csvFile.length() + licenseFile.length()
        val breakdown = StorageUsageCalculator.calculateBreakdown(
            rootfsDir = rootfsDir,
            logsDir = logsDir,
            installedModules = listOf(record),
            manifestsById = mapOf("searchsploit" to manifest),
        )
        assertEquals(expectedModuleBytes, breakdown.perModuleBytes["searchsploit"])
        assertEquals(expectedModuleBytes, breakdown.installedModulesBytes)
        assertTrue("Shared python3 must stay in alpineRootfsBytes", breakdown.alpineRootfsBytes >= pythonBin.length())
        assertEquals(
            StorageUsageCalculator.calculateSizeBytes(rootfsDir),
            breakdown.alpineRootfsBytes + breakdown.installedModulesBytes + breakdown.wordlistsBytes,
        )

        // Reconcile keeps valid searchsploit, but removes it if dataset CSV disappears.
        assertTrue(manager.reconcileInstalledModules(mapOf("searchsploit" to manifest)).isEmpty())
        assertTrue(manager.isInstalled("searchsploit"))

        assertTrue(csvFile.delete() && licenseFile.delete())
        val removed = manager.reconcileInstalledModules(mapOf("searchsploit" to manifest))
        assertEquals(setOf("searchsploit"), removed)
        assertFalse(manager.isInstalled("searchsploit"))

        // Reinstall and verify uninstall removes runner + dataset while keeping shared python3 intact.
        manager.install(manifest)
        manager.uninstall(manifest)
        assertFalse(scriptFile.exists())
        assertFalse(File(rootfsDir, "usr/local/share/pocketsec/searchsploit").exists())
        assertTrue("Shared python3 must remain intact after uninstalling searchsploit", pythonBin.isFile)
        assertTrue("Uninstalling python_dataset must never run apk del python3", backend.executedCommands.isEmpty())
    }

    @Test
    fun niktoInstallsWithPerlNetSsleayCleansCachesUninstallsSafelyAndReconcilesV020Upgrade() = runTest {
        val rootfsDir = tempFolder.newFolder("rootfs-nikto-ssl")
        val cacheDir = tempFolder.newFolder("cache-nikto-ssl")
        val storeFile = File(tempFolder.root, "installed_nikto_ssl.json")

        File(rootfsDir, ".pocketsec-alpine-version").writeText("3.21.10:arm64-v8a\n")
        val apkCacheDir = File(rootfsDir, "var/cache/apk").apply { mkdirs() }
        File(apkCacheDir, "APKINDEX.tar.gz").writeBytes(ByteArray(256))
        val tmpDir = File(rootfsDir, "tmp").apply { mkdirs() }
        File(tmpDir, "apk-temp").writeBytes(ByteArray(128))
        val perlBin = File(rootfsDir, "usr/bin/perl").apply { parentFile?.mkdirs(); writeBytes(ByteArray(1024)) }
        val exiftoolBin = File(rootfsDir, "usr/bin/exiftool").apply { parentFile?.mkdirs(); writeBytes(ByteArray(512)) }
        val apkDbFile = File(rootfsDir, "lib/apk/db/installed").apply { parentFile?.mkdirs() }

        val niktoManifest = ToolManifest(
            id = "nikto",
            name = "Nikto",
            category = ModuleCategory.WEB,
            binary = "nikto.pl",
            installSource = InstallSource.ALPINE_APK,
            packages = listOf("nikto", "perl-net-ssleay"),
            estimatedSizeMb = 20.0,
            guidePath = "guides/nikto.md",
            legal = TEST_LEGAL,
            parameters = emptyList(),
        )
        val exiftoolManifest = ToolManifest(
            id = "exiftool",
            name = "ExifTool",
            category = ModuleCategory.FORENSICS,
            binary = "exiftool",
            installSource = InstallSource.ALPINE_APK,
            packages = listOf("exiftool"),
            estimatedSizeMb = 5.0,
            guidePath = "guides/exiftool.md",
            legal = TEST_LEGAL,
            parameters = emptyList(),
        )

        val backend = RecordingBackend(onExecute = simulateApkDel(rootfsDir, apkDbFile))
        val store = InstalledModulesStore(storeFile)
        val manager = ModulePackageManager(
            rootfsDir = rootfsDir,
            cacheDir = cacheDir,
            executionBackend = backend,
            downloader = FakeDownloader(emptyMap()),
            installedStore = store,
            deviceAbi = "arm64-v8a",
        )

        // 1. Fresh install runs `apk add --no-cache -- nikto perl-net-ssleay` and cleans caches.
        manager.install(niktoManifest)
        assertEquals(
            listOf("apk", "add", "--no-cache", "--", "nikto", "perl-net-ssleay"),
            backend.executedCommands.last(),
        )
        assertTrue("APK cache dir must be emptied after install", apkCacheDir.listFiles().isNullOrEmpty())
        assertTrue("tmp dir must be emptied after install", tmpDir.listFiles().isNullOrEmpty())

        // 2. v0.2.0 upgrade edge case: apkDb has nikto + exiftool + perl, but NOT perl-net-ssleay.
        apkDbFile.writeText(
            """
            P:perl
            F:usr/bin
            R:perl

            P:exiftool
            D:perl
            F:usr/bin
            R:exiftool

            P:nikto
            D:perl
            F:usr/bin
            R:nikto.pl
            """.trimIndent() + "\n",
            Charsets.UTF_8,
        )
        store.put(InstalledModuleRecord("exiftool", InstallSource.ALPINE_APK, listOf(exiftoolBin.absolutePath), 2L))

        val removedOnUpgrade = manager.reconcileInstalledModules(
            mapOf("nikto" to niktoManifest, "exiftool" to exiftoolManifest)
        )
        assertEquals(setOf("nikto"), removedOnUpgrade)
        assertFalse("Partial v0.2.0 nikto install missing perl-net-ssleay must be flagged for reinstall", manager.isInstalled("nikto"))
        assertTrue("ExifTool must remain installed", manager.isInstalled("exiftool"))

        // 3. Partial v0.2.0 uninstall only removes currently-installed nikto package (never fails on missing perl-net-ssleay).
        manager.uninstall(niktoManifest)
        assertEquals(listOf("apk", "del", "--no-network", "--", "nikto"), backend.executedCommands.last())

        // 4. Once both nikto and perl-net-ssleay exist in apkDb, reconcile keeps nikto and full uninstall removes both without touching perl/exiftool.
        apkDbFile.writeText(
            """
            P:perl
            F:usr/bin
            R:perl

            P:exiftool
            D:perl
            F:usr/bin
            R:exiftool

            P:nikto
            D:perl
            F:usr/bin
            R:nikto.pl

            P:perl-net-ssleay
            D:perl
            F:usr/lib/perl5/vendor_perl/Net
            R:SSLeay.pm
            """.trimIndent() + "\n",
            Charsets.UTF_8,
        )
        manager.install(niktoManifest)
        assertTrue(
            manager.reconcileInstalledModules(mapOf("nikto" to niktoManifest, "exiftool" to exiftoolManifest)).isEmpty()
        )
        assertTrue(manager.isInstalled("nikto"))

        manager.uninstall(niktoManifest, installedManifestsById = mapOf("nikto" to niktoManifest, "exiftool" to exiftoolManifest))
        assertEquals(listOf("apk", "del", "--no-network", "--", "nikto", "perl-net-ssleay"), backend.executedCommands.last())
        assertFalse(manager.isInstalled("nikto"))
        assertTrue("Shared perl must remain untouched", perlBin.isFile)
        assertTrue("ExifTool must remain installed after nikto uninstall", manager.isInstalled("exiftool") && exiftoolBin.isFile)
    }

    @Test
    fun apkFailureFormatsSignalDeathsAndEmptyOutputWithoutTrailingColon() = runTest {
        val rootfsDir = tempFolder.newFolder("rootfs-apk-fail")
        val cacheDir = tempFolder.newFolder("cache-apk-fail")
        val store = InstalledModulesStore(File(tempFolder.root, "installed-apk-fail.json"))
        val nmapManifest = ToolManifest(
            id = "nmap",
            name = "Nmap",
            category = ModuleCategory.NETWORK,
            binary = "nmap",
            installSource = InstallSource.ALPINE_APK,
            packages = listOf("nmap"),
            estimatedSizeMb = 10.0,
            guidePath = "guides/nmap.md",
            legal = TEST_LEGAL,
            parameters = emptyList(),
        )

        fun managerReturning(exitCode: Int, outputLines: List<String>): ModulePackageManager {
            val failingBackend = object : ExecutionBackend {
                override val mode: ExecutionMode = ExecutionMode.PROOT
                override fun isAvailable(): Boolean = true
                override fun buildInvocation(command: List<String>, config: ExecutionConfig): ProcessInvocation =
                    ProcessInvocation(command)

                override fun execute(
                    command: List<String>,
                    config: ExecutionConfig,
                    logStore: RingBufferLogStore?,
                ): Flow<ExecutionEvent> {
                    for (line in outputLines) {
                        logStore?.append(LogLine(1L, StreamType.STDERR, line))
                    }
                    return flowOf(ExecutionEvent.Exited(exitCode))
                }

                override fun cancelAll() = Unit
            }
            return ModulePackageManager(
                rootfsDir = rootfsDir,
                cacheDir = cacheDir,
                executionBackend = failingBackend,
                downloader = FakeDownloader(emptyMap()),
                installedStore = store,
                deviceAbi = "arm64-v8a",
            )
        }

        // 1. Signal exit (139 = SIGSEGV) with empty output: clear signal description, NO trailing ": ".
        val sigsegvError = try {
            managerReturning(139, emptyList()).install(nmapManifest)
            null
        } catch (e: PackageOperationException) {
            e
        }
        assertTrue("Expected PackageOperationException on exit 139", sigsegvError != null)
        assertEquals(
            "Failed to apk install for 'nmap' (exit 139: terminated by signal 11 (SIGSEGV))",
            sigsegvError!!.message,
        )
        assertFalse(sigsegvError.message!!.endsWith(": "))

        // 2. Signal exit (134 = SIGABRT) with output appends detail cleanly.
        val sigabrtError = try {
            managerReturning(134, listOf("fatal allocator check")).install(nmapManifest)
            null
        } catch (e: PackageOperationException) {
            e
        }
        assertTrue("Expected PackageOperationException on exit 134", sigabrtError != null)
        assertEquals(
            "Failed to apk install for 'nmap' (exit 134: terminated by signal 6 (SIGABRT)): fatal allocator check",
            sigabrtError!!.message,
        )

        // 3. Non-signal exit (1) with empty output reports "no output captured", NO trailing ": ".
        val emptyExit1Error = try {
            managerReturning(1, emptyList()).install(nmapManifest)
            null
        } catch (e: PackageOperationException) {
            e
        }
        assertTrue("Expected PackageOperationException on exit 1 (empty)", emptyExit1Error != null)
        assertEquals(
            "Failed to apk install for 'nmap' (exit 1: no output captured)",
            emptyExit1Error!!.message,
        )
        assertFalse(emptyExit1Error.message!!.endsWith(": "))

        // 4. Non-signal exit (1) with non-empty output preserves "(exit 1): <detail>".
        val detailExit1Error = try {
            managerReturning(1, listOf("ERROR: unsatisfiable constraints")).install(nmapManifest)
            null
        } catch (e: PackageOperationException) {
            e
        }
        assertTrue("Expected PackageOperationException on exit 1 (with output)", detailExit1Error != null)
        assertEquals(
            "Failed to apk install for 'nmap' (exit 1): ERROR: unsatisfiable constraints",
            detailExit1Error!!.message,
        )
    }

    @Test
    fun apkUninstallVerifiesRealRemovalAndRejectsGhostUninstalls(): Unit = runTest {
        val rootfsDir = tempFolder.newFolder("rootfs-nmap-uninstall")
        val cacheDir = tempFolder.newFolder("cache-nmap-uninstall")
        val storeFile = File(tempFolder.root, "installed_nmap_uninstall.json")

        val nmapManifest = ToolManifest(
            id = "nmap",
            name = "Nmap",
            category = ModuleCategory.NETWORK,
            binary = "nmap",
            installSource = InstallSource.ALPINE_APK,
            packages = listOf("nmap", "nmap-scripts"),
            estimatedSizeMb = 6.5,
            guidePath = "guides/nmap.md",
            legal = TEST_LEGAL,
            parameters = emptyList(),
        )

        val apkDbFile = File(rootfsDir, "lib/apk/db/installed").apply { parentFile?.mkdirs() }
        val nmapBin = File(rootfsDir, "usr/bin/nmap").apply { parentFile?.mkdirs() }
        val nmapDbContent = """
            P:busybox
            F:bin
            R:busybox

            P:nmap
            F:usr/bin
            R:nmap

            P:nmap-scripts
            F:usr/share/nmap
            R:script.nse
        """.trimIndent() + "\n"

        val store = InstalledModulesStore(storeFile)

        // Case 1: Ghost uninstall where apk del returns 0 YET packages remain in lib/apk/db/installed.
        apkDbFile.writeText(nmapDbContent, Charsets.UTF_8)
        nmapBin.writeBytes(ByteArray(2_048) { 0x7F })
        store.put(InstalledModuleRecord("nmap", InstallSource.ALPINE_APK, listOf(nmapBin.absolutePath), 1L))

        val ghostManager = ModulePackageManager(
            rootfsDir = rootfsDir,
            cacheDir = cacheDir,
            executionBackend = RecordingBackend(), // Returns exit 0 without deleting anything!
            downloader = FakeDownloader(emptyMap()),
            installedStore = store,
            deviceAbi = "arm64-v8a",
        )

        var ghostErr: PackageOperationException? = null
        try {
            ghostManager.uninstall(nmapManifest, installedManifestsById = mapOf("nmap" to nmapManifest))
        } catch (e: PackageOperationException) {
            ghostErr = e
        }
        assertTrue("Ghost uninstall must throw PackageOperationException", ghostErr != null)
        assertTrue(ghostErr!!.message!!.contains("still present in Alpine APK database"))
        assertTrue("Installed store record must be preserved on ghost uninstall", ghostManager.isInstalled("nmap"))

        // Case 2: Ghost binary where apk del removes DB entries and returns 0, YET /usr/bin/nmap survives.
        val dbOnlyBackend = RecordingBackend(
            onExecute = { cmd ->
                if (cmd.take(2) == listOf("apk", "del")) {
                    apkDbFile.writeText("P:busybox\nF:bin\nR:busybox\n", Charsets.UTF_8)
                }
            }
        )
        val ghostBinManager = ModulePackageManager(
            rootfsDir = rootfsDir,
            cacheDir = cacheDir,
            executionBackend = dbOnlyBackend,
            downloader = FakeDownloader(emptyMap()),
            installedStore = store,
            deviceAbi = "arm64-v8a",
        )

        var ghostBinErr: PackageOperationException? = null
        try {
            ghostBinManager.uninstall(nmapManifest, installedManifestsById = mapOf("nmap" to nmapManifest))
        } catch (e: PackageOperationException) {
            ghostBinErr = e
        }
        assertTrue("Surviving binary after apk del must throw PackageOperationException", ghostBinErr != null)
        assertTrue(ghostBinErr!!.message!!.contains("binary 'nmap' still exists"))
        assertTrue("Installed store record must be preserved when binary survives", ghostBinManager.isInstalled("nmap"))

        // Case 3: Genuine uninstall removes DB entries AND /usr/bin/nmap -> succeeds and removes store record.
        apkDbFile.writeText(nmapDbContent, Charsets.UTF_8)
        nmapBin.writeBytes(ByteArray(2_048) { 0x7F })
        val realBackend = RecordingBackend(onExecute = simulateApkDel(rootfsDir, apkDbFile))
        var beforeCallbackModuleId: String? = null
        val realManager = ModulePackageManager(
            rootfsDir = rootfsDir,
            cacheDir = cacheDir,
            executionBackend = realBackend,
            downloader = FakeDownloader(emptyMap()),
            installedStore = store,
            deviceAbi = "arm64-v8a",
            onBeforeUninstall = { beforeCallbackModuleId = it.id },
        )

        realManager.uninstall(nmapManifest, installedManifestsById = mapOf("nmap" to nmapManifest))
        assertEquals("nmap", beforeCallbackModuleId)
        assertEquals(
            listOf("apk", "del", "--no-network", "--", "nmap", "nmap-scripts"),
            realBackend.executedCommands.last(),
        )
        assertFalse(nmapBin.exists())
        assertFalse(realManager.isInstalled("nmap"))
        assertEquals(0L, realManager.calculateModuleDiskUsageBytes("nmap"))
    }

    @Test
    fun apkUninstallProtectsSharedPackagesAcrossAllInstalledModules(): Unit = runTest {
        val rootfsDir = tempFolder.newFolder("rootfs-shared-pkg")
        val cacheDir = tempFolder.newFolder("cache-shared-pkg")
        val storeFile = File(tempFolder.root, "installed_shared_pkg.json")

        val niktoManifest = ToolManifest(
            id = "nikto",
            name = "Nikto",
            category = ModuleCategory.WEB,
            binary = "nikto.pl",
            installSource = InstallSource.ALPINE_APK,
            packages = listOf("nikto", "perl", "perl-net-ssleay"),
            estimatedSizeMb = 20.0,
            guidePath = "guides/nikto.md",
            legal = TEST_LEGAL,
            parameters = emptyList(),
        )
        val exiftoolManifest = ToolManifest(
            id = "exiftool",
            name = "ExifTool",
            category = ModuleCategory.FORENSICS,
            binary = "exiftool",
            installSource = InstallSource.ALPINE_APK,
            packages = listOf("exiftool", "perl"),
            estimatedSizeMb = 5.0,
            guidePath = "guides/exiftool.md",
            legal = TEST_LEGAL,
            parameters = emptyList(),
        )
        val manifestsById = mapOf("nikto" to niktoManifest, "exiftool" to exiftoolManifest)

        assertEquals(
            listOf("nikto", "perl-net-ssleay"),
            ModulePackageManager.computeExclusiveApkPackages(
                manifest = niktoManifest,
                installedModuleIds = setOf("nikto", "exiftool"),
                manifestsById = manifestsById,
            ),
        )

        val apkDbFile = File(rootfsDir, "lib/apk/db/installed").apply {
            parentFile?.mkdirs()
            writeText(
                """
                P:perl
                F:usr/bin
                R:perl

                P:exiftool
                F:usr/bin
                R:exiftool

                P:nikto
                F:usr/bin
                R:nikto.pl

                P:perl-net-ssleay
                F:usr/lib
                R:ssleay.pm
                """.trimIndent() + "\n",
                Charsets.UTF_8,
            )
        }
        val perlBin = File(rootfsDir, "usr/bin/perl").apply { parentFile?.mkdirs(); writeBytes(ByteArray(512)) }
        val niktoBin = File(rootfsDir, "usr/bin/nikto.pl").apply { parentFile?.mkdirs(); writeBytes(ByteArray(512)) }

        val store = InstalledModulesStore(storeFile).apply {
            put(InstalledModuleRecord("nikto", InstallSource.ALPINE_APK, listOf(niktoBin.absolutePath), 1L))
            put(InstalledModuleRecord("exiftool", InstallSource.ALPINE_APK, emptyList(), 2L))
        }
        val backend = RecordingBackend(onExecute = simulateApkDel(rootfsDir, apkDbFile))
        val manager = ModulePackageManager(
            rootfsDir = rootfsDir,
            cacheDir = cacheDir,
            executionBackend = backend,
            downloader = FakeDownloader(emptyMap()),
            installedStore = store,
            deviceAbi = "arm64-v8a",
        )

        manager.uninstall(niktoManifest, installedManifestsById = manifestsById)
        assertEquals(
            listOf("apk", "del", "--no-network", "--", "nikto", "perl-net-ssleay"),
            backend.executedCommands.last(),
        )
        assertFalse("Shared 'perl' must never be passed to apk del", "perl" in backend.executedCommands.last())
        assertTrue("Shared perl binary must remain intact", perlBin.isFile)
        assertFalse(niktoBin.exists())
        assertFalse(manager.isInstalled("nikto"))
        assertTrue(manager.isInstalled("exiftool"))
    }

    @Test
    fun apkUninstallFailurePreservesRecordAndPartialStateCleansStrayUnownedBinary(): Unit = runTest {
        val rootfsDir = tempFolder.newFolder("rootfs-partial-uninstall")
        val cacheDir = tempFolder.newFolder("cache-partial-uninstall")
        val storeFile = File(tempFolder.root, "installed_partial_uninstall.json")

        val nmapManifest = ToolManifest(
            id = "nmap",
            name = "Nmap",
            category = ModuleCategory.NETWORK,
            binary = "nmap",
            installSource = InstallSource.ALPINE_APK,
            packages = listOf("nmap"),
            estimatedSizeMb = 6.5,
            guidePath = "guides/nmap.md",
            legal = TEST_LEGAL,
            parameters = emptyList(),
        )

        val apkDbFile = File(rootfsDir, "lib/apk/db/installed").apply {
            parentFile?.mkdirs()
            writeText("P:nmap\nF:usr/bin\nR:nmap\n", Charsets.UTF_8)
        }
        val busyboxBin = File(rootfsDir, "bin/busybox").apply { parentFile?.mkdirs(); writeBytes(ByteArray(1_024)) }
        val nmapBin = File(rootfsDir, "usr/bin/nmap").apply { parentFile?.mkdirs(); writeBytes(ByteArray(2_048)) }

        val store = InstalledModulesStore(storeFile).apply {
            put(InstalledModuleRecord("nmap", InstallSource.ALPINE_APK, listOf(nmapBin.absolutePath), 1L))
        }

        // 1. Non-zero exit (139 = SIGSEGV) throws diagnostic PackageOperationException and keeps store record.
        val failingBackend = object : ExecutionBackend {
            override val mode: ExecutionMode = ExecutionMode.PROOT
            override fun isAvailable(): Boolean = true
            override fun buildInvocation(command: List<String>, config: ExecutionConfig): ProcessInvocation =
                ProcessInvocation(command)
            override fun execute(
                command: List<String>,
                config: ExecutionConfig,
                logStore: RingBufferLogStore?,
            ): Flow<ExecutionEvent> = flowOf(ExecutionEvent.Exited(139))
            override fun cancelAll() = Unit
        }
        val failingManager = ModulePackageManager(
            rootfsDir = rootfsDir,
            cacheDir = cacheDir,
            executionBackend = failingBackend,
            downloader = FakeDownloader(emptyMap()),
            installedStore = store,
            deviceAbi = "arm64-v8a",
        )

        var err: PackageOperationException? = null
        try {
            failingManager.uninstall(nmapManifest)
        } catch (e: PackageOperationException) {
            err = e
        }
        assertTrue(err != null && err.message!!.contains("SIGSEGV"))
        assertTrue("Failed apk del must preserve installed record", failingManager.isInstalled("nmap"))

        // 2. Partial/idempotent state: apkDb no longer lists nmap, yet unowned stray /usr/bin/nmap exists.
        apkDbFile.writeText("P:busybox\nF:bin\nR:busybox\n", Charsets.UTF_8)
        val backend = RecordingBackend()
        val idempotentManager = ModulePackageManager(
            rootfsDir = rootfsDir,
            cacheDir = cacheDir,
            executionBackend = backend,
            downloader = FakeDownloader(emptyMap()),
            installedStore = store,
            deviceAbi = "arm64-v8a",
        )

        idempotentManager.uninstall(nmapManifest, installedManifestsById = mapOf("nmap" to nmapManifest))
        assertTrue("No apk del needed when package already absent from apkDb", backend.executedCommands.isEmpty())
        assertFalse("Unowned stray /usr/bin/nmap must be deleted", nmapBin.exists())
        assertTrue("BusyBox must never be touched", busyboxBin.isFile)
        assertFalse("Stale store record must be removed after cleanup", idempotentManager.isInstalled("nmap"))
    }

    @Test
    fun staticBinaryAndPythonDatasetUninstallPreserveSharedBinaryInRecordedPaths(): Unit = runTest {
        val rootfsDir = tempFolder.newFolder("rootfs-shared-bin")
        val cacheDir = tempFolder.newFolder("cache-shared-bin")
        val storeFile = File(tempFolder.root, "installed_shared_bin.json")

        // 1. Two STATIC_BINARY modules declaring the same usr/local/bin/shared-tool binary.
        val sharedBin = File(rootfsDir, "usr/local/bin/shared-tool").apply {
            parentFile?.mkdirs()
            writeBytes("#!/bin/sh\necho shared\n".toByteArray(Charsets.UTF_8))
        }
        val modALicense = File(rootfsDir, "usr/local/share/pocketsec/licenses/mod-a/LICENSE").apply {
            parentFile?.mkdirs()
            writeText("MIT", Charsets.UTF_8)
        }
        val modBLicense = File(rootfsDir, "usr/local/share/pocketsec/licenses/mod-b/LICENSE").apply {
            parentFile?.mkdirs()
            writeText("MIT", Charsets.UTF_8)
        }

        val modA = ToolManifest(
            id = "mod-a",
            name = "Mod A",
            category = ModuleCategory.WEB,
            binary = "shared-tool",
            installSource = InstallSource.STATIC_BINARY,
            estimatedSizeMb = 1.0,
            guidePath = "guides/mod-a.md",
            legal = TEST_LEGAL,
            parameters = emptyList(),
        )
        val modB = modA.copy(id = "mod-b", name = "Mod B", guidePath = "guides/mod-b.md")

        val store = InstalledModulesStore(storeFile).apply {
            put(
                InstalledModuleRecord(
                    moduleId = "mod-a",
                    installSource = InstallSource.STATIC_BINARY,
                    installedPaths = listOf(sharedBin.absolutePath, modALicense.absolutePath),
                    installedAtEpochMs = 1L,
                )
            )
            put(
                InstalledModuleRecord(
                    moduleId = "mod-b",
                    installSource = InstallSource.STATIC_BINARY,
                    installedPaths = listOf(sharedBin.absolutePath, modBLicense.absolutePath),
                    installedAtEpochMs = 2L,
                )
            )
        }

        val manager = ModulePackageManager(
            rootfsDir = rootfsDir,
            cacheDir = cacheDir,
            executionBackend = RecordingBackend(),
            downloader = FakeDownloader(emptyMap()),
            installedStore = store,
            deviceAbi = "arm64-v8a",
        )

        manager.uninstall(modA, installedManifestsById = mapOf("mod-a" to modA, "mod-b" to modB))
        assertTrue("Shared static binary must remain intact when mod-b is still installed", sharedBin.isFile)
        assertFalse("mod-a license dir must be removed", modALicense.parentFile!!.exists())
        assertTrue("mod-b license must remain intact", modBLicense.isFile)
        assertFalse(manager.isInstalled("mod-a"))
        assertTrue(manager.isInstalled("mod-b"))

        // 2. Two PYTHON_DATASET modules declaring the same usr/local/bin/shared-runner script.
        val sharedRunner = File(rootfsDir, "usr/local/bin/shared-runner").apply {
            writeText("#!/usr/bin/python3\n", Charsets.UTF_8)
        }
        val dsAData = File(rootfsDir, "usr/local/share/pocketsec/ds-a/index.csv").apply {
            parentFile?.mkdirs()
            writeText("id\n1\n", Charsets.UTF_8)
        }
        val dsBData = File(rootfsDir, "usr/local/share/pocketsec/ds-b/index.csv").apply {
            parentFile?.mkdirs()
            writeText("id\n2\n", Charsets.UTF_8)
        }

        val dsA = ToolManifest(
            id = "ds-a",
            name = "Dataset A",
            category = ModuleCategory.WEB,
            binary = "shared-runner",
            installSource = InstallSource.PYTHON_DATASET,
            estimatedSizeMb = 1.0,
            guidePath = "guides/ds-a.md",
            legal = TEST_LEGAL,
            parameters = emptyList(),
        )
        val dsB = dsA.copy(id = "ds-b", name = "Dataset B", guidePath = "guides/ds-b.md")

        store.put(
            InstalledModuleRecord(
                moduleId = "ds-a",
                installSource = InstallSource.PYTHON_DATASET,
                installedPaths = listOf(sharedRunner.absolutePath, dsAData.absolutePath),
                installedAtEpochMs = 3L,
            )
        )
        store.put(
            InstalledModuleRecord(
                moduleId = "ds-b",
                installSource = InstallSource.PYTHON_DATASET,
                installedPaths = listOf(sharedRunner.absolutePath, dsBData.absolutePath),
                installedAtEpochMs = 4L,
            )
        )

        manager.uninstall(dsA, installedManifestsById = mapOf("ds-a" to dsA, "ds-b" to dsB))
        assertTrue("Shared dataset runner must remain intact when ds-b is still installed", sharedRunner.isFile)
        assertFalse("ds-a data dir must be removed", dsAData.parentFile!!.exists())
        assertTrue("ds-b data must remain intact", dsBData.isFile)
        assertFalse(manager.isInstalled("ds-a"))
        assertTrue(manager.isInstalled("ds-b"))
    }

    @Test
    fun staticBinaryWithPython3RuntimeInstallsRawLicenseAndProtectsSharedPythonOnUninstall(): Unit = runTest {
        val rootfsDir = tempFolder.newFolder("rootfs-penelope")
        val cacheDir = tempFolder.newFolder("cache-penelope")
        val storeFile = File(tempFolder.root, "installed_penelope.json")

        val apkDbFile = File(rootfsDir, "lib/apk/db/installed").apply {
            parentFile?.mkdirs()
            writeText("P:busybox\nF:bin\nR:busybox\n", Charsets.UTF_8)
        }
        val pythonBin = File(rootfsDir, "usr/bin/python3")

        val penelopeScriptBytes = "#!/usr/bin/env python3\nprint('penelope')\n".toByteArray(Charsets.UTF_8)
        val penelopeLicenseBytes = "GNU GENERAL PUBLIC LICENSE Version 3\n".toByteArray(Charsets.UTF_8)
        val scriptSha = Sha256Verifier.computeSha256(ByteArrayInputStream(penelopeScriptBytes))
        val licenseSha = Sha256Verifier.computeSha256(ByteArrayInputStream(penelopeLicenseBytes))

        val penelopeManifest = ToolManifest(
            id = "penelope",
            name = "Penelope",
            category = ModuleCategory.NETWORK,
            binary = "penelope",
            installSource = InstallSource.STATIC_BINARY,
            packages = listOf("python3"),
            artifacts = ModuleArtifacts(
                noarch = ArtifactSpec(
                    url = "https://example.org/penelope.py",
                    sha256 = scriptSha,
                    archiveFormat = ArchiveFormat.RAW,
                ),
                license = ArtifactSpec(
                    url = "https://example.org/LICENSE",
                    sha256 = licenseSha,
                    archiveFormat = ArchiveFormat.RAW,
                    entryPath = "LICENSE",
                ),
            ),
            estimatedSizeMb = 1.0,
            guidePath = "guides/penelope.md",
            legal = TEST_LEGAL,
            parameters = emptyList(),
        )
        val sqlmapManifest = ToolManifest(
            id = "sqlmap",
            name = "sqlmap",
            category = ModuleCategory.WEB,
            binary = "sqlmap",
            installSource = InstallSource.PYTHON_PIP,
            packages = listOf("sqlmap"),
            estimatedSizeMb = 10.0,
            guidePath = "guides/sqlmap.md",
            legal = TEST_LEGAL,
            parameters = emptyList(),
        )

        val backend = RecordingBackend { cmd ->
            if (cmd.size >= 4 && cmd[0] == "apk" && cmd[1] == "add" && "python3" in cmd) {
                pythonBin.parentFile?.mkdirs()
                pythonBin.writeBytes(ByteArray(64) { 1 })
                apkDbFile.appendText("\nP:python3\nF:usr/bin\nR:python3\n", Charsets.UTF_8)
            } else {
                simulateApkDel(rootfsDir, apkDbFile)(cmd)
            }
        }
        val downloader = FakeDownloader(
            mapOf(
                "https://example.org/penelope.py" to penelopeScriptBytes,
                "https://example.org/LICENSE" to penelopeLicenseBytes,
            )
        )
        val store = InstalledModulesStore(storeFile)
        val manager = ModulePackageManager(
            rootfsDir = rootfsDir,
            cacheDir = cacheDir,
            executionBackend = backend,
            downloader = downloader,
            installedStore = store,
            deviceAbi = "arm64-v8a",
        )

        // 1. Install installs python3 (since missing), copies /usr/local/bin/penelope + raw LICENSE.
        manager.install(penelopeManifest)
        assertTrue(File(rootfsDir, "usr/local/bin/penelope").isFile)
        assertTrue(File(rootfsDir, "usr/local/bin/penelope").canExecute())
        assertTrue(File(rootfsDir, "usr/local/share/pocketsec/licenses/penelope/LICENSE").isFile)
        assertTrue(pythonBin.isFile)
        assertTrue(backend.executedCommands.any { it == listOf("apk", "add", "--no-cache", "--", "python3") })

        // 2. While sqlmap (PYTHON_PIP) is also installed, uninstalling penelope MUST NOT remove python3!
        store.put(
            InstalledModuleRecord(
                moduleId = "sqlmap",
                installSource = InstallSource.PYTHON_PIP,
                installedPaths = emptyList(),
                installedAtEpochMs = 2L,
            )
        )
        backend.executedCommands.clear()
        manager.uninstall(
            manifest = penelopeManifest,
            installedManifestsById = mapOf("penelope" to penelopeManifest, "sqlmap" to sqlmapManifest),
        )
        assertFalse(File(rootfsDir, "usr/local/bin/penelope").exists())
        assertFalse(File(rootfsDir, "usr/local/share/pocketsec/licenses/penelope").exists())
        assertTrue("python3 must NOT be removed while sqlmap is installed", pythonBin.isFile)
        assertTrue("apk del must not run when python3 is shared with sqlmap", backend.executedCommands.isEmpty())

        // 3. PYTHON_DATASET module without explicit packages still protects shared python3.
        val datasetNoPkgManifest = ToolManifest(
            id = "searchsploit-like",
            name = "Dataset",
            category = ModuleCategory.WEB,
            binary = "ds-tool",
            installSource = InstallSource.PYTHON_DATASET,
            packages = emptyList(),
            estimatedSizeMb = 2.0,
            guidePath = "guides/ds.md",
            legal = TEST_LEGAL,
            parameters = emptyList(),
        )
        assertTrue(
            "PYTHON_DATASET must implicitly protect python3 even with empty packages list",
            ModulePackageManager.computeExclusiveApkPackages(
                manifest = penelopeManifest,
                installedModuleIds = setOf("penelope", "searchsploit-like"),
                manifestsById = mapOf("penelope" to penelopeManifest, "searchsploit-like" to datasetNoPkgManifest),
            ).isEmpty(),
        )

        // 4. Reinstall when python3 is already present skips apk add; if apk del fails during uninstall,
        // /usr/local/bin/penelope, license, and persisted record MUST all remain intact!
        store.remove("sqlmap")
        backend.executedCommands.clear()
        manager.install(penelopeManifest)
        assertTrue("apk add must be skipped when python3 is already installed", backend.executedCommands.isEmpty())

        val failingBackend = object : ExecutionBackend {
            override val mode: ExecutionMode = ExecutionMode.PROOT
            override fun isAvailable(): Boolean = true
            override fun buildInvocation(command: List<String>, config: ExecutionConfig): ProcessInvocation =
                ProcessInvocation(command)
            override fun execute(command: List<String>, config: ExecutionConfig, logStore: RingBufferLogStore?): Flow<ExecutionEvent> =
                flowOf(ExecutionEvent.Exited(1))
            override fun cancelAll() = Unit
        }
        val failingManager = ModulePackageManager(
            rootfsDir = rootfsDir,
            cacheDir = cacheDir,
            executionBackend = failingBackend,
            downloader = downloader,
            installedStore = store,
            deviceAbi = "arm64-v8a",
        )
        var uninstallFailure: PackageOperationException? = null
        try {
            failingManager.uninstall(
                manifest = penelopeManifest,
                installedManifestsById = mapOf("penelope" to penelopeManifest),
            )
        } catch (e: PackageOperationException) {
            uninstallFailure = e
        }
        assertTrue("Expected PackageOperationException when apk del fails", uninstallFailure != null)
        assertTrue("Binary must remain intact when apk del fails", File(rootfsDir, "usr/local/bin/penelope").isFile)
        assertTrue("License must remain intact when apk del fails", File(rootfsDir, "usr/local/share/pocketsec/licenses/penelope/LICENSE").isFile)
        assertTrue("Persisted install record must remain intact when apk del fails", store.isInstalled("penelope"))

        // 5. Successful exclusive uninstall removes python3 and binary cleanly.
        manager.uninstall(
            manifest = penelopeManifest,
            installedManifestsById = mapOf("penelope" to penelopeManifest),
        )
        assertTrue(backend.executedCommands.any { it == listOf("apk", "del", "--no-network", "--", "python3") })
        assertFalse("Exclusive python3 should be removed on uninstall", pythonBin.exists())
        assertFalse(File(rootfsDir, "usr/local/bin/penelope").exists())
        assertFalse(store.isInstalled("penelope"))
    }

    @Test
    fun resourcePackWithAllowedTargetDirUnwrapsTopLevelDirPreservesYamlAndMaintainsStoragePartition(): Unit = runTest {
        val rootfsDir = tempFolder.newFolder("rootfs-nuclei-tpl")
        val logsDir = tempFolder.newFolder("logs-nuclei-tpl")
        val cacheDir = tempFolder.newFolder("cache-nuclei-tpl")
        val storeFile = File(tempFolder.root, "installed_nuclei_tpl.json")

        // Seed Alpine base file so rootfs partition math is non-trivial.
        File(rootfsDir, AlpineBootstrapManager.VERSION_MARKER_FILE).writeText("3.21\n")
        File(rootfsDir, "bin/busybox").apply {
            parentFile?.mkdirs()
            writeBytes(ByteArray(2_048) { 2 })
        }

        val tarBytes = buildMultiEntryTarGz(
            mapOf(
                "nuclei-templates-10.5.5/http/cves/2024/CVE-2024-0001.yaml" to "id: CVE-2024-0001\n".toByteArray(),
                "nuclei-templates-10.5.5/LICENSE.md" to "MIT License\n".toByteArray(),
            )
        )
        val tarSha = Sha256Verifier.computeSha256(ByteArrayInputStream(tarBytes))

        val templatesManifest = ToolManifest(
            id = "nuclei-templates",
            name = "Nuclei Templates",
            moduleType = ModuleType.RESOURCE,
            category = ModuleCategory.WEB,
            installSource = InstallSource.WORDLIST_PACK,
            resourceTargetDir = "usr/share/nuclei-templates",
            artifacts = ModuleArtifacts(
                noarch = ArtifactSpec(
                    url = "https://example.org/v10.5.5.tar.gz",
                    sha256 = tarSha,
                    archiveFormat = ArchiveFormat.TAR_GZ,
                )
            ),
            estimatedSizeMb = 80.0,
            guidePath = "guides/nuclei-templates.md",
            legal = TEST_LEGAL,
            parameters = emptyList(),
        )

        val store = InstalledModulesStore(storeFile)
        val manager = ModulePackageManager(
            rootfsDir = rootfsDir,
            cacheDir = cacheDir,
            executionBackend = RecordingBackend(),
            downloader = FakeDownloader(mapOf("https://example.org/v10.5.5.tar.gz" to tarBytes)),
            installedStore = store,
            deviceAbi = "arm64-v8a",
        )

        val record = manager.install(templatesManifest)
        val unwrappedYaml = File(rootfsDir, "usr/share/nuclei-templates/http/cves/2024/CVE-2024-0001.yaml")
        val unwrappedLicense = File(rootfsDir, "usr/share/nuclei-templates/LICENSE.md")
        assertTrue("Top-level wrapper dir must be unwrapped into usr/share/nuclei-templates", unwrappedYaml.isFile)
        assertTrue("LICENSE.md must be preserved", unwrappedLicense.isFile)
        assertTrue("Reconcile must recognize usr/share/nuclei-templates", manager.reconcileInstalledModules(mapOf("nuclei-templates" to templatesManifest)).isEmpty())

        // Verify StorageUsageCalculator partition invariant with zero double-counting.
        val breakdown = StorageUsageCalculator.calculateBreakdown(
            rootfsDir = rootfsDir,
            logsDir = logsDir,
            installedModules = listOf(record),
            manifestsById = mapOf("nuclei-templates" to templatesManifest),
        )
        val expectedTemplateBytes = unwrappedYaml.length() + unwrappedLicense.length()
        assertEquals(expectedTemplateBytes, breakdown.perModuleBytes["nuclei-templates"])
        assertEquals(expectedTemplateBytes, breakdown.installedModulesBytes)
        assertEquals(0L, breakdown.wordlistsBytes)
        assertEquals(
            StorageUsageCalculator.calculateSizeBytes(rootfsDir),
            breakdown.alpineRootfsBytes + breakdown.installedModulesBytes + breakdown.wordlistsBytes,
        )

        // Uninstall removes usr/share/nuclei-templates completely.
        manager.uninstall(templatesManifest, installedManifestsById = mapOf("nuclei-templates" to templatesManifest))
        assertFalse(File(rootfsDir, "usr/share/nuclei-templates").exists())
        assertFalse(manager.isInstalled("nuclei-templates"))

        // Disallowed resource_target_dir must be rejected by ToolManifest.init.
        assertThrows(IllegalArgumentException::class.java) {
            templatesManifest.copy(resourceTargetDir = "etc/evil")
        }
    }

    private fun simulateApkDel(rootfsDir: File, apkDbFile: File): (List<String>) -> Unit = { cmd ->
        if (cmd.size >= 4 && cmd[0] == "apk" && cmd[1] == "del") {
            val sepIdx = cmd.indexOf("--")
            val toRemove = if (sepIdx >= 0) cmd.drop(sepIdx + 1).toSet() else emptySet()
            if (apkDbFile.isFile && toRemove.isNotEmpty()) {
                val parsed = StorageUsageCalculator.parseApkInstalledDb(rootfsDir)
                for (pkg in toRemove) {
                    val entry = parsed[pkg] ?: continue
                    for (relPath in entry.filePaths) {
                        val file = File(rootfsDir, relPath)
                        if (file.isFile) {
                            file.delete()
                        }
                    }
                }
                val rawStanzas = apkDbFile.readText(Charsets.UTF_8).split("\n\n")
                val kept = rawStanzas.filter { stanza ->
                    val pkgLine = stanza.lineSequence().firstOrNull { it.startsWith("P:") }
                    val pkgName = pkgLine?.removePrefix("P:")?.trim()
                    pkgName == null || pkgName !in toRemove
                }
                apkDbFile.writeText(kept.joinToString("\n\n").trimEnd() + "\n", Charsets.UTF_8)
            }
        }
    }

    private fun buildZipArchive(entries: Map<String, ByteArray>): ByteArray {
        val out = ByteArrayOutputStream()
        ZipOutputStream(out).use { zip ->
            for ((name, bytes) in entries) {
                zip.putNextEntry(ZipEntry(name))
                zip.write(bytes)
                zip.closeEntry()
            }
        }
        return out.toByteArray()
    }

    private class RecordingBackend(
        private val onExecute: ((List<String>) -> Unit)? = null,
    ) : ExecutionBackend {
        val executedCommands = mutableListOf<List<String>>()
        override val mode: ExecutionMode = ExecutionMode.PROOT
        override fun isAvailable(): Boolean = true
        override fun buildInvocation(command: List<String>, config: ExecutionConfig): ProcessInvocation {
            return ProcessInvocation(command)
        }

        override fun execute(
            command: List<String>,
            config: ExecutionConfig,
            logStore: RingBufferLogStore?,
        ): Flow<ExecutionEvent> {
            executedCommands.add(command)
            onExecute?.invoke(command)
            return flowOf(ExecutionEvent.Exited(0))
        }

        override fun cancelAll() = Unit
    }

    private class FakeDownloader(
        private val payloads: Map<String, ByteArray>,
    ) : HttpsDownloader {
        override suspend fun downloadVerified(
            url: String,
            destinationFile: File,
            expectedSha256: String,
            maxBytes: Long,
            onProgress: (DownloadProgress) -> Unit,
        ): File {
            val data = payloads[url] ?: error("Unexpected download URL: $url")
            destinationFile.parentFile?.mkdirs()
            destinationFile.writeBytes(data)
            Sha256Verifier.verifyOrThrow(destinationFile, expectedSha256, deleteOnFailure = true)
            return destinationFile
        }
    }

    private fun buildMultiEntryTarGz(entries: Map<String, ByteArray>): ByteArray {
        val out = ByteArrayOutputStream()
        GZIPOutputStream(out).use { gzip ->
            TarArchiveOutputStream(gzip).use { tar ->
                tar.setLongFileMode(TarArchiveOutputStream.LONGFILE_POSIX)
                for ((entryPath, content) in entries) {
                    val entry = TarArchiveEntry(entryPath, TarConstants.LF_NORMAL)
                    entry.size = content.size.toLong()
                    entry.mode = 0b110_100_100
                    tar.putArchiveEntry(entry)
                    tar.write(content)
                    tar.closeArchiveEntry()
                }
                tar.finish()
            }
        }
        return out.toByteArray()
    }

    private companion object {
        val TEST_LEGAL = ModuleLegal(
            licenseSpdx = "MIT",
            upstreamUrl = "https://example.org/upstream",
            licenseUrl = "https://example.org/license",
            distribution = LegalDistribution.RUNTIME_DOWNLOAD,
        )
    }
}

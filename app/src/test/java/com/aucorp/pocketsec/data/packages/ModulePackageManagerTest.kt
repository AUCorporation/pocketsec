package com.aucorp.pocketsec.data.packages

import com.aucorp.pocketsec.core.ExecutionConfig
import com.aucorp.pocketsec.core.ExecutionMode
import com.aucorp.pocketsec.core.bootstrap.DownloadProgress
import com.aucorp.pocketsec.core.bootstrap.HttpsDownloader
import com.aucorp.pocketsec.core.bootstrap.Sha256Verifier
import com.aucorp.pocketsec.core.execution.ExecutionBackend
import com.aucorp.pocketsec.core.execution.ExecutionEvent
import com.aucorp.pocketsec.core.execution.ProcessInvocation
import com.aucorp.pocketsec.core.execution.ProotExecutionBackend
import com.aucorp.pocketsec.core.execution.RingBufferLogStore
import com.aucorp.pocketsec.core.execution.RootChrootExecutionBackend
import com.aucorp.pocketsec.domain.ModuleCategory
import com.aucorp.pocketsec.domain.model.ArchiveFormat
import com.aucorp.pocketsec.domain.model.ArtifactSpec
import com.aucorp.pocketsec.domain.model.InstallSource
import com.aucorp.pocketsec.domain.model.LegalDistribution
import com.aucorp.pocketsec.domain.model.ModuleArtifacts
import com.aucorp.pocketsec.domain.model.ModuleLegal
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
            listOf("apk", "del", "--", "nmap"),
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
        val archiveBytes = buildWordlistTarGz("common.txt", wordlistBytes)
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
            category = ModuleCategory.WORDLIST,
            binary = "true",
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
        val extracted = File(rootfsDir, "usr/share/wordlists/ctf-mini-wordlists/common.txt")
        assertTrue(extracted.isFile)
        assertEquals(wordlistBytes.size.toLong(), manager.calculateModuleDiskUsageBytes("ctf-mini-wordlists"))

        manager.uninstall(manifest)
        assertFalse(File(rootfsDir, "usr/share/wordlists/ctf-mini-wordlists").exists())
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

    private class RecordingBackend : ExecutionBackend {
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

    private fun buildWordlistTarGz(fileName: String, content: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        GZIPOutputStream(out).use { gzip ->
            TarArchiveOutputStream(gzip).use { tar ->
                val entry = TarArchiveEntry(fileName, TarConstants.LF_NORMAL)
                entry.size = content.size.toLong()
                entry.mode = 0b110_100_100
                tar.putArchiveEntry(entry)
                tar.write(content)
                tar.closeArchiveEntry()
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

package com.aucorp.pocketsec.data.packages

import com.aucorp.pocketsec.core.ExecutionConfig
import com.aucorp.pocketsec.core.ExecutionMode
import com.aucorp.pocketsec.core.bootstrap.AlpineBootstrapManager
import com.aucorp.pocketsec.core.bootstrap.AlpineReleaseSpec
import com.aucorp.pocketsec.core.bootstrap.BootstrapState
import com.aucorp.pocketsec.core.bootstrap.DownloadProgress
import com.aucorp.pocketsec.core.bootstrap.HttpsDownloader
import com.aucorp.pocketsec.core.bootstrap.Sha256Verifier
import com.aucorp.pocketsec.core.execution.ExecutionBackend
import com.aucorp.pocketsec.core.execution.ExecutionEvent
import com.aucorp.pocketsec.core.execution.ProcessInvocation
import com.aucorp.pocketsec.core.execution.RingBufferLogStore
import com.aucorp.pocketsec.domain.ModuleCategory
import com.aucorp.pocketsec.domain.model.InstallSource
import com.aucorp.pocketsec.domain.model.LegalDistribution
import com.aucorp.pocketsec.domain.model.ModuleLegal
import com.aucorp.pocketsec.domain.model.ToolManifest
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.runTest
import org.apache.commons.compress.archivers.tar.TarArchiveEntry
import org.apache.commons.compress.archivers.tar.TarArchiveOutputStream
import org.apache.commons.compress.archivers.tar.TarConstants
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.util.zip.GZIPOutputStream

class AlpineRuntimeCoordinatorTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    @Test
    fun reinstallWithAutoReinstallFalseClearsGhostModulesAndPreservesWordlistsAndLogs() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val filesDir = tempFolder.newFolder("files-coord-1")
        val cacheDir = tempFolder.newFolder("cache-coord-1")
        val logsDir = File(filesDir, "logs").apply { mkdirs() }
        val savedLog = File(logsDir, "scan.txt").apply { writeText("saved output\n") }

        val tarGzBytes = createMinimalAlpineTarGz()
        val spec = createSpec(tarGzBytes)
        val downloader = createDownloader(tarGzBytes)

        val bootstrapManager = AlpineBootstrapManager(
            filesDir = filesDir,
            downloader = downloader,
            dispatcher = dispatcher,
        )
        assertTrue(bootstrapManager.bootstrap(spec).toList().last() is BootstrapState.Ready)

        // Populate user wordlist and persisted module record before reinstall.
        val userWordlist = File(bootstrapManager.rootfsDir, "work/wordlists/user/custom.txt").apply {
            parentFile?.mkdirs()
            writeText("alpha\nbeta\n")
        }
        val store = InstalledModulesStore(File(filesDir, InstalledModulesStore.DEFAULT_FILE_NAME))
        store.put(InstalledModuleRecord("nmap", InstallSource.ALPINE_APK, emptyList(), 1L))
        assertTrue(store.isInstalled("nmap"))

        val packageManager = ModulePackageManager(
            rootfsDir = bootstrapManager.rootfsDir,
            cacheDir = cacheDir,
            executionBackend = ScriptedBackend(failingPackages = emptySet()),
            downloader = downloader,
            installedStore = store,
            deviceAbi = "arm64-v8a",
        )

        var terminalStoppedCount = 0
        var stateChangedCount = 0
        val progressHistory = mutableListOf<RuntimeMaintenanceProgress>()
        val bootstrapHistory = mutableListOf<BootstrapState>()

        val coordinator = AlpineRuntimeCoordinator(
            alpineBootstrapManager = bootstrapManager,
            modulePackageManager = packageManager,
            installedModulesStore = store,
            manifestLoader = { null },
            onStopTerminal = { terminalStoppedCount += 1 },
            onStateChanged = { stateChangedCount += 1 },
        )

        val outcome = coordinator.runBootstrapOrReinstallForSpec(
            spec = spec,
            forceReinstall = true,
            reinstallInstalledModules = false,
            onBootstrapState = { bootstrapHistory.add(it) },
            onMaintenanceProgress = { progressHistory.add(it) },
        )

        assertTrue(outcome.bootstrapSucceeded)
        assertEquals(0, outcome.attemptedModuleCount)
        assertTrue(outcome.succeededModuleIds.isEmpty())
        assertTrue(outcome.failedModules.isEmpty())
        assertEquals(1, terminalStoppedCount)
        assertTrue(stateChangedCount >= 1)
        assertTrue("Ghost module store must be empty after reinstall", store.getAll().isEmpty())
        assertEquals(RuntimeMaintenanceProgress.ReinstallingRuntime, progressHistory.first())
        assertEquals(RuntimeMaintenanceProgress.Idle, progressHistory.last())
        assertTrue(bootstrapHistory.last() is BootstrapState.Ready)
        assertTrue("User wordlist must survive reinstall", userWordlist.isFile)
        assertEquals("alpha\nbeta\n", userWordlist.readText(Charsets.UTF_8))
        assertTrue("Saved logs must remain intact", savedLog.isFile)
    }

    @Test
    fun reinstallWithAutoReinstallTrueReinstallsSequentiallyAndHandlesPartialFailureCleanly() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val filesDir = tempFolder.newFolder("files-coord-2")
        val cacheDir = tempFolder.newFolder("cache-coord-2")
        val logsDir = File(filesDir, "logs").apply { mkdirs() }
        val savedLog = File(logsDir, "history.txt").apply { writeText("preserved log\n") }

        val tarGzBytes = createMinimalAlpineTarGz()
        val spec = createSpec(tarGzBytes)
        val downloader = createDownloader(tarGzBytes)

        val bootstrapManager = AlpineBootstrapManager(
            filesDir = filesDir,
            downloader = downloader,
            dispatcher = dispatcher,
        )
        assertTrue(bootstrapManager.bootstrap(spec).toList().last() is BootstrapState.Ready)

        val userWordlist = File(bootstrapManager.rootfsDir, "work/wordlists/user/my-list.txt").apply {
            parentFile?.mkdirs()
            writeText("secret1\nsecret2\n")
        }

        val nmapManifest = ToolManifest(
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
        val brokenManifest = ToolManifest(
            id = "broken-tool",
            name = "Broken Tool",
            category = ModuleCategory.WEB,
            binary = "broken",
            installSource = InstallSource.ALPINE_APK,
            packages = listOf("broken-pkg"),
            estimatedSizeMb = 2.0,
            guidePath = "guides/broken.md",
            legal = TEST_LEGAL,
            parameters = emptyList(),
        )
        val manifests = mapOf(
            nmapManifest.id to nmapManifest,
            brokenManifest.id to brokenManifest,
        )

        val store = InstalledModulesStore(File(filesDir, InstalledModulesStore.DEFAULT_FILE_NAME))
        store.put(InstalledModuleRecord("nmap", InstallSource.ALPINE_APK, emptyList(), 1L))
        store.put(InstalledModuleRecord("broken-tool", InstallSource.ALPINE_APK, emptyList(), 2L))

        val packageManager = ModulePackageManager(
            rootfsDir = bootstrapManager.rootfsDir,
            cacheDir = cacheDir,
            executionBackend = ScriptedBackend(failingPackages = setOf("broken-pkg")),
            downloader = downloader,
            installedStore = store,
            deviceAbi = "arm64-v8a",
        )

        val progressHistory = mutableListOf<RuntimeMaintenanceProgress>()
        val coordinator = AlpineRuntimeCoordinator(
            alpineBootstrapManager = bootstrapManager,
            modulePackageManager = packageManager,
            installedModulesStore = store,
            manifestLoader = { manifests[it] },
            onStopTerminal = {},
            onStateChanged = {},
        )

        val outcome = coordinator.runBootstrapOrReinstallForSpec(
            spec = spec,
            forceReinstall = true,
            reinstallInstalledModules = true,
            onBootstrapState = {},
            onMaintenanceProgress = { progressHistory.add(it) },
        )

        assertTrue(outcome.bootstrapSucceeded)
        assertEquals(2, outcome.attemptedModuleCount)
        assertEquals(listOf("nmap"), outcome.succeededModuleIds)
        assertEquals(1, outcome.failedModules.size)
        assertEquals("Broken Tool", outcome.failedModules.single().first)

        // Verify sequential step progress: ReinstallingRuntime -> (1/2) -> (2/2) -> Idle
        assertEquals(
            listOf(
                RuntimeMaintenanceProgress.ReinstallingRuntime,
                RuntimeMaintenanceProgress.ReinstallingModules(
                    currentIndex = 1,
                    totalCount = 2,
                    currentModuleId = "nmap",
                    currentModuleName = "Nmap",
                ),
                RuntimeMaintenanceProgress.ReinstallingModules(
                    currentIndex = 2,
                    totalCount = 2,
                    currentModuleId = "broken-tool",
                    currentModuleName = "Broken Tool",
                ),
                RuntimeMaintenanceProgress.Idle,
            ),
            progressHistory,
        )

        // Only succeeded module stays persisted; failed module is NOT registered as a ghost.
        assertTrue(store.isInstalled("nmap"))
        assertFalse(store.isInstalled("broken-tool"))
        assertTrue("User wordlist must survive reinstall", userWordlist.isFile)
        assertEquals("secret1\nsecret2\n", userWordlist.readText(Charsets.UTF_8))
        assertTrue("Saved logs must remain intact", savedLog.isFile)
    }

    private class ScriptedBackend(
        private val failingPackages: Set<String>,
    ) : ExecutionBackend {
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
            val shouldFail = command.any { it in failingPackages }
            return flowOf(ExecutionEvent.Exited(if (shouldFail) 1 else 0))
        }

        override fun cancelAll() = Unit
    }

    private fun createSpec(tarGzBytes: ByteArray): AlpineReleaseSpec {
        val sha256 = Sha256Verifier.computeSha256(ByteArrayInputStream(tarGzBytes))
        return AlpineReleaseSpec(
            version = "3.21.10",
            androidAbi = "arm64-v8a",
            alpineArch = "aarch64",
            url = "https://dl-cdn.alpinelinux.org/alpine/v3.21/releases/aarch64/alpine-minirootfs-3.21.10-aarch64.tar.gz",
            sizeBytes = tarGzBytes.size.toLong(),
            sha256 = sha256,
        )
    }

    private fun createDownloader(tarGzBytes: ByteArray): HttpsDownloader = object : HttpsDownloader {
        override suspend fun downloadVerified(
            url: String,
            destinationFile: File,
            expectedSha256: String,
            maxBytes: Long,
            onProgress: (DownloadProgress) -> Unit,
        ): File {
            destinationFile.writeBytes(tarGzBytes)
            Sha256Verifier.verifyOrThrow(destinationFile, expectedSha256, deleteOnFailure = true)
            return destinationFile
        }
    }

    private fun createMinimalAlpineTarGz(): ByteArray {
        val out = ByteArrayOutputStream()
        GZIPOutputStream(out).use { gzip ->
            TarArchiveOutputStream(gzip).use { tar ->
                tar.setLongFileMode(TarArchiveOutputStream.LONGFILE_POSIX)
                val binDir = TarArchiveEntry("./bin/", TarConstants.LF_DIR)
                binDir.mode = 0b111_101_101
                tar.putArchiveEntry(binDir)
                tar.closeArchiveEntry()

                val busyboxBytes = "#!/bin/sh\necho ok\n".toByteArray(Charsets.UTF_8)
                val busybox = TarArchiveEntry("./bin/busybox", TarConstants.LF_NORMAL)
                busybox.size = busyboxBytes.size.toLong()
                busybox.mode = 0b111_101_101
                tar.putArchiveEntry(busybox)
                tar.write(busyboxBytes)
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

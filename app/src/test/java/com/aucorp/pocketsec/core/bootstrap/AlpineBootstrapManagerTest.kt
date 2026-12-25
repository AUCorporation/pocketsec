package com.aucorp.pocketsec.core.bootstrap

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
import java.nio.file.Files
import java.util.zip.GZIPOutputStream

class AlpineBootstrapManagerTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    @Test
    fun pinnedReleaseCatalogContainsExpectedAlpine32110Abis() {
        val arm64 = AlpineReleaseCatalog.forAbi("arm64-v8a")!!
        assertEquals("3.21.10", arm64.version)
        assertEquals("aarch64", arm64.alpineArch)
        assertEquals(3831092L, arm64.sizeBytes)
        assertEquals(
            "fc957a820e80660eec7c1dde2b619385f153f1c04d0eb537449eb6b6c24ba107",
            arm64.sha256,
        )

        val armv7 = AlpineReleaseCatalog.forAbi("armeabi-v7a")!!
        assertEquals("3.21.10", armv7.version)
        assertEquals("armv7", armv7.alpineArch)
        assertEquals(3001244L, armv7.sizeBytes)
        assertEquals(
            "ec4f55df5f302ddcb92ebeae5d72f5a9155c2c0046e5b1136e9be2f7005128fe",
            armv7.sha256,
        )
    }

    @Test
    fun fullBootstrapExtractsConfiguresResolvConfDirsAndCleansUpArchive() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val filesDir = tempFolder.newFolder("files")
        val tarGzBytes = createMinimalAlpineTarGz()
        val sha256 = Sha256Verifier.computeSha256(ByteArrayInputStream(tarGzBytes))

        val spec = AlpineReleaseSpec(
            version = "3.21.10",
            androidAbi = "arm64-v8a",
            alpineArch = "aarch64",
            url = "https://dl-cdn.alpinelinux.org/alpine/v3.21/releases/aarch64/alpine-minirootfs-3.21.10-aarch64.tar.gz",
            sizeBytes = tarGzBytes.size.toLong(),
            sha256 = sha256,
        )

        val fakeDownloader = object : HttpsDownloader {
            override suspend fun downloadVerified(
                url: String,
                destinationFile: File,
                expectedSha256: String,
                maxBytes: Long,
                onProgress: (DownloadProgress) -> Unit,
            ): File {
                destinationFile.writeBytes(tarGzBytes)
                onProgress(DownloadProgress(tarGzBytes.size.toLong(), tarGzBytes.size.toLong()))
                Sha256Verifier.verifyOrThrow(destinationFile, expectedSha256, deleteOnFailure = true)
                return destinationFile
            }
        }

        val manager = AlpineBootstrapManager(
            filesDir = filesDir,
            downloader = fakeDownloader,
            dispatcher = dispatcher,
        )

        val states = manager.bootstrap(spec).toList()

        assertTrue(states.first() is BootstrapState.Idle)
        assertTrue(states.any { it is BootstrapState.Downloading })
        assertTrue(states.any { it is BootstrapState.Verifying })
        assertTrue(states.any { it is BootstrapState.Extracting })
        assertTrue(states.any { it is BootstrapState.Configuring })

        val finalState = states.last()
        assertTrue("Expected Ready state, got $finalState", finalState is BootstrapState.Ready)
        val ready = finalState as BootstrapState.Ready
        assertEquals(manager.rootfsDir, ready.rootfsDir)
        assertTrue(manager.isBootstrapped(spec))

        // Verify resolv.conf and apk repositories (main + community)
        val resolvConf = File(ready.rootfsDir, "etc/resolv.conf")
        assertTrue(resolvConf.isFile)
        assertEquals("nameserver 9.9.9.9\nnameserver 1.1.1.1\n", resolvConf.readText(Charsets.UTF_8))

        val repositories = File(ready.rootfsDir, "etc/apk/repositories")
        assertTrue(repositories.isFile)
        val reposText = repositories.readText(Charsets.UTF_8)
        assertTrue(reposText.contains("https://dl-cdn.alpinelinux.org/alpine/v3.21/main"))
        assertTrue(reposText.contains("https://dl-cdn.alpinelinux.org/alpine/v3.21/community"))

        // Verify required rootfs directories and chdir helper (0555)
        assertTrue(File(ready.rootfsDir, "tmp").isDirectory)
        assertTrue(File(ready.rootfsDir, "root").isDirectory)
        assertTrue(File(ready.rootfsDir, "work").isDirectory)
        assertTrue(File(ready.rootfsDir, "bin/busybox").isFile)

        val chdirHelper = File(ready.rootfsDir, "usr/local/bin/pocketsec-chdir")
        assertTrue("pocketsec-chdir helper must be created", chdirHelper.isFile)
        assertTrue("pocketsec-chdir must be executable", chdirHelper.canExecute())
        assertEquals(AlpineBootstrapManager.CHDIR_HELPER_SCRIPT, chdirHelper.readText(Charsets.UTF_8))

        // Verify downloaded archive and staging directory are cleaned up
        val archiveFile = File(filesDir, "alpine-minirootfs-3.21.10-aarch64.tar.gz")
        assertFalse("Archive tarball must be deleted after extraction", archiveFile.exists())
        assertFalse("Staging dir must not remain after promotion", File(filesDir, "rootfs.tmp").exists())

        // Verify resetEnvironment cleanly wipes rootfs when unmounted.
        val resetResult = manager.resetEnvironment()
        assertTrue("Expected resetEnvironment to succeed", resetResult.isSuccess)
        assertFalse(manager.rootfsDir.exists())
        assertFalse(manager.isBootstrapped(spec))
    }

    @Test
    fun refusesForceReinstallWhenActiveMountsExistUnderRootfs() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val filesDir = tempFolder.newFolder("files-mounted")
        val existingRootfs = File(filesDir, "rootfs").apply { mkdirs() }
        val fakeProcMounts = tempFolder.newFile("fake-proc-mounts").apply {
            writeText("proc ${existingRootfs.canonicalPath}/proc proc rw,relatime 0 0\n")
        }

        val spec = AlpineReleaseCatalog.ARM64_V8A
        val manager = AlpineBootstrapManager(
            filesDir = filesDir,
            downloader = object : HttpsDownloader {
                override suspend fun downloadVerified(
                    url: String,
                    destinationFile: File,
                    expectedSha256: String,
                    maxBytes: Long,
                    onProgress: (DownloadProgress) -> Unit,
                ): File = error("Downloader must not be called when active mounts block reinstall")
            },
            dispatcher = dispatcher,
            procMountsFile = fakeProcMounts,
        )

        val states = manager.bootstrap(spec, forceReinstall = true).toList()
        val lastState = states.last()
        assertTrue("Expected Failed state when rootfs has active mounts, got $lastState", lastState is BootstrapState.Failed)
        assertTrue(existingRootfs.isDirectory)
    }

    @Test
    fun sha256MismatchFailsBootstrapAndCleansUpCorruptedArchiveAndStaging() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val filesDir = tempFolder.newFolder("files-bad")
        val corruptedBytes = "not-a-valid-alpine-archive".toByteArray(Charsets.UTF_8)

        val spec = AlpineReleaseSpec(
            version = "3.21.10",
            androidAbi = "arm64-v8a",
            alpineArch = "aarch64",
            url = "https://dl-cdn.alpinelinux.org/alpine/v3.21/releases/aarch64/alpine-minirootfs-3.21.10-aarch64.tar.gz",
            sizeBytes = corruptedBytes.size.toLong(),
            sha256 = "0".repeat(64),
        )

        // Deliberately return the unverified file to test AlpineBootstrapManager's defense-in-depth check.
        val unverifiedDownloader = object : HttpsDownloader {
            override suspend fun downloadVerified(
                url: String,
                destinationFile: File,
                expectedSha256: String,
                maxBytes: Long,
                onProgress: (DownloadProgress) -> Unit,
            ): File {
                destinationFile.writeBytes(corruptedBytes)
                return destinationFile
            }
        }

        val manager = AlpineBootstrapManager(
            filesDir = filesDir,
            downloader = unverifiedDownloader,
            dispatcher = dispatcher,
        )

        val states = manager.bootstrap(spec).toList()
        val lastState = states.last()

        assertTrue("Expected Failed state, got $lastState", lastState is BootstrapState.Failed)
        assertTrue((lastState as BootstrapState.Failed).cause is ChecksumMismatchException)
        assertFalse(manager.isBootstrapped(spec))
        assertFalse(File(filesDir, "alpine-minirootfs-3.21.10-aarch64.tar.gz").exists())
        assertFalse(File(filesDir, "rootfs").exists())
        assertFalse(File(filesDir, "rootfs.tmp").exists())
    }

    @Test
    fun forceReinstallPreservesRegularUserWordlistsRefusesSymlinksAndResetRemovesThem() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val filesDir = tempFolder.newFolder("files-reinstall-wl")
        val logsDir = File(filesDir, "logs").apply { mkdirs() }
        val savedLog = File(logsDir, "nmap_20260101.txt").apply { writeText("saved log\n") }

        val tarGzBytes = createMinimalAlpineTarGz()
        val sha256 = Sha256Verifier.computeSha256(ByteArrayInputStream(tarGzBytes))
        val spec = AlpineReleaseSpec(
            version = "3.21.10",
            androidAbi = "arm64-v8a",
            alpineArch = "aarch64",
            url = "https://dl-cdn.alpinelinux.org/alpine/v3.21/releases/aarch64/alpine-minirootfs-3.21.10-aarch64.tar.gz",
            sizeBytes = tarGzBytes.size.toLong(),
            sha256 = sha256,
        )

        val fakeDownloader = object : HttpsDownloader {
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

        val manager = AlpineBootstrapManager(
            filesDir = filesDir,
            downloader = fakeDownloader,
            dispatcher = dispatcher,
        )

        // Initial bootstrap
        assertTrue(manager.bootstrap(spec).toList().last() is BootstrapState.Ready)

        // Populate user wordlists with a regular file + a malicious symlink pointing outside rootfs.
        val userWordlistsDir = File(manager.rootfsDir, "work/wordlists/user").apply { mkdirs() }
        val regularWordlist = File(userWordlistsDir, "rockyou-mini.txt").apply {
            writeText("admin\npassword123\nletmein\n")
        }
        val outsideSecret = tempFolder.newFile("outside-secret.txt").apply {
            writeText("TOP_SECRET\n")
        }
        val symlinkWordlist = File(userWordlistsDir, "evil-link.txt")
        Files.createSymbolicLink(symlinkWordlist.toPath(), outsideSecret.toPath())

        // Force reinstall must preserve regular user wordlist and skip the symlink.
        val reinstallStates = manager.bootstrap(spec, forceReinstall = true).toList()
        assertTrue(reinstallStates.last() is BootstrapState.Ready)

        val preserved = File(manager.rootfsDir, "work/wordlists/user/rockyou-mini.txt")
        assertTrue("Regular user wordlist must survive reinstall", preserved.isFile)
        assertEquals(regularWordlist.readText(Charsets.UTF_8), preserved.readText(Charsets.UTF_8))
        assertFalse(
            "Symlink inside user wordlists must not be copied across reinstall",
            File(manager.rootfsDir, "work/wordlists/user/evil-link.txt").exists(),
        )
        assertTrue("Outside secret file must remain untouched", outsideSecret.isFile)
        assertTrue("Saved logs outside rootfs must remain untouched", savedLog.isFile)

        // Full reset must remove rootfs including user wordlists, while keeping saved logs intact.
        assertTrue(manager.resetEnvironment().isSuccess)
        assertFalse(manager.rootfsDir.exists())
        assertFalse(preserved.exists())
        assertTrue("Saved logs outside rootfs must survive resetEnvironment", savedLog.isFile)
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

                val shLink = TarArchiveEntry("./bin/sh", TarConstants.LF_SYMLINK)
                shLink.linkName = "busybox"
                tar.putArchiveEntry(shLink)
                tar.closeArchiveEntry()

                tar.finish()
            }
        }
        return out.toByteArray()
    }
}

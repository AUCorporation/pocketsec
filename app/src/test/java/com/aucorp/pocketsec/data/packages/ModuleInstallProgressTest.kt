package com.aucorp.pocketsec.data.packages

import com.aucorp.pocketsec.core.ExecutionConfig
import com.aucorp.pocketsec.core.ExecutionMode
import com.aucorp.pocketsec.core.bootstrap.ChecksumMismatchException
import com.aucorp.pocketsec.core.bootstrap.DownloadProgress
import com.aucorp.pocketsec.core.bootstrap.HttpsDownloader
import com.aucorp.pocketsec.core.bootstrap.SafeTarExtractor
import com.aucorp.pocketsec.core.bootstrap.Sha256Verifier
import com.aucorp.pocketsec.core.bootstrap.TarSecurityException
import com.aucorp.pocketsec.core.execution.ExecutionBackend
import com.aucorp.pocketsec.core.execution.ExecutionEvent
import com.aucorp.pocketsec.core.execution.LogLine
import com.aucorp.pocketsec.core.execution.ProcessInvocation
import com.aucorp.pocketsec.core.execution.RingBufferLogStore
import com.aucorp.pocketsec.core.execution.StreamType
import com.aucorp.pocketsec.domain.ApkInstallProgressParser
import com.aucorp.pocketsec.domain.InstallProgressThrottler
import com.aucorp.pocketsec.domain.ModuleBusyOperation
import com.aucorp.pocketsec.domain.ModuleBusyOperationTracker
import com.aucorp.pocketsec.domain.ModuleCategory
import com.aucorp.pocketsec.domain.ModuleInstallPhase
import com.aucorp.pocketsec.domain.ModuleInstallProgress
import com.aucorp.pocketsec.domain.model.ArchiveFormat
import com.aucorp.pocketsec.domain.model.ArtifactSpec
import com.aucorp.pocketsec.domain.model.InstallSource
import com.aucorp.pocketsec.domain.model.LegalDistribution
import com.aucorp.pocketsec.domain.model.ModuleArtifacts
import com.aucorp.pocketsec.domain.model.ModuleLegal
import com.aucorp.pocketsec.domain.model.ModuleType
import com.aucorp.pocketsec.domain.model.ToolManifest
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.util.zip.GZIPOutputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.test.runTest
import org.apache.commons.compress.archivers.tar.TarArchiveEntry
import org.apache.commons.compress.archivers.tar.TarArchiveOutputStream
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class ModuleInstallProgressTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    @Test
    fun throttlerSuppressesRapidTicksPassesPhasesStepsAndCompletionAndSanitizesInputs(): Unit {
        var nowMs = 1_000L
        val emitted = mutableListOf<ModuleInstallProgress>()
        val throttler = InstallProgressThrottler(
            onEmit = { emitted.add(it) },
            minIntervalMs = 120L,
            clockMs = { nowMs },
        )

        // First emission always passes immediately.
        throttler.emit(ModuleInstallProgress(ModuleInstallPhase.PREPARING))
        assertEquals(1, emitted.size)
        assertEquals(ModuleInstallPhase.PREPARING, emitted.last().phase)
        assertNull(emitted.last().fraction)

        // Phase change passes immediately even at elapsed == 0ms.
        throttler.emit(
            ModuleInstallProgress(
                phase = ModuleInstallPhase.DOWNLOADING,
                fraction = 0.10f,
                bytesDone = 100L,
                bytesTotal = 1_000L,
            )
        )
        assertEquals(2, emitted.size)
        assertEquals(0.10f, emitted.last().fraction)

        // Rapid byte tick (< 120ms) is throttled.
        nowMs += 40L
        throttler.emit(
            ModuleInstallProgress(
                phase = ModuleInstallPhase.DOWNLOADING,
                fraction = 0.25f,
                bytesDone = 250L,
                bytesTotal = 1_000L,
            )
        )
        assertEquals(2, emitted.size)

        // After >= 120ms with >= 1% increase, tick passes.
        nowMs += 100L
        throttler.emit(
            ModuleInstallProgress(
                phase = ModuleInstallPhase.DOWNLOADING,
                fraction = 0.30f,
                bytesDone = 300L,
                bytesTotal = 1_000L,
            )
        )
        assertEquals(3, emitted.size)
        assertEquals(0.30f, emitted.last().fraction)

        // Monotonic guard within the same phase: regression is clamped to lastFraction (0.30f) -> no pct increase -> suppressed.
        nowMs += 200L
        throttler.emit(
            ModuleInstallProgress(
                phase = ModuleInstallPhase.DOWNLOADING,
                fraction = 0.15f,
                bytesDone = 150L,
                bytesTotal = 1_000L,
            )
        )
        assertEquals(3, emitted.size)
        assertEquals(0.30f, emitted.last().fraction)

        // Sub-1% increase even after >= 120ms is suppressed.
        nowMs += 200L
        throttler.emit(
            ModuleInstallProgress(
                phase = ModuleInstallPhase.DOWNLOADING,
                fraction = 0.304f,
                bytesDone = 304L,
                bytesTotal = 1_000L,
            )
        )
        assertEquals(3, emitted.size)

        // Completion (1.0f) passes immediately even at elapsed == 0ms.
        throttler.emit(
            ModuleInstallProgress(
                phase = ModuleInstallPhase.DOWNLOADING,
                fraction = 1.0f,
                bytesDone = 1_000L,
                bytesTotal = 1_000L,
            )
        )
        assertEquals(4, emitted.size)
        assertEquals(1.0f, emitted.last().fraction)

        // Discrete step changes pass immediately even at elapsed == 0ms.
        throttler.emit(
            ModuleInstallProgress(
                phase = ModuleInstallPhase.INSTALLING_PACKAGES,
                fraction = 0.25f,
                stepCurrent = 1,
                stepTotal = 4,
            )
        )
        throttler.emit(
            ModuleInstallProgress(
                phase = ModuleInstallPhase.INSTALLING_PACKAGES,
                fraction = 0.50f,
                stepCurrent = 2,
                stepTotal = 4,
            )
        )
        assertEquals(6, emitted.size)
        assertEquals(2, emitted.last().stepCurrent)

        // Non-finite fractions and <= 0 bytesTotal sanitize cleanly without fabricating percentages.
        val unknownEmitted = mutableListOf<ModuleInstallProgress>()
        val unknownThrottler = InstallProgressThrottler(
            onEmit = { unknownEmitted.add(it) },
            minIntervalMs = 120L,
            clockMs = { nowMs },
        )
        unknownThrottler.emit(
            ModuleInstallProgress(
                phase = ModuleInstallPhase.DOWNLOADING,
                fraction = Float.NaN,
                bytesDone = 4_096L,
                bytesTotal = 0L,
            )
        )
        assertEquals(1, unknownEmitted.size)
        assertNull(unknownEmitted.last().fraction)
        assertNull(unknownEmitted.last().bytesTotal)
        assertEquals(4_096L, unknownEmitted.last().bytesDone)

        // Unknown Content-Length byte counter advances after >= 120ms, still keeping fraction == null.
        nowMs += 150L
        unknownThrottler.emit(
            ModuleInstallProgress(
                phase = ModuleInstallPhase.DOWNLOADING,
                fraction = Float.POSITIVE_INFINITY,
                bytesDone = 16_384L,
                bytesTotal = -1L,
            )
        )
        assertEquals(2, unknownEmitted.size)
        assertNull(unknownEmitted.last().fraction)
        assertNull(unknownEmitted.last().bytesTotal)
        assertEquals(16_384L, unknownEmitted.last().bytesDone)
    }

    @Test
    fun apkAndPipParsersHandleValidLinesAndSafelyRejectMalformedOrOutOfRangeInput(): Unit {
        val fetch = ApkInstallProgressParser.parseApkLine(
            "fetch https://dl-cdn.alpinelinux.org/alpine/v3.21/main/aarch64/APKINDEX.tar.gz"
        )
        assertEquals(ModuleInstallProgress(ModuleInstallPhase.FETCHING_INDEX, fraction = null), fetch)

        val step1 = ApkInstallProgressParser.parseApkLine("(1/14) Installing nmap (7.95-r0)")
        assertNotNull(step1)
        assertEquals(ModuleInstallPhase.INSTALLING_PACKAGES, step1!!.phase)
        assertEquals(1, step1.stepCurrent)
        assertEquals(14, step1.stepTotal)
        assertEquals(1f / 14f, step1.fraction!!, 0.0001f)

        val step14 = ApkInstallProgressParser.parseApkLine("(14/14) Executing busybox-1.37.0-r12.trigger")
        assertNotNull(step14)
        assertEquals(14, step14!!.stepCurrent)
        assertEquals(14, step14.stepTotal)
        assertEquals(1.0f, step14.fraction!!, 0.0001f)

        val upgrading = ApkInstallProgressParser.parseApkLine("(2/5) Upgrading libcrypto3 (3.3.2-r0)")
        assertEquals(2, upgrading?.stepCurrent)
        val purging = ApkInstallProgressParser.parseApkLine("(3/5) Purging old-pkg (1.0)")
        assertEquals(3, purging?.stepCurrent)

        // Zero denominator, zero numerator, overflow, and corrupt lines safely ignored.
        for (bad in listOf(
            "",
            "   ",
            "(1/0) Installing broken",
            "(0/5) Installing zero",
            "(15/14) Installing overflow",
            "(999999999999999/999999999999999) Installing huge",
            "(abc/10) Installing alpha",
            "OK: 24 MiB in 20 packages",
        )) {
            assertNull("Expected null for '$bad'", ApkInstallProgressParser.parseApkLine(bad))
        }

        // pip parser emits truthful phases with fraction == null.
        assertEquals(
            ModuleInstallProgress(ModuleInstallPhase.FETCHING_INDEX, fraction = null),
            ApkInstallProgressParser.parsePipLine("Collecting sqlmap==1.8"),
        )
        assertEquals(
            ModuleInstallProgress(ModuleInstallPhase.DOWNLOADING, fraction = null),
            ApkInstallProgressParser.parsePipLine("  Downloading sqlmap-1.8.tar.gz (7.2 MB)"),
        )
        assertEquals(
            ModuleInstallProgress(ModuleInstallPhase.INSTALLING_PACKAGES, fraction = null),
            ApkInstallProgressParser.parsePipLine("Installing collected packages: sqlmap"),
        )
        assertNull(ApkInstallProgressParser.parsePipLine("Successfully installed sqlmap-1.8"))
    }

    @Test
    fun safeTarExtractorReportsMonotonicBytesAndPreservesSecurityChecks(): Unit {
        val archiveFile = File(tempFolder.root, "sample.tar.gz")
        val payload = ByteArray(32_768) { (it % 251).toByte() }
        writeTarGz(
            destination = archiveFile,
            entries = listOf(
                "dir/file1.txt" to payload,
                "dir/file2.txt" to "hello world\n".toByteArray(Charsets.UTF_8),
            ),
        )

        val destDir = tempFolder.newFolder("tar-dest")
        val ticks = mutableListOf<Pair<Long, Long>>()
        val stats = SafeTarExtractor.extractTarGz(
            archiveFile = archiveFile,
            destinationDir = destDir,
            allowAbsoluteSymlinks = false,
            onProgress = { read, total -> ticks.add(read to total) },
        )

        assertEquals(2, stats.entriesProcessed)
        assertTrue(ticks.isNotEmpty())
        val archiveLen = archiveFile.length()
        assertTrue(archiveLen > 0L)
        assertEquals(archiveLen to archiveLen, ticks.last())
        var previous = 0L
        for ((read, total) in ticks) {
            assertEquals(archiveLen, total)
            assertTrue("Expected monotonic read bytes ($read >= $previous)", read >= previous)
            previous = read
        }

        // Zip-slip / traversal archive still rejected cleanly.
        val evilArchive = File(tempFolder.root, "evil.tar.gz")
        writeTarGz(
            destination = evilArchive,
            entries = listOf("../escape.txt" to "pwned".toByteArray(Charsets.UTF_8)),
        )
        val evilDest = tempFolder.newFolder("tar-evil-dest")
        assertThrows(TarSecurityException::class.java) {
            SafeTarExtractor.extractTarGz(
                archiveFile = evilArchive,
                destinationDir = evilDest,
                allowAbsoluteSymlinks = false,
            )
        }

        // Entry limit still enforced.
        val limitDest = tempFolder.newFolder("tar-limit-dest")
        assertThrows(TarSecurityException::class.java) {
            SafeTarExtractor.extractTarGz(
                archiveFile = archiveFile,
                destinationDir = limitDest,
                maxEntries = 1,
                allowAbsoluteSymlinks = false,
            )
        }
    }

    @Test
    fun staticBinaryZipWithContentLengthAndRawWithoutContentLengthEmitTruthfulProgress(): Unit = runTest {
        val rootfsDir = tempFolder.newFolder("rootfs-static")
        val cacheDir = tempFolder.newFolder("cache-static")
        val store = InstalledModulesStore(File(tempFolder.root, "installed-static.json"))

        // Case 1: ZIP static binary with known Content-Length.
        val zipBytes = buildZipBytes(
            mapOf(
                "nuclei" to "#!/bin/sh\necho nuclei\n".toByteArray(Charsets.UTF_8),
                "LICENSE.md" to "MIT License\n".toByteArray(Charsets.UTF_8),
            )
        )
        val zipSha = Sha256Verifier.computeSha256(ByteArrayInputStream(zipBytes))
        val zipUrl = "https://example.org/nuclei.zip"

        val zipManifest = ToolManifest(
            id = "nuclei",
            name = "Nuclei",
            category = ModuleCategory.WEB,
            binary = "nuclei",
            installSource = InstallSource.STATIC_BINARY,
            artifacts = ModuleArtifacts(
                arm64V8a = ArtifactSpec(
                    url = zipUrl,
                    sha256 = zipSha,
                    archiveFormat = ArchiveFormat.ZIP,
                    entryPath = "nuclei",
                    licenseEntryPath = "LICENSE.md",
                ),
            ),
            estimatedSizeMb = 25.0,
            guidePath = "guides/nuclei.md",
            legal = TEST_LEGAL,
            parameters = emptyList(),
        )

        val zipManager = ModulePackageManager(
            rootfsDir = rootfsDir,
            cacheDir = cacheDir,
            executionBackend = ScriptedBackend(emptyList()),
            downloader = ProgressFakeDownloader(
                payloads = mapOf(zipUrl to zipBytes),
                reportTotalBytes = true,
            ),
            installedStore = store,
            deviceAbi = "arm64-v8a",
        )

        val zipEvents = mutableListOf<ModuleInstallProgress>()
        zipManager.install(zipManifest) { zipEvents.add(it) }

        val zipPhases = zipEvents.map(ModuleInstallProgress::phase)
        assertEquals(
            listOf(
                ModuleInstallPhase.PREPARING,
                ModuleInstallPhase.DOWNLOADING,
                ModuleInstallPhase.VERIFYING,
                ModuleInstallPhase.EXTRACTING,
                ModuleInstallPhase.FINALIZING,
            ),
            zipPhases.distinct(),
        )
        val dlEvent = zipEvents.first { it.phase == ModuleInstallPhase.DOWNLOADING }
        assertNotNull(dlEvent.fraction)
        assertTrue(dlEvent.fraction!! in 0f..0.80f)
        assertEquals(zipBytes.size.toLong(), dlEvent.bytesTotal)

        val verifyEvent = zipEvents.first { it.phase == ModuleInstallPhase.VERIFYING }
        assertEquals(0.82f, verifyEvent.fraction!!, 0.001f)

        val extractEvent = zipEvents.first { it.phase == ModuleInstallPhase.EXTRACTING }
        assertNotNull(extractEvent.fraction)
        assertTrue(extractEvent.fraction!! in 0.85f..0.99f)

        assertEquals(1.0f, zipEvents.last().fraction!!, 0.001f)

        // Case 2: RAW static binary with unknown Content-Length (totalBytes == null).
        val rawBytes = "#!/usr/bin/env python3\nprint('penelope')\n".toByteArray(Charsets.UTF_8)
        val rawSha = Sha256Verifier.computeSha256(ByteArrayInputStream(rawBytes))
        val rawUrl = "https://example.org/penelope.py"
        val rawManifest = ToolManifest(
            id = "penelope",
            name = "Penelope",
            category = ModuleCategory.NETWORK,
            binary = "penelope",
            installSource = InstallSource.STATIC_BINARY,
            artifacts = ModuleArtifacts(
                noarch = ArtifactSpec(
                    url = rawUrl,
                    sha256 = rawSha,
                    archiveFormat = ArchiveFormat.RAW,
                ),
            ),
            estimatedSizeMb = 0.2,
            guidePath = "guides/penelope.md",
            legal = TEST_LEGAL,
            parameters = emptyList(),
        )

        val rawManager = ModulePackageManager(
            rootfsDir = rootfsDir,
            cacheDir = cacheDir,
            executionBackend = ScriptedBackend(emptyList()),
            downloader = ProgressFakeDownloader(
                payloads = mapOf(rawUrl to rawBytes),
                reportTotalBytes = false,
            ),
            installedStore = store,
            deviceAbi = "arm64-v8a",
        )

        val rawEvents = mutableListOf<ModuleInstallProgress>()
        rawManager.install(rawManifest) { rawEvents.add(it) }

        val rawDl = rawEvents.first { it.phase == ModuleInstallPhase.DOWNLOADING }
        assertNull("Unknown Content-Length must keep fraction == null", rawDl.fraction)
        assertNull(rawDl.bytesTotal)
        assertTrue((rawDl.bytesDone ?: 0L) > 0L)
        assertEquals(0.95f, rawEvents.first { it.phase == ModuleInstallPhase.EXTRACTING }.fraction!!, 0.001f)
        assertEquals(1.0f, rawEvents.last().fraction!!, 0.001f)
    }

    @Test
    fun wordlistPackTarGzEmitsProgressAndRejectsSha256Mismatch(): Unit = runTest {
        val rootfsDir = tempFolder.newFolder("rootfs-wl")
        val cacheDir = tempFolder.newFolder("cache-wl")
        val store = InstalledModulesStore(File(tempFolder.root, "installed-wl.json"))

        val tarFile = File(tempFolder.root, "templates.tar.gz")
        writeTarGz(
            destination = tarFile,
            entries = listOf(
                "nuclei-templates-10.5.5/http/exposures/env.yaml" to "id: env\n".toByteArray(Charsets.UTF_8),
            ),
        )
        val tarBytes = tarFile.readBytes()
        val tarSha = Sha256Verifier.computeSha256(ByteArrayInputStream(tarBytes))
        val tarUrl = "https://example.org/v10.5.5.tar.gz"

        val templatesManifest = ToolManifest(
            id = "nuclei-templates",
            name = "Nuclei Templates",
            moduleType = ModuleType.RESOURCE,
            category = ModuleCategory.WEB,
            installSource = InstallSource.WORDLIST_PACK,
            resourceTargetDir = "usr/share/nuclei-templates",
            artifacts = ModuleArtifacts(
                noarch = ArtifactSpec(
                    url = tarUrl,
                    sha256 = tarSha,
                    archiveFormat = ArchiveFormat.TAR_GZ,
                ),
            ),
            estimatedSizeMb = 45.0,
            guidePath = "guides/nuclei-templates.md",
            legal = TEST_LEGAL,
            parameters = emptyList(),
        )

        val manager = ModulePackageManager(
            rootfsDir = rootfsDir,
            cacheDir = cacheDir,
            executionBackend = ScriptedBackend(emptyList()),
            downloader = ProgressFakeDownloader(
                payloads = mapOf(tarUrl to tarBytes),
                reportTotalBytes = true,
            ),
            installedStore = store,
            deviceAbi = "arm64-v8a",
        )

        val events = mutableListOf<ModuleInstallProgress>()
        manager.install(templatesManifest) { events.add(it) }

        assertEquals(
            listOf(
                ModuleInstallPhase.PREPARING,
                ModuleInstallPhase.DOWNLOADING,
                ModuleInstallPhase.VERIFYING,
                ModuleInstallPhase.EXTRACTING,
                ModuleInstallPhase.FINALIZING,
            ),
            events.map(ModuleInstallProgress::phase).distinct(),
        )
        val extractEvent = events.first { it.phase == ModuleInstallPhase.EXTRACTING }
        assertTrue(extractEvent.fraction!! in 0.85f..0.98f)
        assertEquals(1.0f, events.last().fraction!!, 0.001f)

        // Defense-in-depth SHA-256 verification catches tampered bytes even if downloader skips check.
        val badStore = InstalledModulesStore(File(tempFolder.root, "installed-wl-bad.json"))
        val badManager = ModulePackageManager(
            rootfsDir = tempFolder.newFolder("rootfs-wl-bad"),
            cacheDir = cacheDir,
            executionBackend = ScriptedBackend(emptyList()),
            downloader = ProgressFakeDownloader(
                payloads = mapOf(tarUrl to "tampered-content".toByteArray(Charsets.UTF_8)),
                reportTotalBytes = true,
            ),
            installedStore = badStore,
            deviceAbi = "arm64-v8a",
        )
        val badEvents = mutableListOf<ModuleInstallProgress>()
        var threwMismatch = false
        try {
            badManager.install(templatesManifest) { badEvents.add(it) }
        } catch (_: ChecksumMismatchException) {
            threwMismatch = true
        }
        assertTrue("Expected ChecksumMismatchException on tampered wordlist pack", threwMismatch)
        assertFalse(badManager.isInstalled("nuclei-templates"))
        assertTrue(badEvents.any { it.phase == ModuleInstallPhase.VERIFYING })
        assertFalse(badEvents.any { it.phase == ModuleInstallPhase.EXTRACTING })
        assertFalse(badEvents.any { it.phase == ModuleInstallPhase.FINALIZING })
    }

    @Test
    fun alpineApkAndPythonDatasetEmitRealProgressSequences(): Unit = runTest {
        val rootfsDir = tempFolder.newFolder("rootfs-apk-ds")
        val cacheDir = tempFolder.newFolder("cache-apk-ds")
        val store = InstalledModulesStore(File(tempFolder.root, "installed-apk-ds.json"))

        // ALPINE_APK progress from real apk stdout lines.
        val apkLines = listOf(
            "fetch https://dl-cdn.alpinelinux.org/alpine/v3.21/main/aarch64/APKINDEX.tar.gz",
            "(1/3) Installing libpcap (1.10.5-r0)",
            "(2/3) Installing nmap (7.95-r0)",
            "(3/3) Executing busybox-1.37.0-r12.trigger",
            "OK: 18 MiB in 17 packages",
        )
        val apkManager = ModulePackageManager(
            rootfsDir = rootfsDir,
            cacheDir = cacheDir,
            executionBackend = ScriptedBackend(apkLines),
            downloader = ProgressFakeDownloader(emptyMap(), reportTotalBytes = true),
            installedStore = store,
            deviceAbi = "arm64-v8a",
        )
        val apkManifest = ToolManifest(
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
        val apkEvents = mutableListOf<ModuleInstallProgress>()
        apkManager.install(apkManifest) { apkEvents.add(it) }

        assertEquals(
            listOf(
                ModuleInstallPhase.PREPARING,
                ModuleInstallPhase.FETCHING_INDEX,
                ModuleInstallPhase.INSTALLING_PACKAGES,
                ModuleInstallPhase.FINALIZING,
            ),
            apkEvents.map(ModuleInstallProgress::phase).distinct(),
        )
        val stepEvents = apkEvents.filter { it.phase == ModuleInstallPhase.INSTALLING_PACKAGES }
        assertEquals(listOf(1, 2, 3), stepEvents.mapNotNull(ModuleInstallProgress::stepCurrent))
        assertEquals(listOf(3, 3, 3), stepEvents.mapNotNull(ModuleInstallProgress::stepTotal))
        assertEquals(1.0f, apkEvents.last().fraction!!, 0.001f)

        // PYTHON_DATASET progress sequence (including optional python3 APK install).
        val csvBytes = "id,file,description,date_published,author,type,platform,port\n1,a.py,Test,2024-01-01,me,remote,linux,\n"
            .toByteArray(Charsets.UTF_8)
        val csvSha = Sha256Verifier.computeSha256(ByteArrayInputStream(csvBytes))
        val csvUrl = "https://example.org/files_exploits.csv"

        val dsManager = ModulePackageManager(
            rootfsDir = rootfsDir,
            cacheDir = cacheDir,
            executionBackend = ScriptedBackend(
                listOf("(1/2) Installing python3 (3.12)", "(2/2) Executing busybox.trigger")
            ),
            downloader = ProgressFakeDownloader(
                payloads = mapOf(csvUrl to csvBytes),
                reportTotalBytes = true,
            ),
            installedStore = store,
            deviceAbi = "arm64-v8a",
        )
        val dsManifest = ToolManifest(
            id = "searchsploit",
            name = "SearchSploit",
            category = ModuleCategory.WEB,
            binary = "pocketsec-searchsploit",
            installSource = InstallSource.PYTHON_DATASET,
            packages = listOf("python3"),
            artifacts = ModuleArtifacts(
                noarch = ArtifactSpec(
                    url = csvUrl,
                    sha256 = csvSha,
                    archiveFormat = ArchiveFormat.RAW,
                    entryPath = "files_exploits.csv",
                ),
            ),
            estimatedSizeMb = 6.0,
            guidePath = "guides/searchsploit.md",
            legal = TEST_LEGAL,
            parameters = emptyList(),
        )
        val dsEvents = mutableListOf<ModuleInstallProgress>()
        dsManager.install(dsManifest) { dsEvents.add(it) }

        assertEquals(
            listOf(
                ModuleInstallPhase.PREPARING,
                ModuleInstallPhase.INSTALLING_PACKAGES,
                ModuleInstallPhase.DOWNLOADING,
                ModuleInstallPhase.VERIFYING,
                ModuleInstallPhase.EXTRACTING,
                ModuleInstallPhase.FINALIZING,
            ),
            dsEvents.map(ModuleInstallProgress::phase).distinct(),
        )
        assertEquals(0.92f, dsEvents.first { it.phase == ModuleInstallPhase.EXTRACTING }.fraction!!, 0.001f)
        assertEquals(1.0f, dsEvents.last().fraction!!, 0.001f)
    }

    @Test
    fun progressMapEntryIsAlwaysClearedOnSuccessAndException(): Unit = runTest {
        val rootfsDir = tempFolder.newFolder("rootfs-cleanup")
        val cacheDir = tempFolder.newFolder("cache-cleanup")
        val store = InstalledModulesStore(File(tempFolder.root, "installed-cleanup.json"))
        val progressByModule = MutableStateFlow<Map<String, ModuleInstallProgress>>(emptyMap())

        val rawBytes = "#!/bin/sh\necho ok\n".toByteArray(Charsets.UTF_8)
        val rawSha = Sha256Verifier.computeSha256(ByteArrayInputStream(rawBytes))
        val url = "https://example.org/ok-bin"
        val manifest = ToolManifest(
            id = "ok-tool",
            name = "OK Tool",
            category = ModuleCategory.NETWORK,
            binary = "ok-tool",
            installSource = InstallSource.STATIC_BINARY,
            artifacts = ModuleArtifacts(
                arm64V8a = ArtifactSpec(
                    url = url,
                    sha256 = rawSha,
                    archiveFormat = ArchiveFormat.RAW,
                ),
            ),
            estimatedSizeMb = 1.0,
            guidePath = "guides/ok.md",
            legal = TEST_LEGAL,
            parameters = emptyList(),
        )

        // Success path: map contains progress during install and is cleared in finally.
        val okManager = ModulePackageManager(
            rootfsDir = rootfsDir,
            cacheDir = cacheDir,
            executionBackend = ScriptedBackend(emptyList()),
            downloader = ProgressFakeDownloader(mapOf(url to rawBytes), reportTotalBytes = true),
            installedStore = store,
            deviceAbi = "arm64-v8a",
        )
        var sawInFlightEntry = false
        progressByModule.update {
            it + (manifest.id to ModuleInstallProgress(ModuleInstallPhase.PREPARING))
        }
        try {
            okManager.install(manifest) { progress ->
                progressByModule.update { it + (manifest.id to progress) }
                if (manifest.id in progressByModule.value) {
                    sawInFlightEntry = true
                }
            }
        } finally {
            progressByModule.update { it - manifest.id }
        }
        assertTrue(sawInFlightEntry)
        assertFalse(manifest.id in progressByModule.value)

        // Exception path: map entry is still cleared unconditionally in finally.
        val failingManager = ModulePackageManager(
            rootfsDir = rootfsDir,
            cacheDir = cacheDir,
            executionBackend = ScriptedBackend(emptyList()),
            downloader = ProgressFakeDownloader(
                mapOf(url to "wrong-bytes".toByteArray(Charsets.UTF_8)),
                reportTotalBytes = true,
            ),
            installedStore = store,
            deviceAbi = "arm64-v8a",
        )
        var threw = false
        progressByModule.update {
            it + (manifest.id to ModuleInstallProgress(ModuleInstallPhase.PREPARING))
        }
        try {
            failingManager.install(manifest) { progress ->
                progressByModule.update { it + (manifest.id to progress) }
            }
        } catch (_: ChecksumMismatchException) {
            threw = true
        } finally {
            progressByModule.update { it - manifest.id }
        }
        assertTrue(threw)
        assertFalse(manifest.id in progressByModule.value)
    }

    @Test
    fun busyTrackerKeepsInstallingOperationAfterInstalledFlipAndIgnoresLateCallbacks(): Unit {
        val tracker = ModuleBusyOperationTracker()
        val moduleId = "nuclei"
        var simulatedInstalledIds = emptySet<String>()

        assertTrue(tracker.beginInstall(moduleId))
        assertEquals(ModuleBusyOperation.INSTALLING, tracker.busyModuleOperations.value[moduleId])
        assertEquals(
            ModuleInstallProgress(phase = ModuleInstallPhase.PREPARING),
            tracker.installProgressByModule.value[moduleId],
        )

        // Concurrent duplicate beginInstall / beginUninstall calls while busy must be rejected.
        assertFalse(tracker.beginInstall(moduleId))
        assertFalse(tracker.beginUninstall(moduleId))

        // Progress updates apply while INSTALLING.
        val finalizing = ModuleInstallProgress(phase = ModuleInstallPhase.FINALIZING, fraction = 1.0f)
        tracker.updateInstallProgress(moduleId, finalizing)
        assertEquals(finalizing, tracker.installProgressByModule.value[moduleId])

        // Even after installedIds flips to include moduleId (before finally runs), operation stays INSTALLING (never UNINSTALLING).
        simulatedInstalledIds = simulatedInstalledIds + moduleId
        assertTrue(moduleId in simulatedInstalledIds)
        assertEquals(ModuleBusyOperation.INSTALLING, tracker.busyModuleOperations.value[moduleId])

        // finish clears both maps cleanly.
        tracker.finish(moduleId)
        assertNull(tracker.busyModuleOperations.value[moduleId])
        assertNull(tracker.installProgressByModule.value[moduleId])

        // Late progress callbacks after finish must NOT resurrect cleared progress.
        tracker.updateInstallProgress(
            moduleId,
            ModuleInstallProgress(phase = ModuleInstallPhase.DOWNLOADING, fraction = 0.5f),
        )
        assertNull(tracker.installProgressByModule.value[moduleId])

        // Exception path in try/finally also clears both maps cleanly.
        assertTrue(tracker.beginInstall(moduleId))
        var caught = false
        try {
            tracker.updateInstallProgress(
                moduleId,
                ModuleInstallProgress(phase = ModuleInstallPhase.VERIFYING, fraction = 0.82f),
            )
            throw IllegalStateException("simulated install failure")
        } catch (_: IllegalStateException) {
            caught = true
        } finally {
            tracker.finish(moduleId)
        }
        assertTrue(caught)
        assertNull(tracker.busyModuleOperations.value[moduleId])
        assertNull(tracker.installProgressByModule.value[moduleId])
    }

    @Test
    fun busyTrackerUninstallSetsUninstallingWithoutProgressAndClearsOnFinish(): Unit {
        val tracker = ModuleBusyOperationTracker()
        val moduleId = "nmap"

        assertTrue(tracker.beginUninstall(moduleId))
        assertEquals(ModuleBusyOperation.UNINSTALLING, tracker.busyModuleOperations.value[moduleId])
        assertNull(tracker.installProgressByModule.value[moduleId])

        // Duplicate begin calls while uninstalling are rejected, and install progress updates are ignored.
        assertFalse(tracker.beginUninstall(moduleId))
        assertFalse(tracker.beginInstall(moduleId))
        tracker.updateInstallProgress(
            moduleId,
            ModuleInstallProgress(phase = ModuleInstallPhase.DOWNLOADING, fraction = 0.4f),
        )
        assertNull(tracker.installProgressByModule.value[moduleId])

        tracker.finish(moduleId)
        assertNull(tracker.busyModuleOperations.value[moduleId])
        assertNull(tracker.installProgressByModule.value[moduleId])
    }

    private fun writeTarGz(destination: File, entries: List<Pair<String, ByteArray>>) {
        GZIPOutputStream(destination.outputStream()).use { gzipOut ->
            TarArchiveOutputStream(gzipOut).use { tarOut ->
                tarOut.setLongFileMode(TarArchiveOutputStream.LONGFILE_POSIX)
                for ((name, bytes) in entries) {
                    val entry = TarArchiveEntry(name)
                    entry.size = bytes.size.toLong()
                    entry.mode = 0b110_100_100 // 0644
                    tarOut.putArchiveEntry(entry)
                    tarOut.write(bytes)
                    tarOut.closeArchiveEntry()
                }
                tarOut.finish()
            }
        }
    }

    private fun buildZipBytes(entries: Map<String, ByteArray>): ByteArray {
        val baos = ByteArrayOutputStream()
        ZipOutputStream(baos).use { zipOut ->
            for ((name, bytes) in entries) {
                zipOut.putNextEntry(ZipEntry(name))
                zipOut.write(bytes)
                zipOut.closeEntry()
            }
        }
        return baos.toByteArray()
    }

    private class ProgressFakeDownloader(
        private val payloads: Map<String, ByteArray>,
        private val reportTotalBytes: Boolean,
    ) : HttpsDownloader {
        override suspend fun downloadVerified(
            url: String,
            destinationFile: File,
            expectedSha256: String,
            maxBytes: Long,
            onProgress: (DownloadProgress) -> Unit,
        ): File {
            val bytes = payloads[url] ?: error("Unexpected download URL: $url")
            destinationFile.parentFile?.mkdirs()
            val total = if (reportTotalBytes) bytes.size.toLong() else null
            val half = (bytes.size / 2).coerceAtLeast(1)
            onProgress(DownloadProgress(bytesDownloaded = half.toLong(), totalBytes = total))
            destinationFile.writeBytes(bytes)
            onProgress(DownloadProgress(bytesDownloaded = bytes.size.toLong(), totalBytes = total))
            return destinationFile
        }
    }

    private class ScriptedBackend(
        private val outputLines: List<String>,
        private val exitCode: Int = 0,
    ) : ExecutionBackend {
        override val mode: ExecutionMode = ExecutionMode.PROOT

        override fun isAvailable(): Boolean = true

        override fun buildInvocation(command: List<String>, config: ExecutionConfig): ProcessInvocation =
            ProcessInvocation(command = command, environment = emptyMap())

        override fun execute(
            command: List<String>,
            config: ExecutionConfig,
            logStore: RingBufferLogStore?,
        ): Flow<ExecutionEvent> {
            val events = buildList {
                outputLines.forEachIndexed { idx, line ->
                    val logLine = LogLine(idx.toLong() + 1L, StreamType.STDOUT, line)
                    logStore?.append(logLine)
                    add(ExecutionEvent.Output(logLine))
                }
                add(ExecutionEvent.Exited(exitCode))
            }
            return flowOf(*events.toTypedArray())
        }

        override fun cancelAll() = Unit
    }

    companion object {
        private val TEST_LEGAL = ModuleLegal(
            licenseSpdx = "MIT",
            upstreamUrl = "https://example.org/project",
            licenseUrl = "https://example.org/project/LICENSE",
            distribution = LegalDistribution.RUNTIME_DOWNLOAD,
        )
    }
}

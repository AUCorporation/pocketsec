package com.aucorp.pocketsec.core.execution

import com.aucorp.pocketsec.AppContainer
import com.aucorp.pocketsec.core.ExecutionConfig
import com.aucorp.pocketsec.core.ExecutionMode
import com.aucorp.pocketsec.data.AssetReader
import com.aucorp.pocketsec.data.CatalogConstants
import com.aucorp.pocketsec.data.CatalogRepository
import com.aucorp.pocketsec.data.packages.StorageUsageCalculator
import com.aucorp.pocketsec.data.settings.AppSettings
import com.aucorp.pocketsec.data.settings.InMemorySettingsRepository
import com.aucorp.pocketsec.domain.ModuleCategory
import com.aucorp.pocketsec.domain.model.InstallSource
import com.aucorp.pocketsec.domain.model.LegalDistribution
import com.aucorp.pocketsec.domain.model.ModuleLegal
import com.aucorp.pocketsec.domain.model.ToolExecutionMode
import com.aucorp.pocketsec.domain.model.ToolManifest
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Runnable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.emptyFlow
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotSame
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlin.coroutines.CoroutineContext

class StreamCoalescingAndIoPerformanceTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    private class RecordingDispatcher(
        private val delegate: CoroutineDispatcher,
    ) : CoroutineDispatcher() {
        val dispatchCount = AtomicInteger(0)

        override fun dispatch(context: CoroutineContext, block: Runnable) {
            dispatchCount.incrementAndGet()
            delegate.dispatch(context, block)
        }
    }

    @Test
    fun ringBufferLogStoreTracksIsEmptyRevisionAndCachesImmutableSnapshots(): Unit {
        val store = RingBufferLogStore(maxLines = 3)
        assertTrue(store.isEmpty())
        assertEquals(0L, store.revision())

        val emptySnap1 = store.snapshot()
        val emptySnap2 = store.snapshot()
        assertSame("Unchanged empty store should reuse cached snapshot reference", emptySnap1, emptySnap2)

        store.append(LogLine(1L, StreamType.STDOUT, "one"))
        assertFalse(store.isEmpty())
        val revAfterAppend = store.revision()
        assertTrue(revAfterAppend > 0L)

        val snap1 = store.snapshot()
        val snap2 = store.snapshot()
        assertSame("Unchanged non-empty store should reuse cached snapshot reference", snap1, snap2)
        assertNotSame(emptySnap1, snap1)
        assertEquals(listOf("one"), snap1.map { it.text })

        // Upsert transient invalidates cache & bumps revision while updating in place.
        val insertedTransient = store.upsertTransient(LogLine(2L, StreamType.STDOUT, "10%"))
        val revAfterTransientInsert = store.revision()
        assertTrue(revAfterTransientInsert > revAfterAppend)
        val snapTransient1 = store.snapshot()
        assertNotSame(snap1, snapTransient1)

        val updatedTransient = store.upsertTransient(LogLine(3L, StreamType.STDOUT, "50%"))
        assertEquals(insertedTransient.sequenceId, updatedTransient.sequenceId)
        val revAfterTransientUpdate = store.revision()
        assertTrue(revAfterTransientUpdate > revAfterTransientInsert)
        val snapTransient2 = store.snapshot()
        assertNotSame(snapTransient1, snapTransient2)
        assertEquals(listOf("one", "50%"), snapTransient2.map { it.text })

        // FIFO eviction via appendAll keeps maxLines intact and bumps revision.
        store.appendAll(
            listOf(
                LogLine(4L, StreamType.STDOUT, "three"),
                LogLine(5L, StreamType.STDOUT, "four"),
                LogLine(6L, StreamType.STDOUT, "five"),
            )
        )
        assertTrue(store.revision() > revAfterTransientUpdate)
        assertEquals(3, store.size())
        assertEquals(2L, store.totalDropped())
        val evictedSnap = store.snapshot()
        assertEquals(listOf("three", "four", "five"), evictedSnap.map { it.text })
        assertSame(evictedSnap, store.snapshot())

        // Clear resets buffer and invalidates snapshot.
        val revBeforeClear = store.revision()
        store.clear()
        assertTrue(store.isEmpty())
        assertEquals(0, store.size())
        assertEquals(0L, store.totalDropped())
        assertTrue(store.revision() > revBeforeClear)
        val clearedSnap = store.snapshot()
        assertNotSame(evictedSnap, clearedSnap)
        assertTrue(clearedSnap.isEmpty())
    }

    @Test
    fun catalogRepositoryCachesAssetsPerInstanceAndDispatchesAsyncOnIo(): Unit = runTest {
        val assetsDir = resolveAssetsDir()
        val readsByPath = ConcurrentHashMap<String, AtomicInteger>()
        val countingReader = object : AssetReader {
            override fun readText(assetPath: String): String {
                readsByPath.computeIfAbsent(assetPath) { AtomicInteger(0) }.incrementAndGet()
                return File(assetsDir, assetPath).readText(Charsets.UTF_8)
            }
        }

        val repo = CatalogRepository(countingReader)
        val ioDispatcher = RecordingDispatcher(StandardTestDispatcher(testScheduler))

        val index1 = repo.loadIndexAsync(ioDispatcher = ioDispatcher)
        val index2 = repo.loadIndexAsync(ioDispatcher = ioDispatcher)
        assertEquals(index1, index2)
        assertEquals(1, readsByPath[CatalogConstants.CATALOG_INDEX_PATH]?.get())

        val nmap1 = repo.loadManifestAsync("nmap", ioDispatcher = ioDispatcher)
        val nmap2 = repo.loadManifestAsync("nmap", ioDispatcher = ioDispatcher)
        assertEquals(nmap1, nmap2)
        assertEquals(1, readsByPath["${CatalogConstants.CATALOG_DIR}nmap.json"]?.get())

        val all1 = repo.loadAllManifestsAsync(ioDispatcher = ioDispatcher)
        val all2 = repo.loadAllManifestsAsync(ioDispatcher = ioDispatcher)
        assertEquals(all1.size, all2.size)
        assertEquals(1, readsByPath["${CatalogConstants.CATALOG_DIR}nmap.json"]?.get())
        assertEquals(1, readsByPath["${CatalogConstants.CATALOG_DIR}ssh.json"]?.get())

        val guide1 = repo.loadGuideAsync(nmap1.guidePath, ioDispatcher = ioDispatcher)
        val guide2 = repo.loadGuideAsync(nmap1.guidePath, ioDispatcher = ioDispatcher)
        assertEquals(guide1, guide2)
        assertEquals(1, readsByPath[nmap1.guidePath]?.get())

        val thirdParty1 = repo.loadThirdPartyLicensesAsync(ioDispatcher = ioDispatcher)
        val thirdParty2 = repo.loadThirdPartyLicensesAsync(ioDispatcher = ioDispatcher)
        assertEquals(thirdParty1, thirdParty2)
        assertEquals(1, readsByPath[CatalogConstants.THIRD_PARTY_LICENSES_PATH]?.get())

        val licenseFile = CatalogConstants.BUNDLED_LICENSE_FILES.first()
        val license1 = repo.loadBundledLicenseTextAsync(licenseFile, ioDispatcher = ioDispatcher)
        val license2 = repo.loadBundledLicenseTextAsync(licenseFile, ioDispatcher = ioDispatcher)
        assertEquals(license1, license2)
        assertEquals(1, readsByPath["${CatalogConstants.LICENSES_DIR}$licenseFile"]?.get())

        assertTrue("Expected async CatalogRepository methods to dispatch on injected dispatcher", ioDispatcher.dispatchCount.get() >= 12)

        // Separate CatalogRepository instance keeps an isolated cache.
        val secondRepo = CatalogRepository(countingReader)
        secondRepo.loadIndex()
        assertEquals(2, readsByPath[CatalogConstants.CATALOG_INDEX_PATH]?.get())
    }

    @Test
    fun outputArchiverPopulatesPreSplitPreviewLinesAndDispatchesAsyncOnIo(): Unit = runTest {
        val logsDir = tempFolder.newFolder("logs-perf")
        val archiver = OutputArchiver(logsDir)
        val ioDispatcher = RecordingDispatcher(StandardTestDispatcher(testScheduler))

        val manyLines = (1..1_700).map { idx ->
            LogLine(timestampMs = idx.toLong(), stream = StreamType.STDOUT, text = "finding-$idx")
        }
        val txtFile = archiver.exportTxtAsync(
            toolId = "nmap",
            lines = manyLines,
            timestampMs = 1000L,
            ioDispatcher = ioDispatcher,
        )
        val xmlFile = archiver.exportXmlAsync(
            toolId = "ffuf",
            lines = listOf(LogLine(1L, StreamType.STDOUT, "ok")),
            timestampMs = 2000L,
            ioDispatcher = ioDispatcher,
        )
        assertTrue(txtFile.isFile)
        assertTrue(xmlFile.isFile)

        val listed = archiver.listArchivesAsync(ioDispatcher = ioDispatcher)
        assertEquals(2, listed.size)

        // Default 1,500-line cap populates pre-split lines matching content.
        val boundedPreview = archiver.readArchivePreviewAsync(
            fileName = txtFile.name,
            ioDispatcher = ioDispatcher,
        )
        assertTrue(boundedPreview.truncated)
        assertEquals(OutputArchiver.DEFAULT_PREVIEW_MAX_LINES, boundedPreview.lineCount)
        assertEquals(OutputArchiver.DEFAULT_PREVIEW_MAX_LINES, boundedPreview.lines.size)
        assertEquals(boundedPreview.content.trimEnd('\n'), boundedPreview.lines.joinToString("\n"))

        // Byte-capped preview keeps lines synchronized with truncated content.
        val bytePreview = archiver.readArchivePreviewAsync(
            fileName = txtFile.name,
            maxBytes = 128,
            maxLines = 1_500,
            ioDispatcher = ioDispatcher,
        )
        assertTrue(bytePreview.truncated)
        assertEquals(bytePreview.lineCount, bytePreview.lines.size)
        assertTrue(bytePreview.content.toByteArray(Charsets.UTF_8).size <= 128)
        assertEquals(bytePreview.content.trimEnd('\n'), bytePreview.lines.joinToString("\n"))

        // CRLF file strips stray CR in pre-split lines while keeping raw content intact.
        val crlfFile = File(logsDir, "crlf_3000.txt").apply {
            writeText("alpha\r\nbeta\r\ngamma", Charsets.UTF_8)
        }
        val crlfPreview = archiver.readArchivePreviewAsync(
            fileName = crlfFile.name,
            ioDispatcher = ioDispatcher,
        )
        assertFalse(crlfPreview.truncated)
        assertEquals(3, crlfPreview.lineCount)
        assertEquals(listOf("alpha", "beta", "gamma"), crlfPreview.lines)
        assertEquals("alpha\r\nbeta\r\ngamma", crlfPreview.content)

        // Empty file produces empty lines list.
        val emptyFile = File(logsDir, "empty_4000.txt").apply { writeText("", Charsets.UTF_8) }
        val emptyPreview = archiver.readArchivePreviewAsync(
            fileName = emptyFile.name,
            ioDispatcher = ioDispatcher,
        )
        assertFalse(emptyPreview.truncated)
        assertEquals(0, emptyPreview.lineCount)
        assertTrue(emptyPreview.lines.isEmpty())
        assertEquals("", emptyPreview.content)

        assertTrue(archiver.deleteArchiveAsync(xmlFile.name, ioDispatcher = ioDispatcher))
        val clearedCount = archiver.clearAllArchivesAsync(ioDispatcher = ioDispatcher)
        assertEquals(3, clearedCount)
        assertTrue("Expected OutputArchiver async calls to dispatch on injected dispatcher", ioDispatcher.dispatchCount.get() >= 9)
    }

    @Test
    fun storageUsageCalculatorAsyncDispatchesOnIoAndMatchesSync(): Unit = runTest {
        val rootfsDir = tempFolder.newFolder("rootfs-storage-async")
        val logsDir = tempFolder.newFolder("logs-storage-async")
        File(rootfsDir, "usr/bin").mkdirs()
        File(rootfsDir, "usr/bin/demo").writeBytes(ByteArray(1_024) { 1 })
        File(logsDir, "nmap_1000.txt").writeText("scan output\n", Charsets.UTF_8)

        val ioDispatcher = RecordingDispatcher(StandardTestDispatcher(testScheduler))
        val expected = StorageUsageCalculator.calculateBreakdown(
            rootfsDir = rootfsDir,
            logsDir = logsDir,
            installedModules = emptyList(),
        )
        val actual = StorageUsageCalculator.calculateBreakdownAsync(
            rootfsDir = rootfsDir,
            logsDir = logsDir,
            installedModules = emptyList(),
            ioDispatcher = ioDispatcher,
        )

        assertTrue(ioDispatcher.dispatchCount.get() >= 1)
        assertEquals(expected, actual)
        assertTrue(actual.totalAppManagedBytes >= 1_024L)
    }

    @Test
    fun interactiveToolSessionManagerCoalescesHighSpeedBurstWithoutLosingFinalLinesAndUpdatesReadinessImmediately(): Unit =
        runBlocking {
            assertEquals(33L, InteractiveToolSessionManager.DEFAULT_FLUSH_INTERVAL_MS)
            assertEquals(64, InteractiveToolSessionManager.BURST_FLUSH_LINE_THRESHOLD)
            assertEquals(33L, TerminalSessionManager.DEFAULT_FLUSH_INTERVAL_MS)
            assertEquals(64, TerminalSessionManager.BURST_FLUSH_LINE_THRESHOLD)

            val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
            val rootfsDir = tempFolder.newFolder("rootfs-burst")
            val logsDir = tempFolder.newFolder("logs-burst")
            val archiver = OutputArchiver(logsDir)

            val handle = BurstFakePtyHandle()
            val bridge = BurstFakePtyBridge(handle)
            val backend = BurstFakeBackend()

            val boundedMaxLines = 250
            // Deliberately huge ticker (5 s) proves burst-threshold flush, instant readiness/ECHO,
            // and zero-data-loss final flush do NOT wait for the periodic ticker.
            val manager = InteractiveToolSessionManager(
                scope = scope,
                backendProvider = { backend },
                rootfsDir = rootfsDir,
                outputArchiver = archiver,
                ptyBridge = bridge,
                ioDispatcher = Dispatchers.IO,
                flushIntervalMs = 5_000L,
                maxLines = boundedMaxLines,
                terminateGraceMs = 150L,
            )

            try {
                manager.start(
                    manifest = sshManifest(),
                    argv = listOf("ssh", "demo@10.10.10.10"),
                    displayCommand = "ssh demo@10.10.10.10",
                )
                awaitCondition("Session failed to start") { manager.state.value.isRunning }

                // 1. Instant readiness & ECHO-off update without waiting for 5 s flush ticker.
                handle.echoDisabled.set(true)
                handle.pushOutput("demo@10.10.10.10's password: ")
                awaitCondition("Readiness and isEchoDisabled must update immediately", timeoutMs = 1_500L) {
                    manager.state.value.isEchoDisabled &&
                        manager.state.value.readiness == TerminalReadiness.READY &&
                        manager.state.value.canOpenTerminal
                }

                // 2. High-speed burst of 2,500 lines triggers burst-threshold flush well under 5 s
                // and keeps RingBuffer bounded to maxLines.
                handle.echoDisabled.set(false)
                val burstPayload = buildString(2_500 * 16) {
                    for (i in 1..2_500) {
                        append("burst-line-").append(i).append('\n')
                    }
                }
                handle.pushOutput(burstPayload)
                awaitCondition("Burst flush should publish lines before 5 s ticker", timeoutMs = 1_500L) {
                    manager.state.value.lines.size == boundedMaxLines &&
                        manager.state.value.totalDroppedLines > 0L
                }

                // 3. Emit final sentinel line (< 64 lines after last burst) and exit naturally;
                // zero-data-loss final flush must capture both the final line and exit diagnostic.
                handle.pushOutput("final-sentinel-line-2501\n")
                handle.finishWithExitCode(0)

                awaitCondition("Session exit and final zero-data-loss flush did not complete", timeoutMs = 2_000L) {
                    !manager.state.value.isRunning &&
                        manager.state.value.exitCode == 0 &&
                        manager.state.value.readiness == TerminalReadiness.ENDED
                }

                val finalLines = manager.state.value.lines
                assertTrue("Ring buffer cap must be respected", finalLines.size <= boundedMaxLines)
                assertTrue(
                    "Final burst line before exit must not be dropped",
                    finalLines.any { it.text == "final-sentinel-line-2501" },
                )
                assertTrue(
                    "Exit diagnostic line must be flushed on exit",
                    finalLines.any { it.text.contains("Process exited with code 0") },
                )
            } finally {
                manager.terminate()
                scope.cancel()
            }
        }

    @Test
    fun concurrentBurstFlushesClearOutputAndExitNeverDropOrResurrectLines(): Unit =
        runBlocking {
            val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
            val rootfsDir = tempFolder.newFolder("rootfs-flush-race")
            val logsDir = tempFolder.newFolder("logs-flush-race")
            val archiver = OutputArchiver(logsDir)

            val handle = BurstFakePtyHandle()
            val bridge = BurstFakePtyBridge(handle)
            val backend = BurstFakeBackend()

            // Fast 5 ms ticker actively races with burst flushes and clearOutput().
            val manager = InteractiveToolSessionManager(
                scope = scope,
                backendProvider = { backend },
                rootfsDir = rootfsDir,
                outputArchiver = archiver,
                ptyBridge = bridge,
                ioDispatcher = Dispatchers.IO,
                flushIntervalMs = 5L,
                maxLines = 300,
                terminateGraceMs = 150L,
            )

            try {
                manager.start(
                    manifest = sshManifest(),
                    argv = listOf("ssh", "demo@10.10.10.10"),
                    displayCommand = "ssh demo@10.10.10.10",
                )
                awaitCondition("Session failed to start") { manager.state.value.isRunning }

                // Emit rapid pre-clear bursts while the 5 ms flusher is running.
                val preClearPayload = buildString {
                    for (i in 1..400) {
                        append("pre-clear-").append(i).append('\n')
                    }
                }
                handle.pushOutput(preClearPayload)
                awaitCondition("Expected pre-clear burst lines to flush") {
                    manager.state.value.lines.any { it.text == "pre-clear-400" }
                }

                // Clear output once pre-clear stream is drained; flusher must NEVER resurrect cleared lines.
                manager.clearOutput()
                assertTrue("clearOutput must immediately empty UI lines", manager.state.value.lines.isEmpty())
                delay(40L)
                assertTrue(
                    "In-flight periodic flusher must never resurrect lines cleared by clearOutput()",
                    manager.state.value.lines.isEmpty(),
                )

                // Emit post-clear burst + final line and exit immediately while flusher is active.
                val postClearPayload = buildString {
                    for (i in 1..150) {
                        append("post-clear-").append(i).append('\n')
                    }
                    append("final-after-clear\n")
                }
                handle.pushOutput(postClearPayload)
                handle.finishWithExitCode(0)

                awaitCondition("Session exit did not complete cleanly", timeoutMs = 2_000L) {
                    !manager.state.value.isRunning &&
                        manager.state.value.exitCode == 0 &&
                        manager.state.value.readiness == TerminalReadiness.ENDED
                }

                val finalLines = manager.state.value.lines
                assertFalse(
                    "Cleared pre-clear lines must never reappear after subsequent flushes",
                    finalLines.any { it.text.startsWith("pre-clear-") },
                )
                assertTrue(
                    "Final post-clear line before exit must be preserved",
                    finalLines.any { it.text == "final-after-clear" },
                )
                assertTrue(
                    "Exit diagnostic must be preserved after flusherJob.cancelAndJoin()",
                    finalLines.any { it.text.contains("Process exited with code 0") },
                )
            } finally {
                manager.terminate()
                scope.cancel()
            }
        }

    @Test
    fun observeExecutionModeChangesCatchesImmediateModeSwitchBeforeSubscription(): Unit = runTest {
        val pausedDispatcher = StandardTestDispatcher(testScheduler)
        val pausedScope = CoroutineScope(SupervisorJob() + pausedDispatcher)
        val observed = ArrayList<ExecutionMode>()

        try {
            // Case 1: Mode switches immediately AFTER observeExecutionModeChanges() returns
            // but BEFORE the launched collector runs on pausedDispatcher.
            val repoWithEarlySwitch = InMemorySettingsRepository(AppSettings(executionMode = ExecutionMode.ROOT))
            val earlyJob = AppContainer.observeExecutionModeChanges(pausedScope, repoWithEarlySwitch) { mode ->
                observed.add(mode)
            }
            repoWithEarlySwitch.setExecutionMode(ExecutionMode.PROOT)
            testScheduler.advanceUntilIdle()

            assertEquals(
                "Mode switch occurring before coroutine subscription must not be dropped",
                listOf(ExecutionMode.PROOT),
                observed,
            )
            earlyJob.cancel()

            // Case 2: No change before subscription does NOT trigger a spurious initial callback,
            // while subsequent mode switches do trigger cleanly.
            val observedNormal = ArrayList<ExecutionMode>()
            val normalRepo = InMemorySettingsRepository(AppSettings(executionMode = ExecutionMode.PROOT))
            val normalJob = AppContainer.observeExecutionModeChanges(pausedScope, normalRepo) { mode ->
                observedNormal.add(mode)
            }
            testScheduler.advanceUntilIdle()
            assertTrue("Unchanged initial state must not invoke onModeChanged", observedNormal.isEmpty())

            normalRepo.setExecutionMode(ExecutionMode.ROOT)
            testScheduler.advanceUntilIdle()
            assertEquals(listOf(ExecutionMode.ROOT), observedNormal)
            normalJob.cancel()
        } finally {
            pausedScope.cancel()
        }
    }

    private suspend fun awaitCondition(
        failureMessage: String,
        timeoutMs: Long = 3_000L,
        predicate: () -> Boolean,
    ) {
        withTimeout(timeoutMs) {
            while (!predicate()) {
                delay(10L)
            }
        }
        assertTrue(failureMessage, predicate())
    }

    private fun sshManifest(): ToolManifest = ToolManifest(
        id = "ssh",
        name = "SSH Client",
        executionMode = ToolExecutionMode.INTERACTIVE,
        category = ModuleCategory.NETWORK,
        binary = "ssh",
        installSource = InstallSource.ALPINE_APK,
        packages = listOf("openssh-client"),
        estimatedSizeMb = 4.0,
        guidePath = "guides/ssh.md",
        legal = ModuleLegal(
            licenseSpdx = "BSD-2-Clause",
            upstreamUrl = "https://www.openssh.com/",
            licenseUrl = "https://github.com/openssh/openssh-portable/blob/master/LICENCE",
            distribution = LegalDistribution.RUNTIME_DOWNLOAD,
        ),
        parameters = emptyList(),
    )

    private class BurstFakePtyHandle : PtyProcessHandle {
        override val pid: Int = 9001
        val echoDisabled = AtomicBoolean(false)

        private val outputQueue = LinkedBlockingQueue<ByteArray>()
        private val closed = AtomicBoolean(false)
        private val exitCode = AtomicInteger(-1)
        private val eofSentinel = ByteArray(0)
        private var pendingChunk: ByteArray? = null
        private var pendingOffset: Int = 0

        fun pushOutput(text: String) {
            outputQueue.offer(text.toByteArray(Charsets.UTF_8))
        }

        fun finishWithExitCode(code: Int) {
            exitCode.set(code)
            outputQueue.offer(eofSentinel)
        }

        override fun read(buffer: ByteArray, offset: Int, length: Int): Int {
            var active = pendingChunk
            if (active == null) {
                if (closed.get() && outputQueue.isEmpty()) return -1
                val next = outputQueue.take()
                if (next === eofSentinel) return -1
                active = next
                pendingChunk = active
                pendingOffset = 0
            }
            val remaining = active.size - pendingOffset
            val copyLen = minOf(length, remaining)
            System.arraycopy(active, pendingOffset, buffer, offset, copyLen)
            pendingOffset += copyLen
            if (pendingOffset >= active.size) {
                pendingChunk = null
                pendingOffset = 0
            }
            return copyLen
        }

        override fun write(buffer: ByteArray, offset: Int, length: Int): Int = length

        override fun setWindowSize(rows: Int, cols: Int): Boolean = true

        override fun isEchoDisabled(): Boolean = echoDisabled.get()

        override fun signalProcessGroup(signal: Int): Boolean {
            if (exitCode.get() < 0) {
                exitCode.set(128 + signal)
            }
            return true
        }

        override fun waitFor(noHang: Boolean): Int {
            val code = exitCode.get()
            if (code >= 0) return code
            return if (noHang) -1 else 0
        }

        override fun closeMaster() {
            if (closed.compareAndSet(false, true)) {
                outputQueue.offer(eofSentinel)
            }
        }
    }

    private class BurstFakePtyBridge(
        private val handle: PtyProcessHandle,
    ) : PtyProcessBridge {
        override fun spawn(
            executablePath: String,
            argv: List<String>,
            environment: Map<String, String>,
            workingDirectory: File?,
            rows: Int,
            cols: Int,
        ): PtyProcessHandle = handle
    }

    private class BurstFakeBackend : ExecutionBackend {
        override val mode: ExecutionMode = ExecutionMode.PROOT
        override fun isAvailable(): Boolean = true
        override fun buildInvocation(command: List<String>, config: ExecutionConfig): ProcessInvocation =
            ProcessInvocation(command = command)

        override fun execute(
            command: List<String>,
            config: ExecutionConfig,
            logStore: RingBufferLogStore?,
        ): Flow<ExecutionEvent> = emptyFlow()

        override fun cancelAll() = Unit
    }

    private companion object {
        fun resolveAssetsDir(): File {
            val candidates = listOf(
                File("src/main/assets"),
                File("app/src/main/assets"),
            )
            return candidates.firstOrNull { it.isDirectory }
                ?: error("Unable to locate app/src/main/assets from ${File(".").absolutePath}")
        }
    }
}

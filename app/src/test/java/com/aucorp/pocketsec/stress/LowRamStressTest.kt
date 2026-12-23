package com.aucorp.pocketsec.stress

import com.aucorp.pocketsec.AppContainer
import com.aucorp.pocketsec.core.ExecutionConfig
import com.aucorp.pocketsec.core.ExecutionMode
import com.aucorp.pocketsec.core.execution.ExecutionBackend
import com.aucorp.pocketsec.core.execution.ExecutionEvent
import com.aucorp.pocketsec.core.execution.LogLine
import com.aucorp.pocketsec.core.execution.OutputArchiver
import com.aucorp.pocketsec.core.execution.ProcessInvocation
import com.aucorp.pocketsec.core.execution.RingBufferLogStore
import com.aucorp.pocketsec.core.execution.StreamType
import com.aucorp.pocketsec.core.execution.TerminalSessionManager
import com.aucorp.pocketsec.data.settings.AppSettings
import com.aucorp.pocketsec.data.settings.InMemorySettingsRepository
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.emptyFlow
import kotlinx.coroutines.joinAll
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

class LowRamStressTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    @Test
    fun ringBufferHoldsStrict2000CapAndMonotonicIdsUnder50kBurst() {
        val store = RingBufferLogStore(maxLines = 2_000)
        val producerThreads = 6
        val linesPerProducer = 10_000 // 60,000 total lines
        val executor = Executors.newFixedThreadPool(producerThreads)
        val doneLatch = CountDownLatch(producerThreads)

        try {
            for (worker in 0 until producerThreads) {
                executor.submit {
                    try {
                        for (i in 1..linesPerProducer) {
                            store.append(
                                LogLine(
                                    timestampMs = i.toLong(),
                                    stream = StreamType.STDOUT,
                                    text = "worker-$worker-line-$i",
                                )
                            )
                        }
                    } finally {
                        doneLatch.countDown()
                    }
                }
            }
            assertTrue("Producers did not finish in time", doneLatch.await(15, TimeUnit.SECONDS))
        } finally {
            executor.shutdownNow()
        }

        assertEquals(2_000, store.size())
        assertEquals(58_000L, store.totalDropped())

        val snapshot = store.snapshot()
        assertEquals(2_000, snapshot.size)
        val ids = snapshot.map { it.sequenceId }
        assertEquals("Every retained sequenceId must be unique", 2_000, ids.toSet().size)
        assertTrue(
            "Every retained sequenceId must be strictly increasing",
            snapshot.zipWithNext { a, b -> a.sequenceId < b.sequenceId }.all { it },
        )
    }

    @Test
    fun terminalSessionHandles50kHighSpeedLinesWithStrict2000CapAndZeroDeadlock() = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val rootfsDir = tempFolder.newFolder("rootfs-50k")
        val logsDir = tempFolder.newFolder("logs-50k")

        val manager = TerminalSessionManager(
            scope = scope,
            backendProvider = { LocalShellBackend() },
            rootfsDir = rootfsDir,
            outputArchiver = OutputArchiver(logsDir),
            ioDispatcher = Dispatchers.IO,
            flushIntervalMs = 20L,
            maxLines = 2_000,
        )

        try {
            manager.startIfNeeded()
            awaitCondition("Terminal did not enter running state") {
                manager.state.value.isRunning && manager.hasLiveProcess()
            }

            manager.sendCommand(
                "awk 'BEGIN { for (i = 1; i <= 50000; i++) printf \"stress-line-%d\\n\", i; print \"STRESS_END\" }'"
            )
            awaitCondition("50k stress stream marker did not arrive in time", timeoutMs = 15_000L) {
                manager.state.value.lines.any { it.text == "STRESS_END" }
            }

            val state = manager.state.value
            assertEquals(2_000, state.lines.size)
            assertTrue(
                "Expected >= 48,000 dropped lines, got ${state.totalDroppedLines}",
                state.totalDroppedLines >= 48_000L,
            )
            assertEquals("STRESS_END", state.lines.last().text)
            assertTrue(
                "All terminal sequenceIds must be strictly monotonic",
                state.lines.zipWithNext { a, b -> a.sequenceId < b.sequenceId }.all { it },
            )

            manager.stop()
            assertFalse(manager.state.value.isRunning)
            assertFalse(manager.hasLiveProcess())
        } finally {
            manager.stop()
            scope.cancel()
        }
    }

    @Test
    fun outputArchiverTruncates5MbLogSafelyWithinBoundedLimits() {
        val logsDir = tempFolder.newFolder("logs-5mb")
        val bigFile = File(logsDir, "nmap_stress.txt")

        // Generate ~5.5 MB (60,000 lines x ~92 bytes each).
        val lineSuffix = "A".repeat(72)
        bigFile.bufferedWriter(Charsets.UTF_8).use { writer ->
            for (i in 1..60_000) {
                writer.write("[1700000] [STDOUT] ")
                writer.write(lineSuffix)
                writer.write(i.toString())
                writer.newLine()
            }
        }
        assertTrue(
            "Expected generated test log >= 5 MiB, got ${bigFile.length()}",
            bigFile.length() >= 5L * 1024L * 1024L,
        )

        val archiver = OutputArchiver(logsDir)
        val preview = archiver.readArchivePreview(bigFile.name)

        assertTrue("5 MB archive preview must be truncated", preview.truncated)
        assertTrue(
            "Expected lineCount <= 1,500, got ${preview.lineCount}",
            preview.lineCount <= OutputArchiver.DEFAULT_PREVIEW_MAX_LINES,
        )
        assertTrue(
            "Preview bytes must stay bounded within 128 KB cap",
            preview.content.toByteArray(Charsets.UTF_8).size <= OutputArchiver.DEFAULT_PREVIEW_MAX_BYTES + 512,
        )
        assertTrue(
            "Reported byteSize must reflect full file >= 5 MiB",
            preview.byteSize >= 5L * 1024L * 1024L,
        )
    }

    @Test
    fun concurrentStartRestartStopAndExecutionModeTransitionsLeaveZeroOrphans() = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val rootfsDir = tempFolder.newFolder("rootfs-chaos")
        val logsDir = tempFolder.newFolder("logs-chaos")
        val settingsRepo = InMemorySettingsRepository(AppSettings(executionMode = ExecutionMode.PROOT))

        val manager = TerminalSessionManager(
            scope = scope,
            backendProvider = { LocalShellBackend(settingsRepo.settings.value.executionMode) },
            rootfsDir = rootfsDir,
            outputArchiver = OutputArchiver(logsDir),
            ioDispatcher = Dispatchers.IO,
            flushIntervalMs = 20L,
        )

        val observerJob = AppContainer.observeExecutionModeChanges(scope, settingsRepo) {
            manager.stop()
        }

        try {
            withTimeout(15_000L) {
                for (round in 1..4) {
                    val jobs = listOf(
                        launch(Dispatchers.IO) { manager.startIfNeeded() },
                        launch(Dispatchers.IO) {
                            delay(15L)
                            manager.restart()
                        },
                        launch(Dispatchers.IO) {
                            delay(25L)
                            manager.sendControlC()
                        },
                        launch(Dispatchers.IO) {
                            delay(35L)
                            val nextMode = if (round % 2 == 0) ExecutionMode.PROOT else ExecutionMode.ROOT
                            settingsRepo.setExecutionMode(nextMode)
                        },
                        launch(Dispatchers.IO) {
                            delay(50L)
                            manager.stop()
                        },
                    )
                    jobs.joinAll()
                }

                observerJob.cancel()
                // Allow any already-dispatched fire-and-forget restart/ctrl-c tasks on scope
                // to finish acquiring sessionMutex before the final deterministic stop().
                delay(350L)
                manager.stop()
                delay(50L)
                manager.stop()
            }

            assertFalse("Terminal must not be running after final stop", manager.state.value.isRunning)
            assertFalse("No live shell process may remain after final stop", manager.hasLiveProcess())
        } finally {
            observerJob.cancel()
            manager.stop()
            scope.cancel()
        }
    }

    private suspend fun awaitCondition(
        failureMessage: String,
        timeoutMs: Long = 5_000L,
        predicate: () -> Boolean,
    ) {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            if (predicate()) return
            delay(25L)
        }
        assertTrue(failureMessage, predicate())
    }

    private class LocalShellBackend(
        override val mode: ExecutionMode = ExecutionMode.PROOT,
    ) : ExecutionBackend {
        override fun isAvailable(): Boolean = true

        override fun buildInvocation(command: List<String>, config: ExecutionConfig): ProcessInvocation {
            return ProcessInvocation(command = listOf("/bin/sh"))
        }

        override fun execute(
            command: List<String>,
            config: ExecutionConfig,
            logStore: RingBufferLogStore?,
        ): Flow<ExecutionEvent> = emptyFlow()

        override fun cancelAll() = Unit
    }
}

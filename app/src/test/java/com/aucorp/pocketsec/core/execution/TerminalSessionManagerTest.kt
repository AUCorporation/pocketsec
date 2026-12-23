package com.aucorp.pocketsec.core.execution

import com.aucorp.pocketsec.AppContainer
import com.aucorp.pocketsec.core.ExecutionConfig
import com.aucorp.pocketsec.core.ExecutionMode
import com.aucorp.pocketsec.data.settings.AppSettings
import com.aucorp.pocketsec.data.settings.InMemorySettingsRepository
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.emptyFlow
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

class TerminalSessionManagerTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    @Test
    fun runsInteractiveShellStreamsOutputNavigatesHistoryRestartsOnCtrlCEofSavesAndStops() = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val rootfsDir = tempFolder.newFolder("rootfs")
        val logsDir = tempFolder.newFolder("logs")
        val archiver = OutputArchiver(logsDir)

        val manager = TerminalSessionManager(
            scope = scope,
            backendProvider = { LocalShellBackend() },
            rootfsDir = rootfsDir,
            outputArchiver = archiver,
            ioDispatcher = Dispatchers.IO,
            flushIntervalMs = 20L,
            maxLines = 2_000,
        )

        try {
            manager.startIfNeeded()
            awaitCondition("Terminal did not enter running state") { manager.state.value.isRunning }

            // Execute command and confirm streamed stdout arrives.
            manager.sendCommand("echo hello-pocketsec-term")
            awaitCondition("Expected echoed output line") {
                manager.state.value.lines.any { it.stream == StreamType.STDOUT && it.text == "hello-pocketsec-term" }
            }

            // Command history navigation (up & down preserving unsent draft).
            manager.sendCommand("echo second-cmd")
            awaitCondition("Expected second command output") {
                manager.state.value.lines.any { it.stream == StreamType.STDOUT && it.text == "second-cmd" }
            }
            assertEquals(listOf("echo hello-pocketsec-term", "echo second-cmd"), manager.historySnapshot())
            assertEquals("echo second-cmd", manager.navigateHistoryUp("my-draft"))
            assertEquals("echo hello-pocketsec-term", manager.navigateHistoryUp("ignored"))
            assertEquals("echo second-cmd", manager.navigateHistoryDown())
            assertEquals("my-draft", manager.navigateHistoryDown())

            // Save log archive and verify file exists inside logsDir.
            val savedFile = manager.saveLog()
            assertTrue(savedFile.isFile)
            assertTrue(savedFile.name.startsWith("terminal_"))
            assertTrue(savedFile.readText(Charsets.UTF_8).contains("hello-pocketsec-term"))

            // Ctrl-L clear output flushes empty buffer immediately.
            manager.clearOutput()
            assertTrue(manager.state.value.lines.isEmpty())
            assertEquals(0L, manager.state.value.totalDroppedLines)

            // Ctrl-C terminates long-running foreground command and cleanly restarts fresh /bin/sh.
            val priorSessionId = manager.state.value.sessionId
            manager.sendCommand("exec sleep 30")
            delay(120L)
            manager.sendControlC()
            awaitCondition("Terminal should restart promptly after Ctrl-C") {
                val st = manager.state.value
                st.sessionId > priorSessionId && st.isRunning && manager.hasLiveProcess()
            }
            manager.sendCommand("echo alive-after-ctrlc")
            awaitCondition("Restarted shell must execute new commands") {
                manager.state.value.lines.any { it.stream == StreamType.STDOUT && it.text == "alive-after-ctrlc" }
            }

            // Ctrl-D closes stdin cleanly so /bin/sh exits with code 0.
            manager.sendEof()
            awaitCondition("Shell should exit cleanly after EOF") {
                !manager.state.value.isRunning && manager.state.value.lastExitCode == 0
            }

            // Restart and verify stop() shuts down cleanly without leaving a live process.
            manager.restart()
            awaitCondition("Shell should be running after restart") { manager.state.value.isRunning }
            manager.stop()
            assertFalse(manager.state.value.isRunning)
            assertFalse(manager.hasLiveProcess())
        } finally {
            manager.stop()
            scope.cancel()
        }
    }

    @Test
    fun enforcesBounded2000LineRingBufferUnderFloodOutput() = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val rootfsDir = tempFolder.newFolder("rootfs-flood")
        val logsDir = tempFolder.newFolder("logs-flood")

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
            awaitCondition("Terminal did not start") { manager.state.value.isRunning }

            manager.sendCommand("i=1; while [ \$i -le 2400 ]; do echo line-\$i; i=\$((i+1)); done; echo DONE_FLOOD")
            awaitCondition("Flood marker did not arrive", timeoutMs = 8_000L) {
                manager.state.value.lines.any { it.text == "DONE_FLOOD" }
            }

            val state = manager.state.value
            assertEquals(2_000, state.lines.size)
            assertTrue("Expected dropped lines > 400, got ${state.totalDroppedLines}", state.totalDroppedLines >= 400L)
            assertEquals("DONE_FLOOD", state.lines.last().text)
        } finally {
            manager.stop()
            scope.cancel()
        }
    }

    @Test
    fun executionModeChangeImmediatelyStopsActiveTerminalSession() = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val rootfsDir = tempFolder.newFolder("rootfs-mode")
        val logsDir = tempFolder.newFolder("logs-mode")
        val settingsRepo = InMemorySettingsRepository(AppSettings(executionMode = ExecutionMode.ROOT))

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
            manager.startIfNeeded()
            awaitCondition("Terminal did not start in ROOT mode") {
                manager.state.value.isRunning && manager.hasLiveProcess()
            }

            // Switching ROOT -> PROOT must immediately tear down the active shell session.
            settingsRepo.setExecutionMode(ExecutionMode.PROOT)
            awaitCondition("Active terminal should stop when ExecutionMode changes") {
                !manager.state.value.isRunning && !manager.hasLiveProcess()
            }
        } finally {
            observerJob.cancel()
            manager.stop()
            scope.cancel()
        }
    }

    @Test
    fun sendControlCAndStopNeverDeadlockWhenStdinPipeFills() = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val rootfsDir = tempFolder.newFolder("rootfs-pipe")
        val logsDir = tempFolder.newFolder("logs-pipe")

        val manager = TerminalSessionManager(
            scope = scope,
            backendProvider = { LocalShellBackend() },
            rootfsDir = rootfsDir,
            outputArchiver = OutputArchiver(logsDir),
            ioDispatcher = Dispatchers.IO,
            flushIntervalMs = 20L,
        )

        try {
            manager.startIfNeeded()
            awaitCondition("Terminal did not start") { manager.state.value.isRunning }

            // Start a command that stops reading stdin, then saturate the stdin pipe (> 64 KB).
            manager.sendCommand("exec sleep 30")
            delay(100L)
            val bigPayload = "echo " + "A".repeat(3_500)
            repeat(24) {
                manager.sendCommand(bigPayload)
            }
            delay(100L)

            // sendControlC must never deadlock even with blocked stdin writes.
            val priorSessionId = manager.state.value.sessionId
            withTimeout(4_000L) {
                manager.sendControlC()
                awaitCondition("Terminal should recover cleanly after Ctrl-C on saturated stdin") {
                    val st = manager.state.value
                    st.sessionId > priorSessionId && st.isRunning && manager.hasLiveProcess()
                }
                manager.sendCommand("echo unblocked-ok")
                awaitCondition("Recovered shell must respond to new commands") {
                    manager.state.value.lines.any { it.stream == StreamType.STDOUT && it.text == "unblocked-ok" }
                }
                manager.stop()
            }
            assertFalse(manager.state.value.isRunning)
            assertFalse(manager.hasLiveProcess())
        } finally {
            manager.stop()
            scope.cancel()
        }
    }

    private suspend fun awaitCondition(
        failureMessage: String,
        timeoutMs: Long = 4_000L,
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

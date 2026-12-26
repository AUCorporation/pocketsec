package com.aucorp.pocketsec.core.execution

import com.aucorp.pocketsec.core.ExecutionConfig
import com.aucorp.pocketsec.core.ExecutionMode
import com.aucorp.pocketsec.domain.ModuleCategory
import com.aucorp.pocketsec.domain.model.InstallSource
import com.aucorp.pocketsec.domain.model.LegalDistribution
import com.aucorp.pocketsec.domain.model.ModuleLegal
import com.aucorp.pocketsec.domain.model.ToolExecutionMode
import com.aucorp.pocketsec.domain.model.ToolManifest
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.emptyFlow
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.util.Collections
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

class InteractiveToolSessionManagerTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    @Test
    fun rendersIncompletePromptsSendsControlsProtectsMaskedSecretsAndArchivesLogs() = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val rootfsDir = tempFolder.newFolder("rootfs-interactive")
        val logsDir = tempFolder.newFolder("logs-interactive")
        val archiver = OutputArchiver(logsDir)
        val archiveCallbacks = AtomicInteger(0)

        val handle = FakePtyProcessHandle(pid = 4242)
        val fakeBridge = FakePtyProcessBridge(handle)
        val fakeBackend = RecordingBackend()

        val manager = InteractiveToolSessionManager(
            scope = scope,
            backendProvider = { fakeBackend },
            rootfsDir = rootfsDir,
            outputArchiver = archiver,
            ptyBridge = fakeBridge,
            ioDispatcher = Dispatchers.IO,
            flushIntervalMs = 20L,
            terminateGraceMs = 150L,
            onArchiveSaved = { archiveCallbacks.incrementAndGet() },
        )

        try {
            val manifest = sshManifest()
            manager.start(
                manifest = manifest,
                argv = listOf("ssh", "-l", "demo", "10.10.10.10"),
                displayCommand = "ssh -l demo 10.10.10.10",
                workingDirectory = "/work",
            )
            awaitCondition("Interactive session did not start") { manager.state.value.isRunning }

            assertEquals(true, fakeBackend.lastConfig?.interactivePty)
            assertEquals("ssh", manager.state.value.toolId)
            assertEquals("SSH Client", manager.state.value.toolName)
            assertEquals("ssh -l demo 10.10.10.10", manager.state.value.displayCommand)

            // 1. Incomplete host-key prompt (no trailing newline) appears immediately.
            handle.pushOutput("Are you sure you want to continue connecting (yes/no/[fingerprint])? ")
            awaitCondition("Fingerprint prompt did not appear") {
                manager.state.value.lines.any {
                    it.text == "Are you sure you want to continue connecting (yes/no/[fingerprint])? "
                }
            }

            // Send normal non-masked input ("yes") -> writes "yes\r" and records in history.
            manager.sendInputLine("yes", masked = false)
            awaitCondition("Expected 'yes\\r' written to PTY") {
                handle.writtenUtf8().contains("yes\r")
            }
            assertEquals(listOf("yes"), manager.historySnapshot())
            handle.pushOutput("yes\r\n")

            // 2. Auto isEchoDisabled == true password prompt.
            handle.echoDisabled.set(true)
            handle.pushOutput("demo@10.10.10.10's password: ")
            awaitCondition("Password prompt and echo-disabled flag did not propagate") {
                manager.state.value.isEchoDisabled &&
                    manager.state.value.lines.any { it.text == "demo@10.10.10.10's password: " }
            }

            val autoSecret = "SuperSecretAutoPass!99"
            manager.sendInputLine(autoSecret, masked = false)
            awaitCondition("Expected password written to PTY") {
                handle.writtenUtf8().contains("$autoSecret\r")
            }
            // Secret must NEVER appear in lines or history!
            assertFalse(manager.historySnapshot().contains(autoSecret))
            assertTrue(manager.state.value.lines.none { it.text.contains(autoSecret) })

            // Remote SSH accepts password, re-enables ECHO, emits shell prompt.
            handle.echoDisabled.set(false)
            handle.pushOutput("\r\nWelcome to lab-box\r\ndemo@lab:~$ ")
            awaitCondition("Shell prompt did not arrive") {
                !manager.state.value.isEchoDisabled &&
                    manager.state.value.lines.any { it.text == "demo@lab:~$ " }
            }

            // 3. Manual masked = true when echo is enabled still keeps secret out of history & logStore.
            val manualSecret = "ManualMaskedToken#77"
            manager.sendInputLine(manualSecret, masked = true)
            awaitCondition("Expected manual masked input written to PTY") {
                handle.writtenUtf8().contains("$manualSecret\r")
            }
            assertFalse(manager.historySnapshot().contains(manualSecret))
            assertTrue(manager.state.value.lines.none { it.text.contains(manualSecret) })

            // 4. Normal command + history navigation.
            manager.sendInputLine("whoami", masked = false)
            awaitCondition("Expected whoami written to PTY") {
                handle.writtenUtf8().contains("whoami\r")
            }
            assertEquals(listOf("yes", "whoami"), manager.historySnapshot())
            assertEquals("whoami", manager.navigateHistoryUp("draft-cmd"))
            assertEquals("yes", manager.navigateHistoryUp("ignored"))
            assertEquals("whoami", manager.navigateHistoryDown())
            assertEquals("draft-cmd", manager.navigateHistoryDown())

            // 5. Control helpers: Ctrl+C (0x03), Ctrl+D (0x04), Tab (0x09), Esc (0x1B).
            val beforeControlsSize = handle.writtenBytesSnapshot().size
            manager.sendControlC()
            manager.sendControlD()
            manager.sendTab()
            manager.sendEscape()
            awaitCondition("Expected all 4 control bytes written") {
                handle.writtenBytesSnapshot().size >= beforeControlsSize + 4
            }
            val controlSlice = handle.writtenBytesSnapshot().copyOfRange(beforeControlsSize, beforeControlsSize + 4)
            assertArrayEquals(byteArrayOf(0x03, 0x04, 0x09, 0x1B), controlSlice)

            // 6. Window resize forwards to PTY handle.
            manager.setWindowSize(rows = 40, cols = 120)
            awaitCondition("Window size update did not reach PTY handle") {
                handle.lastRows.get() == 40 && handle.lastCols.get() == 120
            }

            // 7. Save log verifies archived .txt exists, contains session output, and NEVER contains secrets.
            val savedFile = manager.saveLog()
            assertTrue(savedFile.isFile)
            assertTrue(savedFile.name.startsWith("ssh_"))
            assertTrue(savedFile.name.endsWith(".txt"))
            assertEquals(1, archiveCallbacks.get())
            val archivedText = savedFile.readText(Charsets.UTF_8)
            assertTrue(archivedText.contains("Welcome to lab-box"))
            assertFalse("Auto-masked secret must never appear in saved log", archivedText.contains(autoSecret))
            assertFalse("Manually masked secret must never appear in saved log", archivedText.contains(manualSecret))

            // 8. Clear output flushes immediately.
            manager.clearOutput()
            assertTrue(manager.state.value.lines.isEmpty())

            // 9. Clean normal exit closes stream and captures exit code without spurious SIGTERM.
            handle.completeNormally(exitCode = 0)
            awaitCondition("Session did not transition to exited cleanly") {
                !manager.state.value.isRunning && manager.state.value.exitCode == 0
            }
            assertTrue("Normal exit should not send SIGTERM", handle.receivedSignals.isEmpty())
            assertTrue("Master fd must be closed after exit", handle.closeMasterCount.get() >= 1)
        } finally {
            manager.terminate()
            scope.cancel()
        }
    }

    @Test
    fun terminateSignalsSigtermEscalatesToSigkillClosesMasterAndReapsCleanly() = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val rootfsDir = tempFolder.newFolder("rootfs-terminate")
        val logsDir = tempFolder.newFolder("logs-terminate")

        // Simulate a stubborn child that ignores SIGTERM and only exits upon SIGKILL.
        val stubbornHandle = FakePtyProcessHandle(
            pid = 9001,
            ignoreSigterm = true,
        )
        val fakeBridge = FakePtyProcessBridge(stubbornHandle)
        val fakeBackend = RecordingBackend()

        val manager = InteractiveToolSessionManager(
            scope = scope,
            backendProvider = { fakeBackend },
            rootfsDir = rootfsDir,
            outputArchiver = OutputArchiver(logsDir),
            ptyBridge = fakeBridge,
            ioDispatcher = Dispatchers.IO,
            flushIntervalMs = 20L,
            terminateGraceMs = 100L,
        )

        try {
            manager.start(
                manifest = sshManifest(),
                argv = listOf("ssh", "10.10.10.10"),
                displayCommand = "ssh 10.10.10.10",
            )
            awaitCondition("Stubborn session did not start") { manager.state.value.isRunning }

            manager.terminate()

            assertFalse("Session must not remain running after terminate()", manager.state.value.isRunning)
            assertTrue("Expected SIGTERM sent first", stubbornHandle.receivedSignals.contains(PtyProcessBridge.SIGTERM))
            assertTrue("Expected SIGKILL escalation when SIGTERM ignored", stubbornHandle.receivedSignals.contains(PtyProcessBridge.SIGKILL))
            assertTrue(
                "SIGTERM must precede SIGKILL",
                stubbornHandle.receivedSignals.indexOf(PtyProcessBridge.SIGTERM) <
                    stubbornHandle.receivedSignals.indexOf(PtyProcessBridge.SIGKILL),
            )
            assertTrue("Master fd must be closed on terminate()", stubbornHandle.closeMasterCount.get() >= 1)
            assertTrue("Child must be reaped via waitFor(noHang = false)", stubbornHandle.blockingWaitCalls.get() >= 1)
            assertTrue("Non-blocking waitFor must have been polled during grace window", stubbornHandle.noHangWaitCalls.get() >= 1)
            assertEquals(137, manager.state.value.exitCode)

            // Idempotent second terminate() must succeed cleanly without errors.
            manager.terminate()
            assertFalse(manager.state.value.isRunning)
        } finally {
            manager.terminate()
            scope.cancel()
        }
    }

    private fun sshManifest(): ToolManifest = ToolManifest(
        id = "ssh",
        name = "SSH Client",
        executionMode = ToolExecutionMode.INTERACTIVE,
        category = ModuleCategory.NETWORK,
        binary = "ssh",
        installSource = InstallSource.ALPINE_APK,
        packages = listOf("openssh-client-default"),
        estimatedSizeMb = 5.5,
        guidePath = "guides/ssh.md",
        legal = ModuleLegal(
            licenseSpdx = "SSH-OpenSSH",
            upstreamUrl = "https://www.openssh.com/",
            licenseUrl = "https://github.com/openssh/openssh-portable/blob/master/LICENCE",
            distribution = LegalDistribution.RUNTIME_DOWNLOAD,
        ),
        parameters = emptyList(),
    )

    private suspend fun awaitCondition(
        failureMessage: String,
        timeoutMs: Long = 4_000L,
        predicate: () -> Boolean,
    ) {
        withTimeout(timeoutMs) {
            while (!predicate()) {
                delay(15L)
            }
        }
        assertTrue(failureMessage, predicate())
    }

    private class RecordingBackend : ExecutionBackend {
        override val mode: ExecutionMode = ExecutionMode.PROOT

        @Volatile
        var lastConfig: ExecutionConfig? = null

        override fun isAvailable(): Boolean = true

        override fun buildInvocation(command: List<String>, config: ExecutionConfig): ProcessInvocation {
            lastConfig = config
            return ProcessInvocation(
                command = command,
                environment = mapOf("TERM" to if (config.interactivePty) "xterm" else "dumb"),
                clearEnvironment = true,
            )
        }

        override fun execute(
            command: List<String>,
            config: ExecutionConfig,
            logStore: RingBufferLogStore?,
        ): Flow<ExecutionEvent> = emptyFlow()

        override fun cancelAll() = Unit
    }

    private class FakePtyProcessBridge(
        private val handle: FakePtyProcessHandle,
    ) : PtyProcessBridge {
        override fun spawn(
            executablePath: String,
            argv: List<String>,
            environment: Map<String, String>,
            workingDirectory: File?,
            rows: Int,
            cols: Int,
        ): PtyProcessHandle {
            handle.lastRows.set(rows)
            handle.lastCols.set(cols)
            return handle
        }
    }

    private class FakePtyProcessHandle(
        override val pid: Int,
        private val ignoreSigterm: Boolean = false,
    ) : PtyProcessHandle {

        private val outputQueue = LinkedBlockingQueue<ByteArray>()
        private val writtenLock = Any()
        private val writtenStream = ByteArrayOutputStream()
        private val closed = AtomicBoolean(false)

        val echoDisabled = AtomicBoolean(false)
        val receivedSignals: MutableList<Int> = Collections.synchronizedList(mutableListOf())
        val closeMasterCount = AtomicInteger(0)
        val noHangWaitCalls = AtomicInteger(0)
        val blockingWaitCalls = AtomicInteger(0)
        val lastRows = AtomicInteger(0)
        val lastCols = AtomicInteger(0)

        @Volatile
        private var exitCode: Int? = null

        fun pushOutput(text: String) {
            outputQueue.offer(text.toByteArray(Charsets.UTF_8))
        }

        fun completeNormally(exitCode: Int) {
            this.exitCode = exitCode
            outputQueue.offer(EOF_SENTINEL)
        }

        fun writtenBytesSnapshot(): ByteArray = synchronized(writtenLock) {
            writtenStream.toByteArray()
        }

        fun writtenUtf8(): String = writtenBytesSnapshot().toString(Charsets.UTF_8)

        override fun read(buffer: ByteArray, offset: Int, length: Int): Int {
            if (closed.get()) return -1
            val chunk = try {
                outputQueue.take()
            } catch (_: InterruptedException) {
                return -1
            }
            if (chunk === EOF_SENTINEL || closed.get()) return -1
            val count = minOf(length, chunk.size)
            System.arraycopy(chunk, 0, buffer, offset, count)
            return count
        }

        override fun write(buffer: ByteArray, offset: Int, length: Int): Int {
            if (closed.get()) throw IOException("Closed")
            synchronized(writtenLock) {
                writtenStream.write(buffer, offset, length)
            }
            return length
        }

        override fun isEchoDisabled(): Boolean = echoDisabled.get()

        override fun setWindowSize(rows: Int, cols: Int): Boolean {
            lastRows.set(rows)
            lastCols.set(cols)
            return true
        }

        override fun signalProcessGroup(signal: Int): Boolean {
            receivedSignals.add(signal)
            if (signal == PtyProcessBridge.SIGTERM && !ignoreSigterm) {
                exitCode = 128 + signal
                outputQueue.offer(EOF_SENTINEL)
            } else if (signal == PtyProcessBridge.SIGKILL) {
                exitCode = 128 + signal
                outputQueue.offer(EOF_SENTINEL)
            }
            return true
        }

        override fun waitFor(noHang: Boolean): Int {
            if (noHang) {
                noHangWaitCalls.incrementAndGet()
                return exitCode ?: -1
            }
            blockingWaitCalls.incrementAndGet()
            while (exitCode == null) {
                Thread.sleep(10L)
            }
            return exitCode ?: 0
        }

        override fun closeMaster() {
            closeMasterCount.incrementAndGet()
            if (closed.compareAndSet(false, true)) {
                outputQueue.offer(EOF_SENTINEL)
            }
        }

        companion object {
            private val EOF_SENTINEL = ByteArray(0)
        }
    }
}

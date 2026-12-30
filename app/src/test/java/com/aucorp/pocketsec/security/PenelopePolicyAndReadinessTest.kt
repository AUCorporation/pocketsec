package com.aucorp.pocketsec.security

import com.aucorp.pocketsec.core.ExecutionConfig
import com.aucorp.pocketsec.core.ExecutionMode
import com.aucorp.pocketsec.core.execution.ExecutionBackend
import com.aucorp.pocketsec.core.execution.ExecutionEvent
import com.aucorp.pocketsec.core.execution.InteractiveControlKey
import com.aucorp.pocketsec.core.execution.InteractiveToolSessionManager
import com.aucorp.pocketsec.core.execution.OutputArchiver
import com.aucorp.pocketsec.core.execution.ProcessInvocation
import com.aucorp.pocketsec.core.execution.PtyProcessBridge
import com.aucorp.pocketsec.core.execution.PtyProcessHandle
import com.aucorp.pocketsec.core.execution.RingBufferLogStore
import com.aucorp.pocketsec.core.execution.TerminalReadiness
import com.aucorp.pocketsec.core.execution.TerminalReadinessEvaluator
import com.aucorp.pocketsec.domain.CommandBuildException
import com.aucorp.pocketsec.domain.ModuleCategory
import com.aucorp.pocketsec.domain.PenelopeCommandPolicy
import com.aucorp.pocketsec.domain.SafeCommandBuilder
import com.aucorp.pocketsec.domain.model.InputFormat
import com.aucorp.pocketsec.domain.model.InstallSource
import com.aucorp.pocketsec.domain.model.LegalDistribution
import com.aucorp.pocketsec.domain.model.ModuleLegal
import com.aucorp.pocketsec.domain.model.ParameterType
import com.aucorp.pocketsec.domain.model.ToolExecutionMode
import com.aucorp.pocketsec.domain.model.ToolManifest
import com.aucorp.pocketsec.domain.model.ToolParameter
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
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.ByteArrayOutputStream
import java.io.File
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

class PenelopePolicyAndReadinessTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    private val penelopeManifest = ToolManifest(
        id = "penelope",
        name = "Penelope Shell Handler",
        executionMode = ToolExecutionMode.INTERACTIVE,
        category = ModuleCategory.NETWORK,
        binary = "penelope",
        installSource = InstallSource.STATIC_BINARY,
        packages = listOf("python3"),
        estimatedSizeMb = 1.0,
        guidePath = "guides/penelope.md",
        legal = ModuleLegal(
            licenseSpdx = "GPL-3.0-only",
            upstreamUrl = "https://github.com/brightio/penelope",
            licenseUrl = "https://github.com/brightio/penelope/blob/main/LICENSE",
            distribution = LegalDistribution.RUNTIME_DOWNLOAD,
        ),
        parameters = listOf(
            ToolParameter("port", "Listen Port", flag = "-p", type = ParameterType.NUMBER, inputFormat = InputFormat.INTEGER, required = true),
            ToolParameter("interface", "Bind Interface", flag = "-i", type = ParameterType.TEXT, inputFormat = InputFormat.IP_OR_HOST),
            ToolParameter("single_session", "Single Session", flag = "-S", type = ParameterType.TOGGLE),
            ToolParameter("no_attach", "No Attach", flag = "-C", type = ParameterType.TOGGLE),
            ToolParameter("no_upgrade", "No Upgrade", flag = "-U", type = ParameterType.TOGGLE),
            ToolParameter("oscp_safe", "OSCP Safe", flag = "-O", type = ParameterType.TOGGLE),
            ToolParameter("show_payloads", "Show Payloads", flag = "-a", type = ParameterType.TOGGLE),
        ),
    )

    @Test
    fun penelopePolicyBuildsSafeArgvAndRejectsForbiddenFlagsAndInvalidPorts(): Unit {
        val argv = SafeCommandBuilder.build(
            manifest = penelopeManifest,
            values = mapOf(
                "port" to "4444",
                "interface" to "0.0.0.0",
                "single_session" to true,
                "no_attach" to true,
                "no_upgrade" to true,
                "oscp_safe" to true,
                "show_payloads" to true,
            ),
            executionMode = ExecutionMode.PROOT,
        )
        assertEquals(listOf("penelope", "-p", "4444", "-i", "0.0.0.0", "-S", "-C", "-U", "-O", "-a"), argv)

        for (badPort in listOf("0", "70000", "-1", "abc")) {
            assertThrows(CommandBuildException.InvalidInputException::class.java) {
                SafeCommandBuilder.build(
                    manifest = penelopeManifest,
                    values = mapOf("port" to badPort),
                    executionMode = ExecutionMode.PROOT,
                )
            }
        }

        for (forbidden in listOf(
            "-s", "--serve", "--SERVE", "-e", "--exec", "--EXEC=id", "-c", "--connect", "--CONNECT",
            "-j", "--jump", "-dd", "-DD", "--dev-mode", "-cu", "-CU", "--check-urls", "--config",
            "-S=1", "-C=1", "-x",
        )) {
            assertThrows("Expected rejection for '$forbidden'", CommandBuildException.InvalidInputException::class.java) {
                PenelopeCommandPolicy.rejectForbiddenFlags(listOf(forbidden))
            }
        }
    }

    @Test
    fun penelopeReadinessPromotesOnValidPromptsAndBlocksFatalErrors(): Unit {
        for (ready in listOf(
            "[+] Listening for reverse shells on 0.0.0.0:4444",
            "penelope> ",
            "Session [1] spawned on 10.10.10.5",
            "Interface eth0 (10.10.10.1)",
        )) {
            assertEquals(
                "Expected '$ready' to promote penelope to READY",
                TerminalReadiness.READY,
                TerminalReadinessEvaluator.evaluateSnapshot(
                    toolId = "penelope",
                    isRunning = true,
                    isEchoDisabled = false,
                    lines = listOf(ready),
                ),
            )
        }

        assertEquals(
            TerminalReadiness.READY,
            TerminalReadinessEvaluator.evaluateSnapshot(
                toolId = "penelope",
                isRunning = true,
                isEchoDisabled = true,
                lines = emptyList(),
            ),
        )

        for (fatal in listOf(
            "Traceback (most recent call last):",
            "ModuleNotFoundError: No module named 'termios'",
            "OSError: [Errno 98] Address already in use",
            "PermissionError: [Errno 13] Permission denied",
        )) {
            assertEquals(
                "Expected fatal line '$fatal' to keep penelope out of READY",
                TerminalReadiness.CONNECTING,
                TerminalReadinessEvaluator.evaluateSnapshot(
                    toolId = "penelope",
                    isRunning = true,
                    isEchoDisabled = false,
                    lines = listOf(fatal),
                ),
            )
        }
    }

    @Test
    fun sendControlKeyF12WritesEscapeSequenceWhenActiveAndRefusesWhenMaskedOrIdle(): Unit = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val rootfsDir = tempFolder.newFolder("rootfs-f12")
        val logsDir = tempFolder.newFolder("logs-f12")
        val handle = FakePtyHandle()
        val manager = InteractiveToolSessionManager(
            scope = scope,
            backendProvider = { FakeBackend() },
            rootfsDir = rootfsDir,
            outputArchiver = OutputArchiver(logsDir),
            ptyBridge = FakePtyBridge(handle),
            ioDispatcher = Dispatchers.IO,
            flushIntervalMs = 20L,
            terminateGraceMs = 150L,
        )

        try {
            // Refused while no session is running.
            assertFalse(manager.sendControlKey(InteractiveControlKey.F12))

            manager.start(
                manifest = penelopeManifest,
                argv = listOf("penelope", "-p", "4444"),
                displayCommand = "penelope -p 4444",
            )
            withTimeout(2_000L) {
                while (!manager.state.value.isRunning) delay(10L)
            }

            // Allowed while running & ECHO enabled -> writes exact ESC[24~ without history/log pollution.
            assertTrue(manager.sendControlKey(InteractiveControlKey.F12))
            withTimeout(2_000L) {
                while (!handle.writtenUtf8().contains("\u001B[24~")) delay(10L)
            }
            assertTrue("Control key must never enter command history", manager.historySnapshot().isEmpty())
            assertTrue("Raw escape bytes must never enter log buffer", manager.state.value.lines.none { "\u001B[24~" in it.text })

            // Refused when masked=true or ECHO is disabled.
            assertFalse(manager.sendControlKey(InteractiveControlKey.F12, masked = true))
            handle.echoDisabled.set(true)
            assertFalse(manager.sendControlKey(InteractiveControlKey.F12, masked = false))
        } finally {
            manager.terminate()
            scope.cancel()
        }
    }

    private class FakePtyHandle : PtyProcessHandle {
        override val pid: Int = 5501
        val echoDisabled = AtomicBoolean(false)
        private val queue = LinkedBlockingQueue<ByteArray>()
        private val written = ByteArrayOutputStream()
        private val closed = AtomicBoolean(false)
        private val exitCode = AtomicInteger(-1)
        private val eof = ByteArray(0)

        fun writtenUtf8(): String = synchronized(written) { written.toString(Charsets.UTF_8.name()) }

        override fun read(buffer: ByteArray, offset: Int, length: Int): Int {
            if (closed.get() && queue.isEmpty()) return -1
            val chunk = queue.take()
            if (chunk === eof) return -1
            val len = minOf(length, chunk.size)
            System.arraycopy(chunk, 0, buffer, offset, len)
            return len
        }

        override fun write(buffer: ByteArray, offset: Int, length: Int): Int {
            synchronized(written) { written.write(buffer, offset, length) }
            return length
        }

        override fun isEchoDisabled(): Boolean = echoDisabled.get()
        override fun setWindowSize(rows: Int, cols: Int): Boolean = true
        override fun signalProcessGroup(signal: Int): Boolean {
            exitCode.compareAndSet(-1, 128 + signal)
            return true
        }
        override fun waitFor(noHang: Boolean): Int {
            val code = exitCode.get()
            return if (code >= 0) code else if (noHang) -1 else 0
        }
        override fun closeMaster() {
            if (closed.compareAndSet(false, true)) queue.offer(eof)
        }
    }

    private class FakePtyBridge(private val handle: PtyProcessHandle) : PtyProcessBridge {
        override fun spawn(
            executablePath: String,
            argv: List<String>,
            environment: Map<String, String>,
            workingDirectory: File?,
            rows: Int,
            cols: Int,
        ): PtyProcessHandle = handle
    }

    private class FakeBackend : ExecutionBackend {
        override val mode: ExecutionMode = ExecutionMode.PROOT
        override fun isAvailable(): Boolean = true
        override fun buildInvocation(command: List<String>, config: ExecutionConfig): ProcessInvocation =
            ProcessInvocation(command)
        override fun execute(command: List<String>, config: ExecutionConfig, logStore: RingBufferLogStore?): Flow<ExecutionEvent> =
            emptyFlow()
        override fun cancelAll() = Unit
    }
}

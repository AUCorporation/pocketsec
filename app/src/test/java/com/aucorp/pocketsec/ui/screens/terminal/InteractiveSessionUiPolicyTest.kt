package com.aucorp.pocketsec.ui.screens.terminal

import com.aucorp.pocketsec.core.ExecutionConfig
import com.aucorp.pocketsec.core.ExecutionMode
import com.aucorp.pocketsec.core.execution.ExecutionBackend
import com.aucorp.pocketsec.core.execution.ExecutionEvent
import com.aucorp.pocketsec.core.execution.InteractiveSessionUiState
import com.aucorp.pocketsec.core.execution.InteractiveToolSessionManager
import com.aucorp.pocketsec.core.execution.OutputArchiver
import com.aucorp.pocketsec.core.execution.ProcessInvocation
import com.aucorp.pocketsec.core.execution.PtyProcessBridge
import com.aucorp.pocketsec.core.execution.PtyProcessHandle
import com.aucorp.pocketsec.core.execution.RingBufferLogStore
import com.aucorp.pocketsec.data.AssetReader
import com.aucorp.pocketsec.data.CatalogRepository
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.emptyFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.util.concurrent.CountDownLatch
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

class InteractiveSessionUiPolicyTest {

    @Test
    fun shouldLaunchInteractiveSessionMatchesOnlyInteractiveToolsInCatalog() {
        val repository = CatalogRepository(FileAssetReader(resolveAssetsDir()))
        val manifests = repository.loadAllManifests()
        assertTrue(manifests.size >= 22)

        val interactiveIds = manifests
            .filter { InteractiveSessionUiPolicy.shouldLaunchInteractiveSession(it) }
            .map { it.id }
        assertEquals(listOf("ssh"), interactiveIds)

        for (manifest in manifests.filter { it.id != "ssh" }) {
            assertFalse(
                "Expected ${manifest.id} to stay in STANDARD mode",
                InteractiveSessionUiPolicy.shouldLaunchInteractiveSession(manifest),
            )
        }
    }

    @Test
    fun resolveInteractiveBackActionDependsOnRunningState() {
        assertEquals(
            InteractiveBackAction.SHOW_TERMINATE_CONFIRM,
            InteractiveSessionUiPolicy.resolveInteractiveBackAction(isRunning = true),
        )
        assertEquals(
            InteractiveBackAction.EXIT_IMMEDIATELY,
            InteractiveSessionUiPolicy.resolveInteractiveBackAction(isRunning = false),
        )
    }

    @Test
    fun isSecretInputMaskedCoversAllCombinations() {
        assertFalse(InteractiveSessionUiPolicy.isSecretInputMasked(isEchoDisabled = false, manualMaskEnabled = false))
        assertTrue(InteractiveSessionUiPolicy.isSecretInputMasked(isEchoDisabled = true, manualMaskEnabled = false))
        assertTrue(InteractiveSessionUiPolicy.isSecretInputMasked(isEchoDisabled = false, manualMaskEnabled = true))
        assertTrue(InteractiveSessionUiPolicy.isSecretInputMasked(isEchoDisabled = true, manualMaskEnabled = true))
    }

    @Test
    fun confirmExitTerminatesActiveSessionWhileStayKeepsItRunning(): Unit = runBlocking {
        val managerScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val tempDir = Files.createTempDirectory("pocketsec-ui-pty-test").toFile()
        val fakeHandle = BlockingFakePtyHandle()
        val fakeBridge = object : PtyProcessBridge {
            override fun spawn(
                executablePath: String,
                argv: List<String>,
                environment: Map<String, String>,
                workingDirectory: File?,
                rows: Int,
                cols: Int,
            ): PtyProcessHandle = fakeHandle
        }
        val fakeBackend = object : ExecutionBackend {
            override val mode: ExecutionMode = ExecutionMode.PROOT
            override fun isAvailable(): Boolean = true
            override fun buildInvocation(
                command: List<String>,
                config: ExecutionConfig,
            ): ProcessInvocation = ProcessInvocation(command = command, workingDirectory = tempDir)
            override fun execute(
                command: List<String>,
                config: ExecutionConfig,
                logStore: RingBufferLogStore?,
            ): Flow<ExecutionEvent> = emptyFlow()
            override fun cancelAll() = Unit
        }

        try {
            val manager = InteractiveToolSessionManager(
                scope = managerScope,
                backendProvider = { fakeBackend },
                rootfsDir = tempDir,
                outputArchiver = OutputArchiver(tempDir),
                ptyBridge = fakeBridge,
                ioDispatcher = Dispatchers.IO,
                flushIntervalMs = 20L,
                terminateGraceMs = 50L,
            )
            val repository = CatalogRepository(FileAssetReader(resolveAssetsDir()))
            val sshManifest = repository.loadManifest("ssh")

            manager.start(
                manifest = sshManifest,
                argv = listOf("ssh", "user@10.10.10.10"),
                displayCommand = "ssh user@10.10.10.10",
            )
            withTimeout(5_000L) {
                manager.state.first { it.isRunning }
            }

            // Running session requires confirmation; choosing "Stay" leaves it active.
            assertTrue(manager.state.value.isRunning)
            assertEquals(
                InteractiveBackAction.SHOW_TERMINATE_CONFIRM,
                InteractiveSessionUiPolicy.resolveInteractiveBackAction(manager.state.value.isRunning),
            )
            assertEquals(0, fakeHandle.sigTermCount.get())

            // Confirming "Terminate & Exit" shuts down the session cleanly.
            manager.terminate()
            withTimeout(5_000L) {
                manager.state.first { !it.isRunning }
            }

            assertFalse(manager.state.value.isRunning)
            assertTrue(fakeHandle.sigTermCount.get() >= 1)
            assertTrue(fakeHandle.closed.get())
            assertEquals(
                InteractiveBackAction.EXIT_IMMEDIATELY,
                InteractiveSessionUiPolicy.resolveInteractiveBackAction(manager.state.value.isRunning),
            )
        } finally {
            fakeHandle.release()
            managerScope.cancel()
            tempDir.deleteRecursively()
        }
    }

    @Test
    fun inlineRunStreamsOutputEnablesOpenTerminalAndAttachesToSameSession(): Unit = runBlocking {
        val managerScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val tempDir = Files.createTempDirectory("pocketsec-ui-inline-pty-test").toFile()
        val fakeHandle = ScriptedFakePtyHandle(
            initialOutput = "user@10.10.10.10's password: \n",
            exitCodeOnClose = 0,
        )
        val fakeBridge = object : PtyProcessBridge {
            override fun spawn(
                executablePath: String,
                argv: List<String>,
                environment: Map<String, String>,
                workingDirectory: File?,
                rows: Int,
                cols: Int,
            ): PtyProcessHandle = fakeHandle
        }
        val fakeBackend = object : ExecutionBackend {
            override val mode: ExecutionMode = ExecutionMode.PROOT
            override fun isAvailable(): Boolean = true
            override fun buildInvocation(
                command: List<String>,
                config: ExecutionConfig,
            ): ProcessInvocation = ProcessInvocation(command = command, workingDirectory = tempDir)
            override fun execute(
                command: List<String>,
                config: ExecutionConfig,
                logStore: RingBufferLogStore?,
            ): Flow<ExecutionEvent> = emptyFlow()
            override fun cancelAll() = Unit
        }

        try {
            val manager = InteractiveToolSessionManager(
                scope = managerScope,
                backendProvider = { fakeBackend },
                rootfsDir = tempDir,
                outputArchiver = OutputArchiver(tempDir),
                ptyBridge = fakeBridge,
                ioDispatcher = Dispatchers.IO,
                flushIntervalMs = 20L,
                terminateGraceMs = 50L,
            )
            val repository = CatalogRepository(FileAssetReader(resolveAssetsDir()))
            val sshManifest = repository.loadManifest("ssh")

            // Before Run, Open Terminal is disabled for ssh.
            assertFalse(InteractiveSessionUiPolicy.canOpenInteractiveTerminal(manager.state.value, "ssh"))

            // Inline Run starts session and streams directly into state.value.lines.
            manager.start(
                manifest = sshManifest,
                argv = listOf("ssh", "user@10.10.10.10"),
                displayCommand = "ssh user@10.10.10.10",
            )
            val runningState = withTimeout(5_000L) {
                manager.state.first { state ->
                    state.isRunning && state.lines.any { it.text.contains("password:") }
                }
            }

            assertTrue(InteractiveSessionUiPolicy.canOpenInteractiveTerminal(runningState, "ssh"))
            assertFalse(InteractiveSessionUiPolicy.canOpenInteractiveTerminal(runningState, "nmap"))
            assertTrue(InteractiveSessionUiPolicy.canSaveInteractiveLog(runningState, "ssh"))
            assertFalse(InteractiveSessionUiPolicy.canSaveInteractiveLog(runningState, "nmap"))

            // Opening full-screen terminal attaches to the EXACT same sessionId with prior lines preserved.
            val attachedSessionId = manager.state.value.sessionId
            assertEquals(runningState.sessionId, attachedSessionId)
            assertTrue(manager.state.value.lines.any { it.text.contains("password:") })

            // Leaving ToolDetailScreen while running requires terminate confirmation.
            assertEquals(
                InteractiveBackAction.SHOW_TERMINATE_CONFIRM,
                InteractiveSessionUiPolicy.resolveInteractiveBackAction(manager.state.value.isRunning),
            )

            manager.terminate()
            withTimeout(5_000L) {
                manager.state.first { !it.isRunning }
            }
            Unit
        } finally {
            fakeHandle.release()
            managerScope.cancel()
            tempDir.deleteRecursively()
        }
    }

    @Test
    fun crashExitWithZeroStdoutKeepsDiagnosticLineSaveAndOpenTerminalEnabled(): Unit = runBlocking {
        val managerScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val tempDir = Files.createTempDirectory("pocketsec-ui-crash-pty-test").toFile()
        val fakeHandle = ImmediateExitFakePtyHandle(exitCode = 139)
        val fakeBridge = object : PtyProcessBridge {
            override fun spawn(
                executablePath: String,
                argv: List<String>,
                environment: Map<String, String>,
                workingDirectory: File?,
                rows: Int,
                cols: Int,
            ): PtyProcessHandle = fakeHandle
        }
        val fakeBackend = object : ExecutionBackend {
            override val mode: ExecutionMode = ExecutionMode.PROOT
            override fun isAvailable(): Boolean = true
            override fun buildInvocation(
                command: List<String>,
                config: ExecutionConfig,
            ): ProcessInvocation = ProcessInvocation(command = command, workingDirectory = tempDir)
            override fun execute(
                command: List<String>,
                config: ExecutionConfig,
                logStore: RingBufferLogStore?,
            ): Flow<ExecutionEvent> = emptyFlow()
            override fun cancelAll() = Unit
        }

        try {
            val manager = InteractiveToolSessionManager(
                scope = managerScope,
                backendProvider = { fakeBackend },
                rootfsDir = tempDir,
                outputArchiver = OutputArchiver(tempDir),
                ptyBridge = fakeBridge,
                ioDispatcher = Dispatchers.IO,
                flushIntervalMs = 20L,
                terminateGraceMs = 50L,
            )
            val repository = CatalogRepository(FileAssetReader(resolveAssetsDir()))
            val sshManifest = repository.loadManifest("ssh")

            manager.start(
                manifest = sshManifest,
                argv = listOf("ssh", "user@10.10.10.10"),
                displayCommand = "ssh user@10.10.10.10",
            )
            val exitedState = withTimeout(5_000L) {
                manager.state.first { state ->
                    !state.isRunning && state.exitCode == 139 && state.lines.isNotEmpty()
                }
            }

            assertTrue(exitedState.lines.any { it.text.contains("[PocketSec]") })
            assertTrue(InteractiveSessionUiPolicy.canSaveInteractiveLog(exitedState, "ssh"))
            assertTrue(InteractiveSessionUiPolicy.canOpenInteractiveTerminal(exitedState, "ssh"))
        } finally {
            managerScope.cancel()
            tempDir.deleteRecursively()
        }
    }

    private class ScriptedFakePtyHandle(
        initialOutput: String,
        private val exitCodeOnClose: Int,
    ) : PtyProcessHandle {
        override val pid: Int = 5150
        private val pendingBytes = initialOutput.toByteArray(Charsets.UTF_8)
        private val delivered = AtomicBoolean(false)
        private val exited = AtomicBoolean(false)
        private val unblockLatch = CountDownLatch(1)

        override fun read(buffer: ByteArray, offset: Int, length: Int): Int {
            if (delivered.compareAndSet(false, true)) {
                val count = minOf(pendingBytes.size, length)
                System.arraycopy(pendingBytes, 0, buffer, offset, count)
                return count
            }
            try {
                unblockLatch.await()
            } catch (_: InterruptedException) {
                // Unblocked on close.
            }
            return -1
        }

        override fun write(buffer: ByteArray, offset: Int, length: Int): Int = length
        override fun isEchoDisabled(): Boolean = false
        override fun setWindowSize(rows: Int, cols: Int): Boolean = true
        override fun signalProcessGroup(signal: Int): Boolean {
            release()
            return true
        }
        override fun waitFor(noHang: Boolean): Int {
            if (exited.get()) return exitCodeOnClose
            return if (noHang) -1 else {
                release()
                exitCodeOnClose
            }
        }
        override fun closeMaster() = release()
        fun release() {
            exited.set(true)
            unblockLatch.countDown()
        }
    }

    private class ImmediateExitFakePtyHandle(
        private val exitCode: Int,
    ) : PtyProcessHandle {
        override val pid: Int = 9999
        override fun read(buffer: ByteArray, offset: Int, length: Int): Int = -1
        override fun write(buffer: ByteArray, offset: Int, length: Int): Int = 0
        override fun isEchoDisabled(): Boolean = false
        override fun setWindowSize(rows: Int, cols: Int): Boolean = true
        override fun signalProcessGroup(signal: Int): Boolean = true
        override fun waitFor(noHang: Boolean): Int = exitCode
        override fun closeMaster() = Unit
    }

    private class BlockingFakePtyHandle : PtyProcessHandle {
        override val pid: Int = 4242
        val closed = AtomicBoolean(false)
        val sigTermCount = AtomicInteger(0)
        private val exited = AtomicBoolean(false)
        private val unblockLatch = CountDownLatch(1)

        override fun read(buffer: ByteArray, offset: Int, length: Int): Int {
            try {
                unblockLatch.await()
            } catch (_: InterruptedException) {
                // Unblocked on cancellation / close.
            }
            return -1
        }

        override fun write(buffer: ByteArray, offset: Int, length: Int): Int = length

        override fun isEchoDisabled(): Boolean = false

        override fun setWindowSize(rows: Int, cols: Int): Boolean = true

        override fun signalProcessGroup(signal: Int): Boolean {
            if (signal == PtyProcessBridge.SIGTERM) {
                sigTermCount.incrementAndGet()
            }
            release()
            return true
        }

        override fun waitFor(noHang: Boolean): Int {
            if (exited.get()) return 143
            return if (noHang) -1 else {
                release()
                143
            }
        }

        override fun closeMaster() {
            closed.set(true)
            release()
        }

        fun release() {
            exited.set(true)
            unblockLatch.countDown()
        }
    }

    private fun resolveAssetsDir(): File {
        val candidates = listOf(
            File("src/main/assets"),
            File("app/src/main/assets"),
        )
        return candidates.firstOrNull(File::isDirectory)
            ?: error("Could not locate app/src/main/assets from ${File(".").absolutePath}")
    }

    private class FileAssetReader(private val root: File) : AssetReader {
        override fun readText(assetPath: String): String =
            File(root, assetPath).readText(Charsets.UTF_8)
    }
}

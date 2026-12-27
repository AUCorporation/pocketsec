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
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.io.IOException
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

class ToolExecutionGuardTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    @Test
    fun requireInstalledBlocksUninstalledToolAndAllowsInstalledTool(): Unit {
        val nmap = manifest("nmap", "Nmap", "nmap", ToolExecutionMode.STANDARD)
        val installed = mutableSetOf("ssh")

        val ex = assertThrows(ModuleNotInstalledException::class.java) {
            ToolExecutionGuard.requireInstalled(nmap) { it in installed }
        }
        assertEquals("nmap", ex.moduleId)
        assertEquals("Nmap", ex.moduleName)
        assertTrue(ex.message!!.contains("Nmap"))

        installed.add("nmap")
        ToolExecutionGuard.requireInstalled(nmap) { it in installed }
    }

    @Test
    fun interactiveSessionManagerBlocksUninstalledToolEvenWhenBinaryExistsOnDisk(): Unit = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val rootfsDir = tempFolder.newFolder("rootfs-guard")
        val logsDir = tempFolder.newFolder("logs-guard")

        // Leftover ghost binary exists inside rootfs, yet module is NOT installed in store.
        val ghostBinary = File(rootfsDir, "usr/bin/ssh").apply {
            parentFile?.mkdirs()
            writeBytes(ByteArray(128))
            setExecutable(true, false)
        }
        assertTrue(ghostBinary.isFile)

        val spawnCalls = AtomicInteger(0)
        val fakeHandle = GuardFakePtyHandle(pid = 8101)
        val bridge = object : PtyProcessBridge {
            override fun spawn(
                executablePath: String,
                argv: List<String>,
                environment: Map<String, String>,
                workingDirectory: File?,
                rows: Int,
                cols: Int,
            ): PtyProcessHandle {
                spawnCalls.incrementAndGet()
                return fakeHandle
            }
        }

        val manager = InteractiveToolSessionManager(
            scope = scope,
            backendProvider = { GuardStubBackend() },
            rootfsDir = rootfsDir,
            outputArchiver = OutputArchiver(logsDir),
            ptyBridge = bridge,
            ioDispatcher = Dispatchers.IO,
            installedChecker = { false },
        )

        try {
            val ssh = manifest("ssh", "SSH Client", "ssh", ToolExecutionMode.INTERACTIVE)
            assertThrows(ModuleNotInstalledException::class.java) {
                manager.start(
                    manifest = ssh,
                    argv = listOf("ssh", "10.10.10.10"),
                    displayCommand = "ssh 10.10.10.10",
                )
            }
            assertEquals("Uninstalled tool must never invoke ptyBridge.spawn()", 0, spawnCalls.get())
            assertFalse(manager.state.value.isRunning)
        } finally {
            manager.terminate()
            scope.cancel()
        }
    }

    @Test
    fun terminateIfMatchingStopsOnlyTargetToolAndPreservesOtherToolSession(): Unit = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val rootfsDir = tempFolder.newFolder("rootfs-match-term")
        val logsDir = tempFolder.newFolder("logs-match-term")

        val handle = GuardFakePtyHandle(pid = 8102)
        val bridge = object : PtyProcessBridge {
            override fun spawn(
                executablePath: String,
                argv: List<String>,
                environment: Map<String, String>,
                workingDirectory: File?,
                rows: Int,
                cols: Int,
            ): PtyProcessHandle = handle
        }

        val manager = InteractiveToolSessionManager(
            scope = scope,
            backendProvider = { GuardStubBackend() },
            rootfsDir = rootfsDir,
            outputArchiver = OutputArchiver(logsDir),
            ptyBridge = bridge,
            ioDispatcher = Dispatchers.IO,
            flushIntervalMs = 15L,
            terminateGraceMs = 80L,
            installedChecker = { true },
        )

        try {
            val ssh = manifest("ssh", "SSH Client", "ssh", ToolExecutionMode.INTERACTIVE)
            manager.start(
                manifest = ssh,
                argv = listOf("ssh", "10.10.10.10"),
                displayCommand = "ssh 10.10.10.10",
            )
            withTimeout(3_000L) {
                while (!manager.state.value.isRunning) {
                    delay(15L)
                }
            }

            // Terminating an unrelated tool ("nmap") must leave "ssh" running untouched.
            manager.terminateIfMatching("nmap")
            assertTrue("Unrelated terminateIfMatching must preserve ssh session", manager.state.value.isRunning)
            assertEquals("ssh", manager.state.value.toolId)

            // Terminating the matching tool ("ssh") shuts down the active PTY session cleanly.
            manager.terminateIfMatching("ssh")
            assertFalse("Matching terminateIfMatching must stop ssh session", manager.state.value.isRunning)
        } finally {
            manager.terminate()
            scope.cancel()
        }
    }

    private fun manifest(
        id: String,
        name: String,
        binary: String,
        executionMode: ToolExecutionMode,
    ): ToolManifest = ToolManifest(
        id = id,
        name = name,
        executionMode = executionMode,
        category = ModuleCategory.NETWORK,
        binary = binary,
        installSource = InstallSource.ALPINE_APK,
        estimatedSizeMb = 5.0,
        guidePath = "guides/$id.md",
        legal = ModuleLegal(
            licenseSpdx = "MIT",
            upstreamUrl = "https://example.org",
            licenseUrl = "https://example.org/LICENSE",
            distribution = LegalDistribution.RUNTIME_DOWNLOAD,
        ),
        parameters = emptyList(),
    )

    private class GuardStubBackend : ExecutionBackend {
        override val mode: ExecutionMode = ExecutionMode.PROOT
        override fun isAvailable(): Boolean = true
        override fun buildInvocation(command: List<String>, config: ExecutionConfig): ProcessInvocation =
            ProcessInvocation(command = command, clearEnvironment = true)
        override fun execute(
            command: List<String>,
            config: ExecutionConfig,
            logStore: RingBufferLogStore?,
        ): Flow<ExecutionEvent> = emptyFlow()
        override fun cancelAll() = Unit
    }

    private class GuardFakePtyHandle(override val pid: Int) : PtyProcessHandle {
        private val queue = LinkedBlockingQueue<ByteArray>()
        private val closed = AtomicBoolean(false)

        @Volatile
        private var exitCode: Int? = null

        override fun read(buffer: ByteArray, offset: Int, length: Int): Int {
            if (closed.get()) return -1
            val chunk = try {
                queue.take()
            } catch (_: InterruptedException) {
                return -1
            }
            if (chunk === EOF || closed.get()) return -1
            val count = minOf(length, chunk.size)
            System.arraycopy(chunk, 0, buffer, offset, count)
            return count
        }

        override fun write(buffer: ByteArray, offset: Int, length: Int): Int {
            if (closed.get()) throw IOException("Closed")
            return length
        }

        override fun isEchoDisabled(): Boolean = false
        override fun setWindowSize(rows: Int, cols: Int): Boolean = true

        override fun signalProcessGroup(signal: Int): Boolean {
            exitCode = 128 + signal
            queue.offer(EOF)
            return true
        }

        override fun waitFor(noHang: Boolean): Int {
            if (noHang) return exitCode ?: -1
            while (exitCode == null) {
                Thread.sleep(10L)
            }
            return exitCode ?: 0
        }

        override fun closeMaster() {
            if (closed.compareAndSet(false, true)) {
                queue.offer(EOF)
            }
        }

        companion object {
            private val EOF = ByteArray(0)
        }
    }
}

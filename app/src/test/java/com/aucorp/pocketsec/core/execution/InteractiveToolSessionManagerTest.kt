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
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.emptyFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.util.Collections
import java.util.concurrent.CountDownLatch
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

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
            assertTrue(
                manager.state.value.lines.any {
                    it.stream == StreamType.SYSTEM && it.text == "[PocketSec] Session terminated (exit code 137)."
                }
            )
        } finally {
            manager.terminate()
            scope.cancel()
        }
    }

    @Test
    fun terminateEscalatesToSigkillWhenChildClosesPtyEarlyAndIgnoresSigterm() = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val rootfsDir = tempFolder.newFolder("rootfs-early-eof")
        val logsDir = tempFolder.newFolder("logs-early-eof")

        val handle = FakePtyProcessHandle(
            pid = 9002,
            ignoreSigterm = true,
        )
        val manager = InteractiveToolSessionManager(
            scope = scope,
            backendProvider = { RecordingBackend() },
            rootfsDir = rootfsDir,
            outputArchiver = OutputArchiver(logsDir),
            ptyBridge = FakePtyProcessBridge(handle),
            ioDispatcher = Dispatchers.IO,
            flushIntervalMs = 20L,
            terminateGraceMs = 80L,
        )

        try {
            manager.start(
                manifest = sshManifest(),
                argv = listOf("ssh", "10.10.10.10"),
                displayCommand = "ssh 10.10.10.10",
            )
            awaitCondition("Early-EOF session did not start") { manager.state.value.isRunning }

            // Child closes its slave PTY without exiting (EOF on master while waitFor(noHang=true) keeps returning -1).
            handle.pushEofWithoutExiting()
            awaitCondition("Expected manager to poll non-blocking waitFor after early PTY EOF") {
                handle.noHangWaitCalls.get() >= 2
            }
            assertEquals(
                "Natural-exit wait must not call blocking waitFor(noHang = false)",
                0,
                handle.blockingWaitCalls.get(),
            )
            assertTrue("Session should still be running while child has not exited", manager.state.value.isRunning)

            withTimeout(3_000L) {
                manager.terminate()
            }

            assertFalse("Session must not remain running after terminate()", manager.state.value.isRunning)
            assertTrue("Expected SIGTERM sent first", handle.receivedSignals.contains(PtyProcessBridge.SIGTERM))
            assertTrue("Expected SIGKILL escalation", handle.receivedSignals.contains(PtyProcessBridge.SIGKILL))
            assertEquals(137, manager.state.value.exitCode)
        } finally {
            manager.terminate()
            scope.cancel()
        }
    }

    @Test
    fun terminateUnblocksBlockedWriteAndDoesNotPreemptOnCallerThread() = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val rootfsDir = tempFolder.newFolder("rootfs-blocked-write")
        val logsDir = tempFolder.newFolder("logs-blocked-write")

        val handle = FakePtyProcessHandle(
            pid = 9003,
            ignoreSigterm = true,
            blockWriteUntilClosed = true,
        )
        val manager = InteractiveToolSessionManager(
            scope = scope,
            backendProvider = { RecordingBackend() },
            rootfsDir = rootfsDir,
            outputArchiver = OutputArchiver(logsDir),
            ptyBridge = FakePtyProcessBridge(handle),
            ioDispatcher = Dispatchers.IO,
            flushIntervalMs = 20L,
            terminateGraceMs = 80L,
        )

        try {
            manager.start(
                manifest = sshManifest(),
                argv = listOf("ssh", "10.10.10.10"),
                displayCommand = "ssh 10.10.10.10",
            )
            awaitCondition("Blocked-write session did not start") { manager.state.value.isRunning }

            manager.sendInputLine("stalled-input", masked = false)
            assertTrue(
                "Expected write() to enter blocked state",
                handle.writeEnteredLatch.await(3L, TimeUnit.SECONDS),
            )

            val callerThread = Thread.currentThread()
            withTimeout(3_000L) {
                manager.terminate()
            }

            assertFalse("Session must stop cleanly after unblocking blocked write", manager.state.value.isRunning)
            assertTrue("Expected SIGKILL escalation after blocked write wakeup", handle.receivedSignals.contains(PtyProcessBridge.SIGKILL))
            assertEquals(137, manager.state.value.exitCode)
            assertTrue(
                "closeMaster() must not run synchronously on caller thread",
                handle.firstCloseMasterThread.get() !== callerThread,
            )
        } finally {
            manager.terminate()
            scope.cancel()
        }
    }

    @Test
    fun buildEffectiveEnvironmentMatchesProcessRunnerForClearAndInheritedModes() {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val manager = InteractiveToolSessionManager(
            scope = scope,
            backendProvider = { RecordingBackend() },
            rootfsDir = tempFolder.newFolder("rootfs-env"),
            outputArchiver = OutputArchiver(tempFolder.newFolder("logs-env")),
            ptyBridge = FakePtyProcessBridge(FakePtyProcessHandle(pid = 1234)),
            ioDispatcher = Dispatchers.IO,
        )
        try {
            val simulatedHostEnv = mapOf(
                "PATH" to "/system/bin",
                "LD_PRELOAD" to "/evil/preload.so",
                "PROOT_TMP_DIR" to "/stale/proot",
                "PROOT_NO_SECCOMP" to "1",
                "ANDROID_ROOT" to "/system",
            )

            // Proot mode (clearEnvironment = true): strictly uses invocation.environment only.
            val prootEnv = manager.buildEffectiveEnvironment(
                invocation = ProcessInvocation(
                    command = listOf("/lib/libproot.so"),
                    environment = mapOf("HOME" to "/root", "TERM" to "xterm", "PROOT_TMP_DIR" to "/app/cache/proot_tmp"),
                    clearEnvironment = true,
                ),
                hostEnv = simulatedHostEnv,
            )
            assertEquals(
                mapOf("HOME" to "/root", "TERM" to "xterm", "PROOT_TMP_DIR" to "/app/cache/proot_tmp"),
                prootEnv,
            )

            // Root mode (clearEnvironment = false): preserves host env while scrubbing LD_PRELOAD and stale PROOT_*.
            val rootEnv = manager.buildEffectiveEnvironment(
                invocation = ProcessInvocation(
                    command = listOf("/system/bin/su", "0"),
                    environment = mapOf("CUSTOM" to "ok"),
                    clearEnvironment = false,
                ),
                hostEnv = simulatedHostEnv,
            )
            assertEquals("/system/bin", rootEnv["PATH"])
            assertEquals("/system", rootEnv["ANDROID_ROOT"])
            assertEquals("ok", rootEnv["CUSTOM"])
            assertFalse("LD_PRELOAD must be scrubbed", "LD_PRELOAD" in rootEnv)
            assertFalse("Stale PROOT_TMP_DIR must be scrubbed", "PROOT_TMP_DIR" in rootEnv)
            assertFalse("Stale PROOT_NO_SECCOMP must be scrubbed", "PROOT_NO_SECCOMP" in rootEnv)
        } finally {
            scope.cancel()
        }
    }

    @Test
    fun zeroOutputSigsegvAndNonZeroExitAppendDiagnosticsAndSaveLog() = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val rootfsDir = tempFolder.newFolder("rootfs-diag")
        val logsDir = tempFolder.newFolder("logs-diag")
        val archiver = OutputArchiver(logsDir)

        // 1. Zero-output SIGSEGV (exitCode = 139) appends signal diagnostic on STDERR and saves log cleanly.
        val sigsegvHandle = FakePtyProcessHandle(pid = 5101)
        val sigsegvManager = InteractiveToolSessionManager(
            scope = scope,
            backendProvider = { RecordingBackend() },
            rootfsDir = rootfsDir,
            outputArchiver = archiver,
            ptyBridge = FakePtyProcessBridge(sigsegvHandle),
            ioDispatcher = Dispatchers.IO,
            flushIntervalMs = 20L,
        )
        try {
            sigsegvManager.start(
                manifest = sshManifest(),
                argv = listOf("ssh", "10.10.10.10"),
                displayCommand = "ssh 10.10.10.10",
            )
            awaitCondition("SIGSEGV session did not start") { sigsegvManager.state.value.isRunning }

            sigsegvHandle.completeNormally(exitCode = 139)
            awaitCondition("SIGSEGV session did not finish") {
                !sigsegvManager.state.value.isRunning && sigsegvManager.state.value.exitCode == 139
            }

            val expectedSigLine = "[PocketSec] Process terminated by signal 11 (SIGSEGV, exit code 139)."
            assertTrue(
                "Expected SIGSEGV diagnostic line in state.lines: ${sigsegvManager.state.value.lines}",
                sigsegvManager.state.value.lines.any { it.stream == StreamType.STDERR && it.text == expectedSigLine },
            )
            assertTrue(sigsegvManager.hasSessionForTool("ssh"))
            val sigLogFile = sigsegvManager.saveLog()
            assertTrue(sigLogFile.isFile)
            assertTrue(sigLogFile.readText(Charsets.UTF_8).contains(expectedSigLine))
        } finally {
            sigsegvManager.terminate()
        }

        // 2. Zero-output non-zero exit (exitCode = 255) appends clear no-output exit diagnostic and saves log cleanly.
        val exit255Handle = FakePtyProcessHandle(pid = 5102)
        val exit255Manager = InteractiveToolSessionManager(
            scope = scope,
            backendProvider = { RecordingBackend() },
            rootfsDir = rootfsDir,
            outputArchiver = archiver,
            ptyBridge = FakePtyProcessBridge(exit255Handle),
            ioDispatcher = Dispatchers.IO,
            flushIntervalMs = 20L,
        )
        try {
            exit255Manager.start(
                manifest = sshManifest(),
                argv = listOf("ssh", "10.10.10.10"),
                displayCommand = "ssh 10.10.10.10",
            )
            awaitCondition("Exit-255 session did not start") { exit255Manager.state.value.isRunning }

            exit255Handle.completeNormally(exitCode = 255)
            awaitCondition("Exit-255 session did not finish") {
                !exit255Manager.state.value.isRunning && exit255Manager.state.value.exitCode == 255
            }

            val expectedExit255Line = "[PocketSec] Process exited with code 255 (no output captured)."
            assertTrue(
                "Expected exit-255 diagnostic line in state.lines: ${exit255Manager.state.value.lines}",
                exit255Manager.state.value.lines.any { it.stream == StreamType.SYSTEM && it.text == expectedExit255Line },
            )
            val exit255LogFile = exit255Manager.saveLog()
            assertTrue(exit255LogFile.isFile)
            assertTrue(exit255LogFile.readText(Charsets.UTF_8).contains(expectedExit255Line))
        } finally {
            exit255Manager.terminate()
        }

        // 3. Child execve failure reported via IOException from ptyBridge.spawn populates lines, errorMessage, and saveLog().
        val failingBridge = object : PtyProcessBridge {
            override fun spawn(
                executablePath: String,
                argv: List<String>,
                environment: Map<String, String>,
                workingDirectory: File?,
                rows: Int,
                cols: Int,
            ): PtyProcessHandle {
                throw IOException("PTY child failed at 'execve': Permission denied (errno=13)")
            }
        }
        val spawnFailManager = InteractiveToolSessionManager(
            scope = scope,
            backendProvider = { RecordingBackend() },
            rootfsDir = rootfsDir,
            outputArchiver = archiver,
            ptyBridge = failingBridge,
            ioDispatcher = Dispatchers.IO,
            flushIntervalMs = 20L,
        )
        try {
            spawnFailManager.start(
                manifest = sshManifest(),
                argv = listOf("ssh", "10.10.10.10"),
                displayCommand = "ssh 10.10.10.10",
            )
            awaitCondition("Spawn failure errorMessage did not populate") {
                !spawnFailManager.state.value.isRunning &&
                    spawnFailManager.state.value.errorMessage?.contains("PTY child failed at 'execve'") == true
            }

            assertTrue(
                spawnFailManager.state.value.lines.any {
                    it.stream == StreamType.SYSTEM && it.text.contains("PTY child failed at 'execve'")
                }
            )
            assertTrue(spawnFailManager.hasSessionForTool("ssh"))
            val failLogFile = spawnFailManager.saveLog()
            assertTrue(failLogFile.isFile)
            assertTrue(failLogFile.readText(Charsets.UTF_8).contains("PTY child failed at 'execve'"))
        } finally {
            spawnFailManager.terminate()
            scope.cancel()
        }
    }

    @Test
    fun passwordPromptDetectionUnmasksOnNormalPromptsAcrossToolsAndProtectsSecretsAndF12(): Unit = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val rootfsDir = tempFolder.newFolder("rootfs-secret-mask")
        val logsDir = tempFolder.newFolder("logs-secret-mask")
        val archiver = OutputArchiver(logsDir)

        val handle = FakePtyProcessHandle(pid = 6101)
        val manager = InteractiveToolSessionManager(
            scope = scope,
            backendProvider = { RecordingBackend() },
            rootfsDir = rootfsDir,
            outputArchiver = archiver,
            ptyBridge = FakePtyProcessBridge(handle),
            ioDispatcher = Dispatchers.IO,
            flushIntervalMs = 20L,
            terminateGraceMs = 150L,
        )

        try {
            manager.start(
                manifest = sshManifest(),
                argv = listOf("sftp", "u0_a194@127.0.0.1"),
                displayCommand = "sftp u0_a194@127.0.0.1",
            )
            awaitCondition("Session did not start") { manager.state.value.isRunning }

            // 1. SFTP password prompt while handle.isEchoDisabled == false (raw-mode / nested SSH).
            handle.echoDisabled.set(false)
            handle.pushOutput("u0_a194@127.0.0.1's password: ")
            awaitCondition("Expected isPasswordPromptActive and isSecretInputActive on SFTP prompt") {
                manager.state.value.isPasswordPromptActive && manager.state.value.isSecretInputActive
            }
            assertFalse("F12 must be blocked while password prompt is active", manager.sendControlKey(InteractiveControlKey.F12))

            val promptDetectedSecret = "SftpPromptSecret#11"
            manager.sendInputLine(promptDetectedSecret, masked = false)
            awaitCondition("Expected password written to PTY") {
                handle.writtenUtf8().contains("$promptDetectedSecret\r")
            }
            assertFalse("Prompt-masked secret must never enter command history", manager.historySnapshot().contains(promptDetectedSecret))
            assertFalse("Submitting password clears prompt-based masking", manager.state.value.isPasswordPromptActive)

            // Normal post-auth SFTP prompt must keep isSecretInputActive == false (never stuck!).
            handle.pushOutput("\r\nConnected to 127.0.0.1.\r\nsftp> ")
            awaitCondition("Expected sftp> prompt with isSecretInputActive == false") {
                manager.state.value.lines.any { it.text == "sftp> " } &&
                    !manager.state.value.isSecretInputActive
            }

            // 2. Round-trips across ssh/sudo/psql/mariadb/smbclient + ANSI-colored prompt -> normal prompts.
            val roundTrips = listOf(
                "\u001B[1;33m[sudo] password for demo: \u001B[0m" to "\r\ndemo@lab:~$ ",
                "Password for user postgres: " to "\r\npostgres=# ",
                "Enter password: " to "\r\nMariaDB [(none)]> ",
                "Password for [WORKGROUP\\user]: " to "\r\nsmb: \\> ",
                "u0_a194@127.0.0.1's password: " to "\r\nsqlite> ",
            )
            for ((pwPrompt, normalPrompt) in roundTrips) {
                handle.pushOutput("\r\n$pwPrompt")
                awaitCondition("Expected isSecretInputActive for '$pwPrompt'") {
                    manager.state.value.isPasswordPromptActive && manager.state.value.isSecretInputActive
                }
                handle.pushOutput(normalPrompt)
                val expectedNormal = normalPrompt.substringAfterLast("\r\n")
                awaitCondition("Expected unmasking on '$expectedNormal'") {
                    manager.state.value.lines.any { it.text == expectedNormal } &&
                        !manager.state.value.isPasswordPromptActive &&
                        !manager.state.value.isSecretInputActive
                }
            }

            // Historical committed password-prompt lines must NOT re-trigger masking on normal output.
            handle.pushOutput("ls\r\nREADME.md\r\ndemo@lab:~$ ")
            awaitCondition("Historical password lines must not stick masking") {
                manager.state.value.lines.any { it.text == "README.md" } &&
                    !manager.state.value.isSecretInputActive
            }

            // 3. Silent canonical isEchoDisabled == true (no password text on screen) keeps isSecretInputActive == true,
            // excludes secret from history & saved log, and gates Penelope F12 until unmasked.
            handle.echoDisabled.set(true)
            handle.pushOutput(" ")
            awaitCondition("Expected silent isEchoDisabled to activate isSecretInputActive") {
                manager.state.value.isEchoDisabled && manager.state.value.isSecretInputActive
            }
            assertFalse("F12 must be blocked while isEchoDisabled is true", manager.sendControlKey(InteractiveControlKey.F12))

            val silentSecret = "SilentEchoOffPass!88"
            manager.sendInputLine(silentSecret, masked = false)
            awaitCondition("Expected silent secret written to PTY") {
                handle.writtenUtf8().contains("$silentSecret\r")
            }
            assertFalse(manager.historySnapshot().contains(silentSecret))

            // Once echo is restored, isSecretInputActive clears and F12 sends ESC[24~.
            handle.echoDisabled.set(false)
            handle.pushOutput("\r\npenelope> ")
            awaitCondition("Expected unmasking after echo restored") {
                !manager.state.value.isEchoDisabled && !manager.state.value.isSecretInputActive
            }
            val beforeF12 = handle.writtenUtf8()
            assertTrue("F12 must succeed once unmasked", manager.sendControlKey(InteractiveControlKey.F12))
            awaitCondition("Expected F12 sequence written to PTY") {
                handle.writtenUtf8().removePrefix(beforeF12).contains(InteractiveControlKey.F12.sequence)
            }

            // Saved log must never contain either secret.
            val savedLog = manager.saveLog().readText(Charsets.UTF_8)
            assertFalse(savedLog.contains(promptDetectedSecret))
            assertFalse(savedLog.contains(silentSecret))
        } finally {
            manager.terminate()
            scope.cancel()
        }
    }

    @Test
    fun terminateAndTerminateIfMatchingCompleteCleanupWhenCallerIsCancelledMidFlightAndAllowFreshRestart() = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val rootfsDir = tempFolder.newFolder("rootfs-cancel-terminate")
        val logsDir = tempFolder.newFolder("logs-cancel-terminate")

        val firstHandle = FakePtyProcessHandle(pid = 9101, ignoreSigterm = true)
        val secondHandle = FakePtyProcessHandle(pid = 9102, ignoreSigterm = true)
        val bridge = SequentialFakePtyProcessBridge(firstHandle, secondHandle)

        val manager = InteractiveToolSessionManager(
            scope = scope,
            backendProvider = { RecordingBackend() },
            rootfsDir = rootfsDir,
            outputArchiver = OutputArchiver(logsDir),
            ptyBridge = bridge,
            ioDispatcher = Dispatchers.IO,
            flushIntervalMs = 20L,
            terminateGraceMs = 200L,
        )

        try {
            // 1. Start first session and wait until running.
            manager.start(
                manifest = sshManifest(),
                argv = listOf("ssh", "10.10.10.10"),
                displayCommand = "ssh 10.10.10.10",
            )
            awaitCondition("First session did not start") { manager.state.value.isRunning }
            val firstSessionId = manager.state.value.sessionId

            // 2. Invoke terminate() from a caller coroutine on the JUnit test thread and cancel it
            //    mid-flight while stopLocked() is polling waitFor(noHang = true) during terminateGraceMs.
            val callerThread = Thread.currentThread()
            val callerJob = launch {
                manager.terminate()
            }
            awaitCondition("Expected terminate() to enter stopLocked() grace polling") {
                firstHandle.noHangWaitCalls.get() >= 1
            }
            callerJob.cancelAndJoin()
            assertTrue("Caller coroutine must be cancelled immediately", callerJob.isCancelled)

            // 3. Manager MUST still finish cleanup on scope despite caller cancellation.
            awaitCondition("Manager did not complete cleanup after caller cancellation") {
                !manager.state.value.isRunning &&
                    manager.state.value.readiness == TerminalReadiness.ENDED &&
                    manager.state.value.exitCode != null
            }
            assertEquals(137, manager.state.value.exitCode)
            assertTrue(
                "Expected [PocketSec] Session terminated diagnostic line: ${manager.state.value.lines}",
                manager.state.value.lines.any {
                    it.stream == StreamType.SYSTEM && it.text.startsWith("[PocketSec] Session terminated")
                },
            )
            assertNotNull("Expected closeMaster() to be invoked", firstHandle.firstCloseMasterThread.get())
            assertTrue(
                "closeMaster() must not run synchronously on caller thread",
                firstHandle.firstCloseMasterThread.get() !== callerThread,
            )

            // 4. A fresh start() right after terminate() succeeds cleanly and enters isRunning == true again.
            manager.start(
                manifest = sshManifest(),
                argv = listOf("ssh", "10.10.10.11"),
                displayCommand = "ssh 10.10.10.11",
            )
            awaitCondition("Fresh session right after terminate() did not start") {
                manager.state.value.isRunning && manager.state.value.sessionId > firstSessionId
            }
            assertNull("Fresh session must clear prior exitCode", manager.state.value.exitCode)

            // 5. Unrelated toolId in terminateIfMatching() leaves running session untouched.
            manager.terminateIfMatching("nmap")
            assertTrue("Unrelated toolId must not stop active ssh session", manager.state.value.isRunning)

            // 6. Matching terminateIfMatching() cancelled mid-flight still finishes cleanup on scope.
            val matchCallerJob = launch {
                manager.terminateIfMatching("ssh")
            }
            awaitCondition("Expected terminateIfMatching() to enter stopLocked() grace polling") {
                secondHandle.noHangWaitCalls.get() >= 1
            }
            matchCallerJob.cancelAndJoin()
            assertTrue("terminateIfMatching caller must cancel immediately", matchCallerJob.isCancelled)

            awaitCondition("Manager did not complete terminateIfMatching cleanup after caller cancellation") {
                !manager.state.value.isRunning &&
                    manager.state.value.readiness == TerminalReadiness.ENDED &&
                    manager.state.value.exitCode != null
            }
            assertEquals(137, manager.state.value.exitCode)
            assertTrue(
                "Expected [PocketSec] Session terminated line after terminateIfMatching",
                manager.state.value.lines.any {
                    it.stream == StreamType.SYSTEM && it.text.startsWith("[PocketSec] Session terminated")
                },
            )
            assertNotNull("Expected closeMaster() to be invoked on second handle", secondHandle.firstCloseMasterThread.get())
            assertTrue(
                "terminateIfMatching closeMaster() must not run synchronously on caller thread",
                secondHandle.firstCloseMasterThread.get() !== callerThread,
            )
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

    private class SequentialFakePtyProcessBridge(
        vararg handles: FakePtyProcessHandle,
    ) : PtyProcessBridge {
        private val queue = ArrayDeque(handles.toList())

        override fun spawn(
            executablePath: String,
            argv: List<String>,
            environment: Map<String, String>,
            workingDirectory: File?,
            rows: Int,
            cols: Int,
        ): PtyProcessHandle {
            val next = synchronized(queue) { queue.removeFirst() }
            next.lastRows.set(rows)
            next.lastCols.set(cols)
            return next
        }
    }

    private class FakePtyProcessHandle(
        override val pid: Int,
        private val ignoreSigterm: Boolean = false,
        private val blockWriteUntilClosed: Boolean = false,
    ) : PtyProcessHandle {

        private val outputQueue = LinkedBlockingQueue<ByteArray>()
        private val writtenLock = Any()
        private val writtenStream = ByteArrayOutputStream()
        private val closed = AtomicBoolean(false)
        private val closedLatch = CountDownLatch(1)

        val echoDisabled = AtomicBoolean(false)
        val receivedSignals: MutableList<Int> = Collections.synchronizedList(mutableListOf())
        val closeMasterCount = AtomicInteger(0)
        val noHangWaitCalls = AtomicInteger(0)
        val blockingWaitCalls = AtomicInteger(0)
        val lastRows = AtomicInteger(0)
        val lastCols = AtomicInteger(0)
        val writeEnteredLatch = CountDownLatch(1)
        val firstCloseMasterThread = AtomicReference<Thread?>(null)

        @Volatile
        private var exitCode: Int? = null

        fun pushOutput(text: String) {
            outputQueue.offer(text.toByteArray(Charsets.UTF_8))
        }

        fun pushEofWithoutExiting() {
            outputQueue.offer(EOF_SENTINEL)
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
            writeEnteredLatch.countDown()
            if (blockWriteUntilClosed) {
                try {
                    closedLatch.await(5L, TimeUnit.SECONDS)
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                }
                throw IOException("PTY write canceled on close")
            }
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
            firstCloseMasterThread.compareAndSet(null, Thread.currentThread())
            closeMasterCount.incrementAndGet()
            if (closed.compareAndSet(false, true)) {
                closedLatch.countDown()
                outputQueue.offer(EOF_SENTINEL)
            }
        }

        companion object {
            private val EOF_SENTINEL = ByteArray(0)
        }
    }
}

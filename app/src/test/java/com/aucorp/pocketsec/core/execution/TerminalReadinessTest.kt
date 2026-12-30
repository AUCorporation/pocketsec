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
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.io.IOException
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.atomic.AtomicBoolean

class TerminalReadinessTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    @Test
    fun evaluatorSshDistinguishesTraceFatalErrorsAndValidInteractivePrompts() {
        // Silent while connecting -> CONNECTING.
        assertEquals(
            TerminalReadiness.CONNECTING,
            TerminalReadinessEvaluator.evaluateSnapshot(
                toolId = "ssh",
                isRunning = true,
                isEchoDisabled = false,
                lines = emptyList(),
            ),
        )

        // SSH verbose handshake trace and fatal errors never trigger READY.
        assertEquals(
            TerminalReadiness.CONNECTING,
            TerminalReadinessEvaluator.evaluateSnapshot(
                toolId = "ssh",
                isRunning = true,
                isEchoDisabled = false,
                lines = listOf(
                    "OpenSSH_9.9p1, OpenSSL 3.3.2",
                    "debug1: Connecting to 10.10.10.10 [10.10.10.10] port 22.",
                    "ssh: connect to host 10.10.10.10 port 22: Connection refused",
                ),
            ),
        )
        assertEquals(
            TerminalReadiness.CONNECTING,
            TerminalReadinessEvaluator.evaluateSnapshot(
                toolId = "ssh",
                isRunning = true,
                isEchoDisabled = false,
                lines = listOf("ssh: Could not resolve hostname bad.lab: Name does not resolve"),
            ),
        )

        // Host-key prompt, password prompt, ECHO-off, and remote shell trigger READY.
        assertEquals(
            TerminalReadiness.READY,
            TerminalReadinessEvaluator.evaluateSnapshot(
                toolId = "ssh",
                isRunning = true,
                isEchoDisabled = false,
                lines = listOf("Are you sure you want to continue connecting (yes/no/[fingerprint])? "),
            ),
        )
        assertEquals(
            TerminalReadiness.READY,
            TerminalReadinessEvaluator.evaluateSnapshot(
                toolId = "ssh",
                isRunning = true,
                isEchoDisabled = false,
                lines = listOf("demo@10.10.10.10's password: "),
            ),
        )
        assertEquals(
            TerminalReadiness.READY,
            TerminalReadinessEvaluator.evaluateSnapshot(
                toolId = "ssh",
                isRunning = true,
                isEchoDisabled = true,
                lines = emptyList(),
            ),
        )
        assertEquals(
            TerminalReadiness.READY,
            TerminalReadinessEvaluator.evaluateSnapshot(
                toolId = "ssh",
                isRunning = true,
                isEchoDisabled = false,
                lines = listOf(
                    "Warning: Permanently added '10.10.10.10' (ED25519) to the list of known hosts.",
                    "Welcome to lab-box",
                ),
            ),
        )

        // Once not running -> ENDED even if valid prompts were previously shown.
        assertEquals(
            TerminalReadiness.ENDED,
            TerminalReadinessEvaluator.evaluateSnapshot(
                toolId = "ssh",
                isRunning = false,
                isEchoDisabled = false,
                lines = listOf("demo@lab:~$ "),
            ),
        )
    }

    @Test
    fun evaluatorBlocksOpenSshHostKeyMismatchAndFatalTransportAuthErrors() {
        // OpenSSH host-key mismatch banner must stay CONNECTING on every single line (never flash READY on @@@ border).
        var assessment = TerminalReadinessEvaluator.initialForStart()
        val hostKeyMismatchLines = listOf(
            "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@",
            "@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @",
            "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@",
            "IT IS POSSIBLE THAT SOMEONE IS DOING SOMETHING NASTY!",
            "Offending ED25519 key in /root/.ssh/known_hosts:1",
            "Host key verification failed.",
        )
        for (line in hostKeyMismatchLines) {
            assessment = TerminalReadinessEvaluator.onOutputLine(
                toolId = "ssh",
                current = assessment,
                line = line,
                isRunning = true,
                isEchoDisabled = false,
            )
            assertEquals(
                "Host-key mismatch line '$line' must never promote ssh to READY",
                TerminalReadiness.CONNECTING,
                assessment.readiness,
            )
        }
        assertTrue("Expected fatalErrorSeen after host-key mismatch", assessment.fatalErrorSeen)
        assertEquals(
            TerminalReadiness.ENDED,
            TerminalReadinessEvaluator.onSessionEnded(assessment).readiness,
        )

        // Fatal OpenSSH transport, negotiation, auth, and config errors must never promote to READY.
        for (fatalLine in listOf(
            "kex_exchange_identification: read: Connection reset by peer",
            "Unable to negotiate with 10.10.10.10 port 22: no matching host key type found.",
            "Received disconnect from 10.10.10.10 port 22:2: Too many authentication failures",
            "Connection closed by 10.10.10.10 port 22",
            "Bad port '99999'",
            "/root/.ssh/config: line 1: Bad configuration option: foo",
        )) {
            assertEquals(
                "Expected fatal SSH line '$fatalLine' never to trigger READY",
                TerminalReadiness.CONNECTING,
                TerminalReadinessEvaluator.evaluateSnapshot(
                    toolId = "ssh",
                    isRunning = true,
                    isEchoDisabled = false,
                    lines = listOf(fatalLine),
                ),
            )
        }
    }

    @Test
    fun evaluatorIgnoresProotWarningsAndBlocksProotChrootStartupFailures() {
        // Harmless proot warning alone stays CONNECTING, then transitions to READY once real prompt arrives.
        var warningThenPrompt = TerminalReadinessEvaluator.initialForStart()
        warningThenPrompt = TerminalReadinessEvaluator.onOutputLine(
            toolId = "ssh",
            current = warningThenPrompt,
            line = "proot warning: can't sanitize binding \"/dev\": Permission denied",
            isRunning = true,
            isEchoDisabled = false,
        )
        assertEquals(TerminalReadiness.CONNECTING, warningThenPrompt.readiness)
        assertFalse(warningThenPrompt.fatalErrorSeen)
        warningThenPrompt = TerminalReadinessEvaluator.onOutputLine(
            toolId = "ssh",
            current = warningThenPrompt,
            line = "demo@10.10.10.10's password: ",
            isRunning = true,
            isEchoDisabled = true,
        )
        assertEquals(TerminalReadiness.READY, warningThenPrompt.readiness)

        // PRoot and chroot startup failures must stay non-ready across ssh, netcat (even past quiet timer), and radare2.
        for (toolId in listOf("ssh", "netcat", "radare2")) {
            for (failureSeq in listOf(
                listOf(
                    "proot warning: can't sanitize binding \"/proc\"",
                    "proot error: '/usr/bin/tool' not found (root = /data/rootfs)",
                ),
                listOf("env: can't execute 'r2': No such file or directory"),
                listOf("chroot: can't execute '/usr/bin/nc': Permission denied"),
                listOf("cannot find file '/work/missing.elf'"),
            )) {
                assertEquals(
                    "Expected PRoot/chroot failure $failureSeq on '$toolId' never to become READY",
                    TerminalReadiness.CONNECTING,
                    TerminalReadinessEvaluator.evaluateSnapshot(
                        toolId = toolId,
                        isRunning = true,
                        isEchoDisabled = false,
                        lines = failureSeq,
                        quietStabilityElapsed = true,
                    ),
                )
            }
        }
    }

    @Test
    fun evaluatorNetcatBlocksFatalErrorsAndSupportsVerboseAndQuietReadiness() {
        for (fatalLine in listOf(
            "nc: connect to 10.10.10.10 port 80 (tcp) failed: Connection refused",
            "nc: getaddrinfo for host \"nope.lab\" port 80: Name does not resolve",
            "usage: nc [-46CDdFhklNnrStUuvZz] [destination] [port]",
            "nc: bind failed: Address already in use",
        )) {
            assertEquals(
                "Expected fatal line '$fatalLine' to keep netcat out of READY even after quiet timer",
                TerminalReadiness.CONNECTING,
                TerminalReadinessEvaluator.evaluateSnapshot(
                    toolId = "netcat",
                    isRunning = true,
                    isEchoDisabled = false,
                    lines = listOf(fatalLine),
                    quietStabilityElapsed = true,
                ),
            )
        }

        for (readyLine in listOf(
            "Listening on 0.0.0.0 4444",
            "Connection to 10.10.10.10 80 port [tcp/http] succeeded!",
            "10.10.10.10 (10.10.10.10:80) open",
            "Connection received on 10.10.10.5 52341",
            "220 mail.lab ESMTP",
        )) {
            assertEquals(
                "Expected '$readyLine' to transition netcat to READY",
                TerminalReadiness.READY,
                TerminalReadinessEvaluator.evaluateSnapshot(
                    toolId = "netcat",
                    isRunning = true,
                    isEchoDisabled = false,
                    lines = listOf(readyLine),
                ),
            )
        }

        // Silent live netcat stays CONNECTING before stability threshold, READY after.
        assertEquals(
            TerminalReadiness.CONNECTING,
            TerminalReadinessEvaluator.evaluateSnapshot(
                toolId = "netcat",
                isRunning = true,
                isEchoDisabled = false,
                lines = emptyList(),
                quietStabilityElapsed = false,
            ),
        )
        assertEquals(
            TerminalReadiness.READY,
            TerminalReadinessEvaluator.evaluateSnapshot(
                toolId = "netcat",
                isRunning = true,
                isEchoDisabled = false,
                lines = emptyList(),
                quietStabilityElapsed = true,
            ),
        )
    }

    @Test
    fun evaluatorRadare2ReadyOnPromptOrAnalysisAndBlocksFatalOpenErrors() {
        assertEquals(
            TerminalReadiness.READY,
            TerminalReadinessEvaluator.evaluateSnapshot(
                toolId = "radare2",
                isRunning = true,
                isEchoDisabled = false,
                lines = listOf("[0x00001000]> "),
            ),
        )
        assertEquals(
            TerminalReadiness.READY,
            TerminalReadinessEvaluator.evaluateSnapshot(
                toolId = "radare2",
                isRunning = true,
                isEchoDisabled = false,
                lines = listOf("[x] Analyze all flags starting with sym. and entry0 (aa)"),
            ),
        )

        for (fatalLine in listOf(
            "ERROR: Cannot open '/work/missing.bin'",
            "No such file or directory",
            "Permission denied",
            "Usage: r2 [-ACdfLMnNqStuvwzX] [-P patch] [-p prj] ...",
        )) {
            assertEquals(
                "Expected fatal radare2 line '$fatalLine' never to trigger READY",
                TerminalReadiness.CONNECTING,
                TerminalReadinessEvaluator.evaluateSnapshot(
                    toolId = "radare2",
                    isRunning = true,
                    isEchoDisabled = false,
                    lines = listOf(fatalLine),
                ),
            )
        }
    }

    @Test
    fun evaluatorMariaDbAndSmbClientPromoteOnValidPromptsAndBlockFatalErrors(): Unit {
        // MariaDB: ready on Enter password:, ECHO-off, Welcome to the MariaDB monitor, or MariaDB [prompt].
        for (readyLine in listOf(
            "Enter password: ",
            "Welcome to the MariaDB monitor.  Commands end with ; or \\g.",
            "Welcome to the MySQL monitor.",
            "MariaDB [(none)]> ",
            "MySQL [app_db]> ",
        )) {
            assertEquals(
                "Expected MariaDB line '$readyLine' to trigger READY",
                TerminalReadiness.READY,
                TerminalReadinessEvaluator.evaluateSnapshot(
                    toolId = "mariadb",
                    isRunning = true,
                    isEchoDisabled = false,
                    lines = listOf(readyLine),
                ),
            )
        }
        assertEquals(
            TerminalReadiness.READY,
            TerminalReadinessEvaluator.evaluateSnapshot(
                toolId = "mariadb",
                isRunning = true,
                isEchoDisabled = true,
                lines = emptyList(),
            ),
        )
        for (fatalLine in listOf(
            "ERROR 1045 (28000): Access denied for user 'root'@'10.10.10.10' (using password: YES)",
            "ERROR 2002 (HY000): Can't connect to server on '10.10.10.10' (111)",
            "ERROR 2003 (HY000): Can't connect to MySQL server on '10.10.10.10:3306'",
            "ERROR 2005 (HY000): Unknown server host 'bad.lab'",
        )) {
            assertEquals(
                "Expected fatal MariaDB line '$fatalLine' never to trigger READY",
                TerminalReadiness.CONNECTING,
                TerminalReadinessEvaluator.evaluateSnapshot(
                    toolId = "mariadb",
                    isRunning = true,
                    isEchoDisabled = false,
                    lines = listOf(fatalLine),
                ),
            )
        }

        // smbclient: ready on Password for, ECHO-off, or smb: \ prompt.
        for (readyLine in listOf(
            "Password for [WORKGROUP\\alice]:",
            "smb: \\> ",
            "smb: \\reports\\> ",
        )) {
            assertEquals(
                "Expected smbclient line '$readyLine' to trigger READY",
                TerminalReadiness.READY,
                TerminalReadinessEvaluator.evaluateSnapshot(
                    toolId = "smbclient",
                    isRunning = true,
                    isEchoDisabled = false,
                    lines = listOf(readyLine),
                ),
            )
        }
        assertEquals(
            TerminalReadiness.READY,
            TerminalReadinessEvaluator.evaluateSnapshot(
                toolId = "smbclient",
                isRunning = true,
                isEchoDisabled = true,
                lines = emptyList(),
            ),
        )
        for (fatalLine in listOf(
            "session setup failed: NT_STATUS_LOGON_FAILURE",
            "tree connect failed: NT_STATUS_ACCESS_DENIED",
            "do_connect: Connection to 10.10.10.10 failed (Error NT_STATUS_CONNECTION_REFUSED)",
            "tree connect failed: NT_STATUS_BAD_NETWORK_NAME",
        )) {
            assertEquals(
                "Expected fatal smbclient line '$fatalLine' never to trigger READY",
                TerminalReadiness.CONNECTING,
                TerminalReadinessEvaluator.evaluateSnapshot(
                    toolId = "smbclient",
                    isRunning = true,
                    isEchoDisabled = false,
                    lines = listOf(fatalLine),
                ),
            )
        }
    }

    @Test
    fun evaluatorV030ToolsPromoteOnValidPromptsAndBlockFatalErrors(): Unit {
        // 1. sqlite3
        assertEquals(
            TerminalReadiness.READY,
            TerminalReadinessEvaluator.evaluateSnapshot(
                toolId = "sqlite3",
                isRunning = true,
                isEchoDisabled = false,
                lines = listOf("SQLite version 3.47.0", "sqlite> "),
            ),
        )
        for (fatal in listOf(
            "Error: unable to open database \"/work/missing.db\"",
            "Error: file is not a database",
        )) {
            assertEquals(
                TerminalReadiness.CONNECTING,
                TerminalReadinessEvaluator.evaluateSnapshot(
                    toolId = "sqlite3",
                    isRunning = true,
                    isEchoDisabled = false,
                    lines = listOf(fatal),
                ),
            )
        }

        // 2. psql
        for (ready in listOf(
            "Password for user postgres: ",
            "Type \"help\" for help.",
            "postgres=# ",
            "app_db=> ",
        )) {
            assertEquals(
                "Expected psql line '$ready' to promote to READY",
                TerminalReadiness.READY,
                TerminalReadinessEvaluator.evaluateSnapshot(
                    toolId = "psql",
                    isRunning = true,
                    isEchoDisabled = false,
                    lines = listOf(ready),
                ),
            )
        }
        assertEquals(
            TerminalReadiness.READY,
            TerminalReadinessEvaluator.evaluateSnapshot(
                toolId = "psql",
                isRunning = true,
                isEchoDisabled = true,
                lines = emptyList(),
            ),
        )
        for (fatal in listOf(
            "psql: error: connection to server at \"10.10.10.10\", port 5432 failed: FATAL: password authentication failed for user \"postgres\"",
            "psql: error: could not translate host name \"bad.lab\" to address",
        )) {
            assertEquals(
                TerminalReadiness.CONNECTING,
                TerminalReadinessEvaluator.evaluateSnapshot(
                    toolId = "psql",
                    isRunning = true,
                    isEchoDisabled = false,
                    lines = listOf(fatal),
                ),
            )
        }

        // 3. sftp
        for (ready in listOf(
            "Are you sure you want to continue connecting (yes/no/[fingerprint])? ",
            "demo@10.10.10.10's password: ",
            "Connected to 10.10.10.10.",
            "sftp> ",
        )) {
            assertEquals(
                TerminalReadiness.READY,
                TerminalReadinessEvaluator.evaluateSnapshot(
                    toolId = "sftp",
                    isRunning = true,
                    isEchoDisabled = false,
                    lines = listOf(ready),
                ),
            )
        }
        assertEquals(
            TerminalReadiness.CONNECTING,
            TerminalReadinessEvaluator.evaluateSnapshot(
                toolId = "sftp",
                isRunning = true,
                isEchoDisabled = false,
                lines = listOf("@@@@@@@@@@@@@@@@@@@@", "Host key verification failed."),
            ),
        )

        // 4. redis-cli
        assertEquals(
            TerminalReadiness.READY,
            TerminalReadinessEvaluator.evaluateSnapshot(
                toolId = "redis-cli",
                isRunning = true,
                isEchoDisabled = false,
                lines = listOf("10.10.10.10:6379> "),
            ),
        )
        assertEquals(
            TerminalReadiness.CONNECTING,
            TerminalReadinessEvaluator.evaluateSnapshot(
                toolId = "redis-cli",
                isRunning = true,
                isEchoDisabled = false,
                lines = listOf("not connected> "),
            ),
        )
        for (fatal in listOf(
            "Could not connect to Redis at 10.10.10.10:6379: Connection refused",
            "WRONGPASS invalid username-password pair",
            "ERR invalid password",
        )) {
            assertEquals(
                TerminalReadiness.CONNECTING,
                TerminalReadinessEvaluator.evaluateSnapshot(
                    toolId = "redis-cli",
                    isRunning = true,
                    isEchoDisabled = false,
                    lines = listOf(fatal),
                ),
            )
        }

        // 5. socat (quiet stability + connect/listen ready; fatal on socat[...] E errors, not N/I notices)
        assertEquals(
            TerminalReadiness.CONNECTING,
            TerminalReadinessEvaluator.evaluateSnapshot(
                toolId = "socat",
                isRunning = true,
                isEchoDisabled = false,
                lines = listOf("2026/01/01 12:00:00 socat[1234] N opening connection to AF=2 10.10.10.10:80"),
                quietStabilityElapsed = false,
            ),
        )
        assertEquals(
            TerminalReadiness.READY,
            TerminalReadinessEvaluator.evaluateSnapshot(
                toolId = "socat",
                isRunning = true,
                isEchoDisabled = false,
                lines = listOf("2026/01/01 12:00:00 socat[1234] N opening connection to AF=2 10.10.10.10:80"),
                quietStabilityElapsed = true,
            ),
        )
        assertEquals(
            TerminalReadiness.READY,
            TerminalReadinessEvaluator.evaluateSnapshot(
                toolId = "socat",
                isRunning = true,
                isEchoDisabled = false,
                lines = listOf("2026/01/01 12:00:00 socat[1234] N starting data transfer loop with FDs [0,1] and [5,5]"),
            ),
        )
        assertEquals(
            TerminalReadiness.CONNECTING,
            TerminalReadinessEvaluator.evaluateSnapshot(
                toolId = "socat",
                isRunning = true,
                isEchoDisabled = false,
                lines = listOf("2026/01/01 12:00:00 socat[1234] E connect(5, AF=2 10.10.10.10:80, 16): Connection refused"),
                quietStabilityElapsed = true,
            ),
        )
        assertEquals(
            "socat F-level fatal errors must never promote to READY",
            TerminalReadiness.CONNECTING,
            TerminalReadinessEvaluator.evaluateSnapshot(
                toolId = "socat",
                isRunning = true,
                isEchoDisabled = false,
                lines = listOf("2026/01/01 12:00:00 socat[1234] F SSL_connect(): certificate verify failed"),
                quietStabilityElapsed = true,
            ),
        )

        // Benign banners mentioning "Connection to server" must NOT falsely block READY on SSH/netcat/socat.
        for (toolId in listOf("ssh", "netcat", "socat")) {
            assertEquals(
                "Benign banner on '$toolId' must promote to READY",
                TerminalReadiness.READY,
                TerminalReadinessEvaluator.evaluateSnapshot(
                    toolId = toolId,
                    isRunning = true,
                    isEchoDisabled = false,
                    lines = listOf("Welcome! Connection to server established."),
                ),
            )
        }
    }

    @Test
    fun managerInvokesOnSessionCleanupExactlyOnceOnExit(): Unit = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val rootfsDir = tempFolder.newFolder("rootfs-cleanup-hook")
        val logsDir = tempFolder.newFolder("logs-cleanup-hook")
        val handle = ScriptedPtyHandle(pid = 7401)
        val cleanupCount = java.util.concurrent.atomic.AtomicInteger(0)

        val manager = InteractiveToolSessionManager(
            scope = scope,
            backendProvider = { StubBackend() },
            rootfsDir = rootfsDir,
            outputArchiver = OutputArchiver(logsDir),
            ptyBridge = StaticBridge(handle),
            ioDispatcher = Dispatchers.IO,
            flushIntervalMs = 15L,
        )

        try {
            manager.start(
                manifest = testManifest("mariadb", "MariaDB Client", "mariadb", ToolExecutionMode.HYBRID),
                argv = listOf("mariadb", "-h", "10.10.10.10", "-u", "root"),
                displayCommand = "mariadb -h 10.10.10.10 -u root",
                onSessionCleanup = { cleanupCount.incrementAndGet() },
            )
            awaitCondition("MariaDB session did not start") { manager.state.value.isRunning }
            handle.pushOutput("MariaDB [(none)]> ")
            awaitCondition("MariaDB should become READY on prompt") {
                manager.state.value.readiness == TerminalReadiness.READY
            }

            handle.complete(exitCode = 0)
            awaitCondition("Session cleanup hook must execute on exit") {
                !manager.state.value.isRunning && cleanupCount.get() == 1
            }
            assertEquals(1, cleanupCount.get())
        } finally {
            manager.terminate()
            scope.cancel()
        }
    }

    @Test
    fun managerSshReadinessTransitionsAndBlocksFatalFailures(): Unit = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val rootfsDir = tempFolder.newFolder("rootfs-ssh-ready")
        val logsDir = tempFolder.newFolder("logs-ssh-ready")

        // 1. Valid interactive SSH lifecycle: NOT_APPLICABLE -> CONNECTING -> READY -> ENDED.
        val okHandle = ScriptedPtyHandle(pid = 7101)
        val manager = InteractiveToolSessionManager(
            scope = scope,
            backendProvider = { StubBackend() },
            rootfsDir = rootfsDir,
            outputArchiver = OutputArchiver(logsDir),
            ptyBridge = StaticBridge(okHandle),
            ioDispatcher = Dispatchers.IO,
            flushIntervalMs = 15L,
            netcatQuietReadyDelayMs = 60L,
        )

        try {
            assertEquals(TerminalReadiness.NOT_APPLICABLE, manager.state.value.readiness)
            assertFalse(manager.state.value.canOpenTerminal)

            manager.start(
                manifest = testManifest("ssh", "SSH Client", "ssh", ToolExecutionMode.INTERACTIVE),
                argv = listOf("ssh", "10.10.10.10"),
                displayCommand = "ssh 10.10.10.10",
            )
            awaitCondition("SSH session did not start") { manager.state.value.isRunning }
            assertEquals(TerminalReadiness.CONNECTING, manager.state.value.readiness)
            assertFalse(manager.state.value.canOpenTerminal)

            okHandle.pushOutput("Are you sure you want to continue connecting (yes/no/[fingerprint])? ")
            awaitCondition("SSH should become READY on host-key prompt") {
                manager.state.value.readiness == TerminalReadiness.READY && manager.state.value.canOpenTerminal
            }

            okHandle.complete(exitCode = 0)
            awaitCondition("SSH should transition to ENDED on exit") {
                !manager.state.value.isRunning && manager.state.value.readiness == TerminalReadiness.ENDED
            }
            assertFalse(manager.state.value.canOpenTerminal)

            // Clearing output after exit returns readiness to NOT_APPLICABLE.
            manager.clearOutput()
            assertEquals(TerminalReadiness.NOT_APPLICABLE, manager.state.value.readiness)
        } finally {
            manager.terminate()
        }

        // 2. Fatal SSH connection refused never transitions to READY and preserves output.
        val refusedHandle = ScriptedPtyHandle(pid = 7102)
        val refusedManager = InteractiveToolSessionManager(
            scope = scope,
            backendProvider = { StubBackend() },
            rootfsDir = rootfsDir,
            outputArchiver = OutputArchiver(logsDir),
            ptyBridge = StaticBridge(refusedHandle),
            ioDispatcher = Dispatchers.IO,
            flushIntervalMs = 15L,
        )
        val sawReady = AtomicBoolean(false)
        try {
            refusedManager.start(
                manifest = testManifest("ssh", "SSH Client", "ssh", ToolExecutionMode.INTERACTIVE),
                argv = listOf("ssh", "10.10.10.10"),
                displayCommand = "ssh 10.10.10.10",
            )
            awaitCondition("Refused SSH session did not start") { refusedManager.state.value.isRunning }
            refusedHandle.pushOutput("ssh: connect to host 10.10.10.10 port 22: Connection refused\r\n")
            delay(50L)
            if (refusedManager.state.value.readiness == TerminalReadiness.READY) {
                sawReady.set(true)
            }
            assertEquals(TerminalReadiness.CONNECTING, refusedManager.state.value.readiness)
            assertFalse(refusedManager.state.value.canOpenTerminal)

            refusedHandle.complete(exitCode = 255)
            awaitCondition("Refused SSH session did not end") {
                !refusedManager.state.value.isRunning && refusedManager.state.value.readiness == TerminalReadiness.ENDED
            }
            assertFalse("Connection refused must never flash READY", sawReady.get())
            assertTrue(
                "Fatal output must remain preserved in RingBufferLogStore",
                refusedManager.state.value.lines.any { it.text.contains("Connection refused") },
            )
        } finally {
            refusedManager.terminate()
            scope.cancel()
        }
    }

    @Test
    fun managerNetcatQuietTimerPromotesLiveSessionAndBlocksFatalErrors(): Unit = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val rootfsDir = tempFolder.newFolder("rootfs-nc-ready")
        val logsDir = tempFolder.newFolder("logs-nc-ready")
        val netcatManifest = testManifest("netcat", "Netcat", "nc", ToolExecutionMode.HYBRID)

        // 1. Quiet live netcat session promotes CONNECTING -> READY after netcatQuietReadyDelayMs, then ENDED on exit.
        val quietHandle = ScriptedPtyHandle(pid = 7201)
        val quietManager = InteractiveToolSessionManager(
            scope = scope,
            backendProvider = { StubBackend() },
            rootfsDir = rootfsDir,
            outputArchiver = OutputArchiver(logsDir),
            ptyBridge = StaticBridge(quietHandle),
            ioDispatcher = Dispatchers.IO,
            flushIntervalMs = 15L,
            netcatQuietReadyDelayMs = 80L,
        )
        try {
            quietManager.start(
                manifest = netcatManifest,
                argv = listOf("nc", "-l", "4444"),
                displayCommand = "nc -l 4444",
            )
            awaitCondition("Quiet netcat session did not start") { quietManager.state.value.isRunning }
            assertEquals(TerminalReadiness.CONNECTING, quietManager.state.value.readiness)

            awaitCondition("Quiet live netcat should transition to READY after stability delay") {
                quietManager.state.value.readiness == TerminalReadiness.READY && quietManager.state.value.canOpenTerminal
            }

            // Clearing output while running keeps READY intact.
            quietManager.clearOutput()
            assertEquals(TerminalReadiness.READY, quietManager.state.value.readiness)

            quietHandle.complete(exitCode = 0)
            awaitCondition("Quiet netcat should transition immediately to ENDED on exit") {
                !quietManager.state.value.isRunning && quietManager.state.value.readiness == TerminalReadiness.ENDED
            }
            assertFalse(quietManager.state.value.canOpenTerminal)
        } finally {
            quietManager.terminate()
        }

        // 2. Fatal netcat error stays non-ready even past netcatQuietReadyDelayMs.
        val fatalHandle = ScriptedPtyHandle(pid = 7202)
        val fatalManager = InteractiveToolSessionManager(
            scope = scope,
            backendProvider = { StubBackend() },
            rootfsDir = rootfsDir,
            outputArchiver = OutputArchiver(logsDir),
            ptyBridge = StaticBridge(fatalHandle),
            ioDispatcher = Dispatchers.IO,
            flushIntervalMs = 15L,
            netcatQuietReadyDelayMs = 60L,
        )
        try {
            fatalManager.start(
                manifest = netcatManifest,
                argv = listOf("nc", "-v", "10.10.10.10", "9999"),
                displayCommand = "nc -v 10.10.10.10 9999",
            )
            awaitCondition("Fatal netcat session did not start") { fatalManager.state.value.isRunning }
            fatalHandle.pushOutput("nc: connect to 10.10.10.10 port 9999 (tcp) failed: Connection refused\r\n")
            delay(130L)
            assertEquals(
                "Quiet stability timer must NOT promote netcat after Connection refused",
                TerminalReadiness.CONNECTING,
                fatalManager.state.value.readiness,
            )
            assertFalse(fatalManager.state.value.canOpenTerminal)

            fatalHandle.complete(exitCode = 1)
            awaitCondition("Fatal netcat did not end") {
                !fatalManager.state.value.isRunning && fatalManager.state.value.readiness == TerminalReadiness.ENDED
            }
        } finally {
            fatalManager.terminate()
        }

        // 3. Verbose netcat listener confirmation immediately transitions to READY (before long quiet delay).
        val verboseHandle = ScriptedPtyHandle(pid = 7203)
        val verboseManager = InteractiveToolSessionManager(
            scope = scope,
            backendProvider = { StubBackend() },
            rootfsDir = rootfsDir,
            outputArchiver = OutputArchiver(logsDir),
            ptyBridge = StaticBridge(verboseHandle),
            ioDispatcher = Dispatchers.IO,
            flushIntervalMs = 15L,
            netcatQuietReadyDelayMs = 10_000L,
        )
        try {
            verboseManager.start(
                manifest = netcatManifest,
                argv = listOf("nc", "-l", "-v", "4444"),
                displayCommand = "nc -l -v 4444",
            )
            awaitCondition("Verbose netcat did not start") { verboseManager.state.value.isRunning }
            verboseHandle.pushOutput("Listening on 0.0.0.0 4444\r\n")
            awaitCondition("Verbose netcat should immediately transition to READY") {
                verboseManager.state.value.readiness == TerminalReadiness.READY && verboseManager.state.value.canOpenTerminal
            }
        } finally {
            verboseManager.terminate()
            scope.cancel()
        }
    }

    @Test
    fun managerRadare2ReadinessPromotesOnPromptAndEndsWithoutReadyOnOpenError(): Unit = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val rootfsDir = tempFolder.newFolder("rootfs-r2-ready")
        val logsDir = tempFolder.newFolder("logs-r2-ready")
        val r2Manifest = testManifest("radare2", "radare2", "r2", ToolExecutionMode.HYBRID)

        // 1. Valid radare2 prompt transitions to READY.
        val okHandle = ScriptedPtyHandle(pid = 7301)
        val okManager = InteractiveToolSessionManager(
            scope = scope,
            backendProvider = { StubBackend() },
            rootfsDir = rootfsDir,
            outputArchiver = OutputArchiver(logsDir),
            ptyBridge = StaticBridge(okHandle),
            ioDispatcher = Dispatchers.IO,
            flushIntervalMs = 15L,
        )
        try {
            okManager.start(
                manifest = r2Manifest,
                argv = listOf("r2", "/work/challenge.elf"),
                displayCommand = "r2 /work/challenge.elf",
            )
            awaitCondition("radare2 session did not start") { okManager.state.value.isRunning }
            assertEquals(TerminalReadiness.CONNECTING, okManager.state.value.readiness)

            okHandle.pushOutput("[0x00001000]> ")
            awaitCondition("radare2 should become READY on [0x...] prompt") {
                okManager.state.value.readiness == TerminalReadiness.READY && okManager.state.value.canOpenTerminal
            }

            okHandle.complete(exitCode = 0)
            awaitCondition("radare2 did not end") {
                !okManager.state.value.isRunning && okManager.state.value.readiness == TerminalReadiness.ENDED
            }
        } finally {
            okManager.terminate()
        }

        // 2. Missing binary path prints Cannot open and exits -> ENDED without ever becoming READY.
        val errHandle = ScriptedPtyHandle(pid = 7302)
        val errManager = InteractiveToolSessionManager(
            scope = scope,
            backendProvider = { StubBackend() },
            rootfsDir = rootfsDir,
            outputArchiver = OutputArchiver(logsDir),
            ptyBridge = StaticBridge(errHandle),
            ioDispatcher = Dispatchers.IO,
            flushIntervalMs = 15L,
        )
        try {
            errManager.start(
                manifest = r2Manifest,
                argv = listOf("r2", "/work/missing.bin"),
                displayCommand = "r2 /work/missing.bin",
            )
            awaitCondition("Missing-file radare2 did not start") { errManager.state.value.isRunning }
            errHandle.pushOutput("ERROR: Cannot open '/work/missing.bin'\r\n")
            delay(50L)
            assertEquals(TerminalReadiness.CONNECTING, errManager.state.value.readiness)
            assertFalse(errManager.state.value.canOpenTerminal)

            errHandle.complete(exitCode = 1)
            awaitCondition("Missing-file radare2 did not end") {
                !errManager.state.value.isRunning && errManager.state.value.readiness == TerminalReadiness.ENDED
            }
            assertTrue(
                errManager.state.value.lines.any { it.text.contains("Cannot open") },
            )
        } finally {
            errManager.terminate()
            scope.cancel()
        }
    }

    private fun testManifest(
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
        estimatedSizeMb = 1.0,
        guidePath = "guides/$id.md",
        legal = ModuleLegal(
            licenseSpdx = "MIT",
            upstreamUrl = "https://example.org",
            licenseUrl = "https://example.org/LICENSE",
            distribution = LegalDistribution.RUNTIME_DOWNLOAD,
        ),
        parameters = emptyList(),
    )

    private suspend fun awaitCondition(
        failureMessage: String,
        timeoutMs: Long = 3_000L,
        predicate: () -> Boolean,
    ) {
        withTimeout(timeoutMs) {
            while (!predicate()) {
                delay(15L)
            }
        }
        assertTrue(failureMessage, predicate())
    }

    private class StubBackend : ExecutionBackend {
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

    private class StaticBridge(private val handle: ScriptedPtyHandle) : PtyProcessBridge {
        override fun spawn(
            executablePath: String,
            argv: List<String>,
            environment: Map<String, String>,
            workingDirectory: File?,
            rows: Int,
            cols: Int,
        ): PtyProcessHandle = handle
    }

    private class ScriptedPtyHandle(override val pid: Int) : PtyProcessHandle {
        private val queue = LinkedBlockingQueue<ByteArray>()
        private val closed = AtomicBoolean(false)
        val echoDisabled = AtomicBoolean(false)

        @Volatile
        private var exitCode: Int? = null

        fun pushOutput(text: String) {
            queue.offer(text.toByteArray(Charsets.UTF_8))
        }

        fun complete(exitCode: Int) {
            this.exitCode = exitCode
            queue.offer(EOF)
        }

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

        override fun isEchoDisabled(): Boolean = echoDisabled.get()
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

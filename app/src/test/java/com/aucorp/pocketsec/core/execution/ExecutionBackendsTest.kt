package com.aucorp.pocketsec.core.execution

import com.aucorp.pocketsec.core.ExecutionConfig
import com.aucorp.pocketsec.core.ExecutionMode
import com.aucorp.pocketsec.core.explorer.SftpAskpassSidecar
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.launch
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
import java.nio.file.Files
import java.util.Collections
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

class ExecutionBackendsTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    @Test
    fun prootBackendBuildsExactWxCompliantInvocationAndEnvironment() {
        val nativeLibDir = tempFolder.newFolder("nativeLibs")
        val cacheDir = tempFolder.newFolder("cache")
        val rootfsDir = tempFolder.newFolder("rootfs")

        val libProot = File(nativeLibDir, "libproot.so").apply {
            writeText("#!/bin/sh\n")
            setExecutable(true, true)
        }
        val libLoader = File(nativeLibDir, "libproot_loader.so").apply {
            writeText("loader")
        }

        val backend = ProotExecutionBackend(
            nativeLibraryDir = nativeLibDir,
            cacheDir = cacheDir,
            defaultRootfsDir = rootfsDir,
        )
        assertTrue(backend.isAvailable())

        val config = ExecutionConfig(
            mode = ExecutionMode.PROOT,
            workingDirectory = "/work",
            rootfsPath = rootfsDir.absolutePath,
        )
        val invocation = backend.buildInvocation(listOf("nmap", "-sT", "10.10.10.10"), config)

        assertEquals(
            listOf(
                libProot.absolutePath,
                "--link2symlink",
                "-0",
                "-r",
                rootfsDir.canonicalPath,
                "-b",
                "/dev",
                "-b",
                "/proc",
                "-w",
                "/work",
                "nmap",
                "-sT",
                "10.10.10.10",
            ),
            invocation.command,
        )

        val expectedTmp = File(cacheDir, "proot_tmp")
        assertTrue(expectedTmp.isDirectory)
        assertTrue("ProotInvocation must clear inherited host env", invocation.clearEnvironment)
        assertEquals(expectedTmp.absolutePath, invocation.environment["PROOT_TMP_DIR"])
        assertEquals(libLoader.absolutePath, invocation.environment["PROOT_LOADER"])
        assertEquals(nativeLibDir.absolutePath, invocation.environment["LD_LIBRARY_PATH"])
        assertEquals("/root", invocation.environment["HOME"])
        assertEquals("dumb", invocation.environment["TERM"])
        assertEquals("1", invocation.environment["NO_COLOR"])
        assertEquals("C.UTF-8", invocation.environment["LANG"])

        // Reject leading '-' on command[0] (option injection into proot).
        assertThrows(IllegalArgumentException::class.java) {
            backend.buildInvocation(listOf("-b", "/etc:/etc"), config)
        }
    }

    @Test
    fun prootBackendStandardApkInstallSetsExactProotEnvironmentIncludingOptionalLoader32() {
        val nativeLibDir = tempFolder.newFolder("nativeLibs-apk")
        val cacheDir = tempFolder.newFolder("cache-apk")
        val rootfsDir = tempFolder.newFolder("rootfs-apk")

        val libProot = File(nativeLibDir, ProotExecutionBackend.PROOT_BINARY_NAME).apply {
            writeText("#!/bin/sh\n")
            setExecutable(true, true)
        }
        val libLoader = File(nativeLibDir, ProotExecutionBackend.PROOT_LOADER_NAME).apply {
            writeText("loader")
        }

        val backend = ProotExecutionBackend(
            nativeLibraryDir = nativeLibDir,
            cacheDir = cacheDir,
            defaultRootfsDir = rootfsDir,
        )
        val config = ExecutionConfig(
            mode = ExecutionMode.PROOT,
            workingDirectory = ExecutionConfig.DEFAULT_WORKING_DIRECTORY,
            rootfsPath = rootfsDir.absolutePath,
            interactivePty = false,
        )

        val withoutLoader32 = backend.buildInvocation(
            command = listOf("apk", "add", "--no-cache", "--", "nmap"),
            config = config,
        )
        val expectedTmp = File(cacheDir, ProotExecutionBackend.PROOT_TMP_DIR_NAME)
        assertTrue(expectedTmp.isDirectory)
        assertTrue(File(rootfsDir, "root").isDirectory)
        assertTrue(withoutLoader32.clearEnvironment)
        assertEquals(libProot.absolutePath, withoutLoader32.command.first())
        assertEquals(listOf("apk", "add", "--no-cache", "--", "nmap"), withoutLoader32.command.takeLast(5))
        assertEquals(expectedTmp.absolutePath, withoutLoader32.environment["PROOT_TMP_DIR"])
        assertEquals(nativeLibDir.absolutePath, withoutLoader32.environment["LD_LIBRARY_PATH"])
        assertEquals(libLoader.absolutePath, withoutLoader32.environment["PROOT_LOADER"])
        assertFalse("PROOT_LOADER_32 must be omitted when libproot_loader32.so is absent", "PROOT_LOADER_32" in withoutLoader32.environment)
        assertEquals("/root", withoutLoader32.environment["HOME"])
        assertEquals("dumb", withoutLoader32.environment["TERM"])
        assertEquals("1", withoutLoader32.environment["NO_COLOR"])

        val libLoader32 = File(nativeLibDir, ProotExecutionBackend.PROOT_LOADER_32_NAME).apply {
            writeText("loader32")
        }
        val withLoader32 = backend.buildInvocation(
            command = listOf("apk", "add", "--no-cache", "--", "nmap"),
            config = config,
        )
        assertEquals(libLoader32.absolutePath, withLoader32.environment["PROOT_LOADER_32"])
    }

    @Test
    fun prootBackendThrowsClearExceptionWhenLibprootIsMissing() {
        val emptyNativeLibDir = tempFolder.newFolder("emptyNativeLibs")
        val cacheDir = tempFolder.newFolder("cache2")
        val rootfsDir = tempFolder.newFolder("rootfs2")

        val backend = ProotExecutionBackend(
            nativeLibraryDir = emptyNativeLibDir,
            cacheDir = cacheDir,
            defaultRootfsDir = rootfsDir,
        )
        assertFalse(backend.isAvailable())

        assertThrows(ProotBinaryMissingException::class.java) {
            backend.buildInvocation(
                command = listOf("id"),
                config = ExecutionConfig(mode = ExecutionMode.PROOT, rootfsPath = rootfsDir.absolutePath),
            )
        }
    }

    @Test
    fun rootBackendRefusesWhenRootToggleDisabledAndBuildsDirectExecArgvWhenEnabled() {
        val rootfsDir = tempFolder.newFolder("rootfs-root")
        val fakeSu = tempFolder.newFile("fake-su").apply {
            writeText("#!/bin/sh\n")
            setExecutable(true, true)
        }

        var rootEnabled = false
        val backend = RootChrootExecutionBackend(
            isRootModeEnabled = { rootEnabled },
            suBinaryPath = { fakeSu.absolutePath },
            defaultRootfsDir = rootfsDir,
        )

        assertFalse(backend.isAvailable())
        assertThrows(RootModeDisabledException::class.java) {
            backend.buildInvocation(
                command = listOf("nmap", "-sS", "10.10.10.10"),
                config = ExecutionConfig(mode = ExecutionMode.ROOT, rootfsPath = rootfsDir.absolutePath),
            )
        }

        // Enabled toggle, but ExecutionConfig still PROOT -> must still refuse.
        rootEnabled = true
        assertTrue(backend.isAvailable())
        assertThrows(RootModeDisabledException::class.java) {
            backend.buildInvocation(
                command = listOf("nmap", "-sS", "10.10.10.10"),
                config = ExecutionConfig(mode = ExecutionMode.PROOT, rootfsPath = rootfsDir.absolutePath),
            )
        }

        // Both toggle ON and ExecutionMode.ROOT -> builds direct exec array (zero sh -c).
        val invocationWithoutHelper = backend.buildInvocation(
            command = listOf("nmap", "-sS", "10.10.10.10"),
            config = ExecutionConfig(mode = ExecutionMode.ROOT, workingDirectory = "/work", rootfsPath = rootfsDir.absolutePath),
        )
        assertEquals(fakeSu.absolutePath, invocationWithoutHelper.command[0])
        assertEquals("0", invocationWithoutHelper.command[1])
        assertFalse("Must never invoke sh -c", invocationWithoutHelper.command.contains("-c"))
        assertTrue(invocationWithoutHelper.command.contains("TERM=dumb"))
        assertTrue(invocationWithoutHelper.command.contains("NO_COLOR=1"))
        assertFalse(invocationWithoutHelper.command.contains("TERM=xterm-256color"))
        assertTrue(invocationWithoutHelper.command.contains("chroot"))
        assertFalse(invocationWithoutHelper.command.contains(RootChrootExecutionBackend.CHDIR_HELPER_CONTAINER_PATH))
        assertEquals(
            listOf("nmap", "-sS", "10.10.10.10"),
            invocationWithoutHelper.command.takeLast(3),
        )

        // When pocketsec-chdir helper exists and workingDirectory != "/", wrap via chdir helper (zero sh -c).
        val helperFile = File(rootfsDir, RootChrootExecutionBackend.CHDIR_HELPER_RELATIVE_PATH).apply {
            parentFile?.mkdirs()
            writeText("#!/bin/sh\nset -eu\ncd -- \"\$1\"\nshift\nexec \"\$@\"\n")
            setExecutable(true, false)
        }
        assertTrue(helperFile.isFile)
        val invocationWithHelper = backend.buildInvocation(
            command = listOf("nmap", "-sS", "10.10.10.10"),
            config = ExecutionConfig(mode = ExecutionMode.ROOT, workingDirectory = "/work", rootfsPath = rootfsDir.absolutePath),
        )
        assertEquals(
            listOf(
                RootChrootExecutionBackend.CHDIR_HELPER_CONTAINER_PATH,
                "/work",
                "nmap",
                "-sS",
                "10.10.10.10",
            ),
            invocationWithHelper.command.takeLast(5),
        )

        // When workingDirectory == "/", invoke directly without chdir helper.
        val invocationAtRoot = backend.buildInvocation(
            command = listOf("nmap", "-sS", "10.10.10.10"),
            config = ExecutionConfig(mode = ExecutionMode.ROOT, workingDirectory = "/", rootfsPath = rootfsDir.absolutePath),
        )
        assertFalse(invocationAtRoot.command.contains(RootChrootExecutionBackend.CHDIR_HELPER_CONTAINER_PATH))

        // Reject leading '-' on command[0].
        assertThrows(IllegalArgumentException::class.java) {
            backend.buildInvocation(
                command = listOf("--evil", "arg"),
                config = ExecutionConfig(mode = ExecutionMode.ROOT, rootfsPath = rootfsDir.absolutePath),
            )
        }
    }

    @Test
    fun rootBackendSerializesConcurrentBindMountsAndUnmountsOnlyAfterLastExecution() = runBlocking {
        val rootfsDir = tempFolder.newFolder("rootfs-concurrent")
        val fakeSu = tempFolder.newFile("fake-su-concurrent").apply {
            writeText("#!/bin/sh\n")
            setExecutable(true, true)
        }

        val mountedPoints = Collections.synchronizedSet(HashSet<String>())
        val mountLog = Collections.synchronizedList(mutableListOf<String>())
        val bothStartedLatch = CountDownLatch(2)
        val hasHostDevPts = File("/dev/pts").isDirectory
        val expectedMountCount = if (hasHostDevPts) 3 else 2

        val backend = RootChrootExecutionBackend(
            isRootModeEnabled = { true },
            suBinaryPath = { fakeSu.absolutePath },
            defaultRootfsDir = rootfsDir,
            dispatcher = Dispatchers.IO,
            privilegedCommandRunner = { cmd ->
                when (cmd[2]) {
                    "mountpoint" -> {
                        val mounted = cmd[4] in mountedPoints
                        (if (mounted) 0 else 1) to emptyList()
                    }

                    "mount" -> {
                        delay(40L) // Expose any race if Mutex serialization were missing.
                        mountedPoints.add(cmd[5])
                        mountLog.add("mount:${File(cmd[5]).name}")
                        0 to emptyList()
                    }

                    "umount" -> {
                        mountedPoints.remove(cmd[4])
                        mountLog.add("umount:${File(cmd[4]).name}")
                        0 to emptyList()
                    }

                    else -> 0 to emptyList()
                }
            },
            commandExecutor = { _, _ ->
                flow {
                    bothStartedLatch.countDown()
                    assertTrue(bothStartedLatch.await(3, TimeUnit.SECONDS))
                    // While either execution is running, all active bind mounts must remain mounted.
                    assertEquals(expectedMountCount, mountedPoints.size)
                    delay(50L)
                    emit(ExecutionEvent.Exited(0))
                }
            },
        )

        val config = ExecutionConfig(mode = ExecutionMode.ROOT, rootfsPath = rootfsDir.absolutePath)
        val results = listOf(
            async(Dispatchers.IO) { backend.execute(listOf("id"), config).toList() },
            async(Dispatchers.IO) { backend.execute(listOf("id"), config).toList() },
        ).awaitAll()

        assertEquals(2, results.size)
        assertTrue(mountedPoints.isEmpty())
        val expectedLog = if (hasHostDevPts) {
            listOf("mount:dev", "mount:pts", "mount:proc", "umount:proc", "umount:pts", "umount:dev")
        } else {
            listOf("mount:dev", "mount:proc", "umount:proc", "umount:dev")
        }
        assertEquals(expectedLog, mountLog)
    }

    @Test
    fun prootBackendInteractivePtyUsesXtermOmitsNoColorAndCreatesRootHome() {
        val nativeLibDir = tempFolder.newFolder("nativeLibs-pty")
        val cacheDir = tempFolder.newFolder("cache-pty")
        val rootfsDir = tempFolder.newFolder("rootfs-pty")

        File(nativeLibDir, "libproot.so").apply {
            writeText("#!/bin/sh\n")
            setExecutable(true, true)
        }

        val backend = ProotExecutionBackend(
            nativeLibraryDir = nativeLibDir,
            cacheDir = cacheDir,
            defaultRootfsDir = rootfsDir,
        )

        assertFalse(File(rootfsDir, "root").exists())
        val ptyInvocation = backend.buildInvocation(
            command = listOf("ssh", "10.10.10.10"),
            config = ExecutionConfig(
                mode = ExecutionMode.PROOT,
                workingDirectory = "/work",
                rootfsPath = rootfsDir.absolutePath,
                interactivePty = true,
            ),
        )
        assertTrue("Expected rootfs/root to be created for ~/.ssh", File(rootfsDir, "root").isDirectory)
        assertEquals("xterm", ptyInvocation.environment["TERM"])
        assertFalse("Interactive PTY must omit NO_COLOR", "NO_COLOR" in ptyInvocation.environment)

        val standardInvocation = backend.buildInvocation(
            command = listOf("nmap", "10.10.10.10"),
            config = ExecutionConfig(
                mode = ExecutionMode.PROOT,
                workingDirectory = "/work",
                rootfsPath = rootfsDir.absolutePath,
                interactivePty = false,
            ),
        )
        assertEquals("dumb", standardInvocation.environment["TERM"])
        assertEquals("1", standardInvocation.environment["NO_COLOR"])

        // Symlink rootfs/root must be refused.
        val symlinkRootfs = tempFolder.newFolder("rootfs-pty-symlink")
        val outsideDir = tempFolder.newFolder("outside-root-home")
        Files.createSymbolicLink(File(symlinkRootfs, "root").toPath(), outsideDir.toPath())
        assertThrows(SecurityException::class.java) {
            backend.buildInvocation(
                command = listOf("ssh", "10.10.10.10"),
                config = ExecutionConfig(
                    mode = ExecutionMode.PROOT,
                    rootfsPath = symlinkRootfs.absolutePath,
                    interactivePty = true,
                ),
            )
        }
    }

    @Test
    fun rootBackendInteractivePtyUsesXtermOmitsNoColorAndCreatesRootHome() {
        val rootfsDir = tempFolder.newFolder("rootfs-root-pty")
        val fakeSu = tempFolder.newFile("fake-su-pty").apply {
            writeText("#!/bin/sh\n")
            setExecutable(true, true)
        }

        val backend = RootChrootExecutionBackend(
            isRootModeEnabled = { true },
            suBinaryPath = { fakeSu.absolutePath },
            defaultRootfsDir = rootfsDir,
        )

        assertFalse(File(rootfsDir, "root").exists())
        val ptyInvocation = backend.buildInvocation(
            command = listOf("ssh", "10.10.10.10"),
            config = ExecutionConfig(
                mode = ExecutionMode.ROOT,
                workingDirectory = "/work",
                rootfsPath = rootfsDir.absolutePath,
                interactivePty = true,
            ),
        )
        assertTrue("Expected rootfs/root to be created", File(rootfsDir, "root").isDirectory)
        assertTrue(ptyInvocation.command.contains("TERM=xterm"))
        assertFalse(ptyInvocation.command.contains("TERM=dumb"))
        assertFalse("Interactive PTY must omit NO_COLOR=1", ptyInvocation.command.contains("NO_COLOR=1"))

        val standardInvocation = backend.buildInvocation(
            command = listOf("nmap", "10.10.10.10"),
            config = ExecutionConfig(
                mode = ExecutionMode.ROOT,
                workingDirectory = "/work",
                rootfsPath = rootfsDir.absolutePath,
                interactivePty = false,
            ),
        )
        assertTrue(standardInvocation.command.contains("TERM=dumb"))
        assertTrue(standardInvocation.command.contains("NO_COLOR=1"))

        // Symlink rootfs/root must be refused.
        val symlinkRootfs = tempFolder.newFolder("rootfs-root-pty-symlink")
        val outsideDir = tempFolder.newFolder("outside-root-home-2")
        Files.createSymbolicLink(File(symlinkRootfs, "root").toPath(), outsideDir.toPath())
        assertThrows(SecurityException::class.java) {
            backend.buildInvocation(
                command = listOf("ssh", "10.10.10.10"),
                config = ExecutionConfig(
                    mode = ExecutionMode.ROOT,
                    rootfsPath = symlinkRootfs.absolutePath,
                    interactivePty = true,
                ),
            )
        }
    }

    @Test
    fun outputArchiverExportsTxtAndEscapedXmlAndBlocksPathTraversal() {
        val logsDir = tempFolder.newFolder("logs")
        val archiver = OutputArchiver(logsDir)
        val lines = listOf(
            LogLine(1000L, StreamType.STDOUT, "PORT 80/tcp <open> & \"http\" 'ok'"),
            LogLine(1001L, StreamType.STDERR, "warn: \u0007bell"),
        )

        val txtFile = archiver.archiveLines("scan_01", lines, LogArchiveFormat.TXT)
        assertTrue(txtFile.isFile)
        assertEquals("scan_01.txt", txtFile.name)
        assertTrue(txtFile.readText().contains("[1000] [STDOUT] PORT 80/tcp <open>"))

        val xmlFile = archiver.archiveLines("scan_01", lines, LogArchiveFormat.XML)
        assertTrue(xmlFile.isFile)
        assertEquals("scan_01.xml", xmlFile.name)
        val xmlContent = xmlFile.readText(Charsets.UTF_8)
        assertTrue(xmlContent.contains("&lt;open&gt; &amp; &quot;http&quot; &apos;ok&apos;"))
        assertFalse("Control char 0x07 must be stripped from XML", xmlContent.contains('\u0007'))

        assertEquals(2, archiver.listArchivedLogs().size)
        assertTrue(archiver.deleteArchive("scan_01.txt"))
        assertEquals(1, archiver.listArchivedLogs().size)

        // Path traversal rejection
        assertThrows(IllegalArgumentException::class.java) {
            archiver.archiveLines("../escape", lines, LogArchiveFormat.TXT)
        }
        assertThrows(IllegalArgumentException::class.java) {
            archiver.deleteArchive("../../etc/passwd")
        }

        // Pre-existing symlink inside logsDir must never be overwritten or followed on delete.
        val outsideTarget = tempFolder.newFile("outside-secret.txt").apply {
            writeText("do-not-touch")
        }
        val symlinkInLogs = File(logsDir, "evil_link.txt")
        Files.createSymbolicLink(symlinkInLogs.toPath(), outsideTarget.toPath())

        assertThrows(SecurityException::class.java) {
            archiver.archiveLines("evil_link", lines, LogArchiveFormat.TXT)
        }
        assertEquals("do-not-touch", outsideTarget.readText())
        assertFalse(archiver.deleteArchive("evil_link.txt"))
        assertTrue(outsideTarget.exists())
    }

    @Test
    fun processRunnerStreamsLiveOutputAndActuallyTerminatesChildProcessOnCancellation() = runBlocking {
        val runner = ProcessRunner(dispatcher = Dispatchers.IO, gracefulTimeoutMs = 300L)
        val store = RingBufferLogStore(maxLines = 50)

        val events = runner.run(
            invocation = ProcessInvocation(listOf("echo", "pocketsec-live-ok")),
            logStore = store,
        ).toList()

        val outputs = events.filterIsInstance<ExecutionEvent.Output>()
        assertEquals(1, outputs.size)
        assertEquals("pocketsec-live-ok", outputs.first().line.text)
        assertEquals(StreamType.STDOUT, outputs.first().line.stream)
        assertEquals(ExecutionEvent.Exited(0), events.last())
        assertEquals(1, store.size())

        // Regression test: cancelling a long-running child process interrupts waitFor and actually kills the OS process.
        val sleeperScript = tempFolder.newFile("sleeper.sh").apply {
            writeText("#!/bin/sh\necho \$\$\nexec sleep 30\n")
            setExecutable(true, true)
        }
        val pidReady = CountDownLatch(1)
        var childPid: String? = null

        val startMs = System.currentTimeMillis()
        val job = launch(Dispatchers.IO) {
            runner.run(ProcessInvocation(listOf(sleeperScript.absolutePath))).collect { event ->
                if (event is ExecutionEvent.Output && childPid == null) {
                    childPid = event.line.text.trim()
                    pidReady.countDown()
                }
            }
        }
        assertTrue("Child script did not emit PID in time", pidReady.await(3, TimeUnit.SECONDS))
        assertEquals(1, runner.activeProcessCount())

        withTimeout(3_000L) {
            job.cancelAndJoin()
        }
        val elapsedMs = System.currentTimeMillis() - startMs
        assertTrue("Process should terminate quickly on cancel (took ${elapsedMs}ms)", elapsedMs < 3_000L)
        assertEquals(0, runner.activeProcessCount())

        val pid = childPid?.toLongOrNull()
        assertTrue("Expected numeric child PID, got $childPid", pid != null)
        if (File("/proc").isDirectory) {
            // Brief grace window for kernel reaping.
            var alive = File("/proc/$pid").exists()
            var attempts = 0
            while (alive && attempts < 20) {
                delay(25L)
                alive = File("/proc/$pid").exists()
                attempts += 1
            }
            assertFalse("Cancelled child PID $pid must not remain alive", alive)
        }
    }

    @Test
    fun bothBackendsAcceptValidSftpAskpassEnvAndRejectInvalidValues(): Unit {
        val nativeLibDir = tempFolder.newFolder("nativeLibs-sftp-env")
        val cacheDir = tempFolder.newFolder("cache-sftp-env")
        val rootfsDir = tempFolder.newFolder("rootfs-sftp-env")
        File(nativeLibDir, ProotExecutionBackend.PROOT_BINARY_NAME).apply {
            writeText("#!/bin/sh\n")
            setExecutable(true, true)
        }
        val fakeSu = tempFolder.newFile("fake-su-sftp-env").apply {
            writeText("#!/bin/sh\n")
            setExecutable(true, true)
        }

        val prootBackend = ProotExecutionBackend(
            nativeLibraryDir = nativeLibDir,
            cacheDir = cacheDir,
            defaultRootfsDir = rootfsDir,
        )
        val rootBackend = RootChrootExecutionBackend(
            isRootModeEnabled = { true },
            suBinaryPath = { fakeSu.absolutePath },
            defaultRootfsDir = rootfsDir,
        )

        val secretPassword = "NeverInEnvOrArgv!99"
        val askpassSidecar = SftpAskpassSidecar.create(rootfsDir, secretPassword)
        try {
            val askpassEnv = askpassSidecar.buildEnvironment()
            val sftpAskpassArgv = listOf(
                "sftp",
                "-o",
                "BatchMode=no",
                "-o",
                "StrictHostKeyChecking=accept-new",
                "-o",
                "NumberOfPasswordPrompts=1",
                "-o",
                "ConnectTimeout=10",
                "-b",
                "/tmp/pocketsec-sftp-test.batch",
                "10.10.10.10",
            )

            // Proot backend passes validated askpass env strictly via envp (never argv) with clearEnvironment = true.
            val prootInv = prootBackend.buildInvocation(
                command = sftpAskpassArgv,
                config = ExecutionConfig(
                    mode = ExecutionMode.PROOT,
                    rootfsPath = rootfsDir.absolutePath,
                    extraEnvironment = askpassEnv,
                ),
            )
            assertTrue("ProotInvocation must clear inherited host env", prootInv.clearEnvironment)
            assertEquals(SftpAskpassSidecar.HELPER_CONTAINER_PATH, prootInv.environment["SSH_ASKPASS"])
            assertEquals("force", prootInv.environment["SSH_ASKPASS_REQUIRE"])
            assertEquals("pocketsec:0", prootInv.environment["DISPLAY"])
            assertEquals(askpassSidecar.guestFilePath, prootInv.environment["POCKETSEC_SFTP_PASS_FILE"])
            assertEquals(sftpAskpassArgv, prootInv.command.takeLast(sftpAskpassArgv.size))
            assertTrue(prootInv.command.none { it.contains(secretPassword) })
            assertTrue(prootInv.environment.values.none { it.contains(secretPassword) })

            // Root backend passes the 4 non-secret askpass keys via env -i without ever containing password.
            val rootInv = rootBackend.buildInvocation(
                command = sftpAskpassArgv,
                config = ExecutionConfig(
                    mode = ExecutionMode.ROOT,
                    rootfsPath = rootfsDir.absolutePath,
                    extraEnvironment = askpassEnv,
                ),
            )
            assertTrue(rootInv.command.contains("SSH_ASKPASS=${SftpAskpassSidecar.HELPER_CONTAINER_PATH}"))
            assertTrue(rootInv.command.contains("SSH_ASKPASS_REQUIRE=force"))
            assertTrue(rootInv.command.contains("DISPLAY=pocketsec:0"))
            assertTrue(rootInv.command.contains("POCKETSEC_SFTP_PASS_FILE=${askpassSidecar.guestFilePath}"))
            assertEquals(sftpAskpassArgv, rootInv.command.takeLast(sftpAskpassArgv.size))
            assertTrue(rootInv.command.none { it.contains(secretPassword) })
        } finally {
            askpassSidecar.cleanup()
        }

        // Invalid askpass env values must be rejected without echoing bad values.
        for ((key, badValue) in listOf(
            "SSH_ASKPASS" to "/tmp/evil.sh",
            "SSH_ASKPASS_REQUIRE" to "prefer",
            "DISPLAY" to ":0",
            "POCKETSEC_SFTP_PASS_FILE" to "/etc/shadow",
            "POCKETSEC_SFTP_PASS_FILE" to "/tmp/pocketsec-sftp-pass-../etc/passwd",
        )) {
            val ex = assertThrows(
                "Expected rejection for $key=$badValue",
                IllegalArgumentException::class.java,
            ) {
                ExecutionConfig(
                    mode = ExecutionMode.PROOT,
                    rootfsPath = rootfsDir.absolutePath,
                    extraEnvironment = mapOf(key to badValue),
                )
            }
            assertFalse("Error message must not echo '$badValue'", ex.message.orEmpty().contains(badValue))
        }
    }
}

package com.aucorp.pocketsec.core.execution

import com.aucorp.pocketsec.core.ExecutionConfig
import com.aucorp.pocketsec.core.ExecutionMode
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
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
        assertEquals(expectedTmp.absolutePath, invocation.environment["PROOT_TMP_DIR"])
        assertEquals(libLoader.absolutePath, invocation.environment["PROOT_LOADER"])
        assertEquals(nativeLibDir.absolutePath, invocation.environment["LD_LIBRARY_PATH"])
        assertEquals("/root", invocation.environment["HOME"])
        assertEquals("xterm-256color", invocation.environment["TERM"])
        assertEquals("C.UTF-8", invocation.environment["LANG"])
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
        val invocation = backend.buildInvocation(
            command = listOf("nmap", "-sS", "10.10.10.10"),
            config = ExecutionConfig(mode = ExecutionMode.ROOT, rootfsPath = rootfsDir.absolutePath),
        )
        assertEquals(fakeSu.absolutePath, invocation.command[0])
        assertEquals("0", invocation.command[1])
        assertFalse("Must never invoke sh -c", invocation.command.contains("-c"))
        assertTrue(invocation.command.contains("chroot"))
        assertEquals(
            listOf("nmap", "-sS", "10.10.10.10"),
            invocation.command.takeLast(3),
        )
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
    }

    @Test
    fun processRunnerStreamsLiveOutputAndTerminatesCleanlyOnCancellation() = runBlocking {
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

        // Cancellation test against a long-running process (sleep 10)
        val startMs = System.currentTimeMillis()
        val job = launch(Dispatchers.IO) {
            runner.run(ProcessInvocation(listOf("sleep", "10"))).collect { }
        }
        delay(150L)
        withTimeout(3_000L) {
            job.cancelAndJoin()
        }
        val elapsedMs = System.currentTimeMillis() - startMs
        assertTrue("Process should terminate quickly on cancel (took ${elapsedMs}ms)", elapsedMs < 3_000L)
    }
}

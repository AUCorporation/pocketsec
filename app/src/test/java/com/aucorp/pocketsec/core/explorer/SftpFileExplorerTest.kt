package com.aucorp.pocketsec.core.explorer

import com.aucorp.pocketsec.core.execution.LogLine
import com.aucorp.pocketsec.core.execution.ModuleNotInstalledException
import com.aucorp.pocketsec.core.execution.StreamType
import com.aucorp.pocketsec.domain.ModuleCategory
import com.aucorp.pocketsec.domain.model.ExplorerMode
import com.aucorp.pocketsec.domain.model.InputFormat
import com.aucorp.pocketsec.domain.model.InstallSource
import com.aucorp.pocketsec.domain.model.LegalDistribution
import com.aucorp.pocketsec.domain.model.ModuleLegal
import com.aucorp.pocketsec.domain.model.ParameterType
import com.aucorp.pocketsec.domain.model.ToolExecutionMode
import com.aucorp.pocketsec.domain.model.ToolManifest
import com.aucorp.pocketsec.domain.model.ToolParameter
import com.aucorp.pocketsec.domain.model.ValueSeparator
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.ByteArrayOutputStream
import java.io.IOException

class SftpFileExplorerTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    private val sftpManifest = ToolManifest(
        id = "sftp",
        name = "SFTP Client",
        executionMode = ToolExecutionMode.HYBRID,
        explorerMode = ExplorerMode.FILE_EXPLORER,
        category = ModuleCategory.NETWORK,
        binary = "sftp",
        installSource = InstallSource.ALPINE_APK,
        packages = listOf("openssh-sftp-client"),
        estimatedSizeMb = 3.0,
        guidePath = "guides/sftp.md",
        legal = ModuleLegal(
            licenseSpdx = "BSD-2-Clause",
            upstreamUrl = "https://www.openssh.com/",
            licenseUrl = "https://github.com/openssh/openssh-portable/blob/master/LICENCE",
            distribution = LegalDistribution.RUNTIME_DOWNLOAD,
        ),
        parameters = listOf(
            ToolParameter("host", "Host", type = ParameterType.TEXT, inputFormat = InputFormat.IP_OR_HOST, position = 1, required = true),
            ToolParameter("user", "User", flag = "-oUser", valueSeparator = ValueSeparator.EQUALS, type = ParameterType.TEXT),
            ToolParameter("port", "Port", flag = "-P", type = ParameterType.NUMBER, inputFormat = InputFormat.INTEGER),
            ToolParameter("identity_file", "Identity", flag = "-i", type = ParameterType.TEXT, inputFormat = InputFormat.FILE_PATH),
            ToolParameter("compression", "Compression", flag = "-C", type = ParameterType.TOGGLE),
            ToolParameter("verbose", "Verbose", flag = "-v", type = ParameterType.TOGGLE),
        ),
    )

    @Test
    fun pathValidatorRejectsBangShellEscapeGlobsTraversalAndControlChars(): Unit {
        assertTrue(SftpPathValidator.isSafePathSegment("reports"))
        assertTrue(SftpPathValidator.isSafePathSegment("quarterly report 2026.pdf"))

        for (malicious in listOf(
            "",
            ".",
            "..",
            "-evil",
            "!id",
            "file;rm -rf /",
            "a\"b",
            "a'b",
            "a\\b",
            "a`id`",
            "a\$HOME",
            "*.txt",
            "file?.bin",
            "dir/sub",
            "line1\n!id",
            "bad\u0000name",
        )) {
            assertFalse("Expected rejection for '$malicious'", SftpPathValidator.isSafePathSegment(malicious))
            assertNotNull(SftpPathValidator.unsafeReasonForSegment(malicious))
            assertThrows(IllegalArgumentException::class.java) {
                SftpPathValidator.validatePathSegment(malicious)
            }
        }
    }

    @Test
    fun batchSidecarDownloadSidecarAndActionBuilderEnforceConfinementAndSizeLimits(): Unit {
        val rootfs = tempFolder.newFolder("rootfs-sftp")
        val dlSidecar = SftpDownloadSidecar.prepare(rootfs)
        val batchLines = SftpActionBuilder.buildDownloadBatchLines(
            currentPath = listOf("var", "logs"),
            fileName = "audit.log",
            guestDestPath = dlSidecar.guestFilePath,
        )
        val batchSidecar = SftpBatchFileSidecar.create(rootfs, batchLines)

        try {
            assertTrue(batchSidecar.hostFile.isFile)
            assertEquals("get \"var/logs/audit.log\" \"${dlSidecar.guestFilePath}\"\n", batchSidecar.hostFile.readText())

            val cmd = SftpActionBuilder.buildDownloadCommand(
                manifest = sftpManifest,
                baseValues = mapOf(
                    "host" to "10.10.10.10",
                    "port" to "2222",
                    "user" to "demo",
                    "identity_file" to "/work/id_ed25519",
                    "compression" to true,
                ),
                batchSidecar = batchSidecar,
            )
            assertEquals(
                listOf(
                    "sftp",
                    "-o",
                    "BatchMode=yes",
                    "-o",
                    "StrictHostKeyChecking=accept-new",
                    "-o",
                    "ConnectTimeout=15",
                    "-b",
                    batchSidecar.guestFilePath,
                    "-P",
                    "2222",
                    "-i",
                    "/work/id_ed25519",
                    "-oUser=demo",
                    "-C",
                    "10.10.10.10",
                ),
                cmd,
            )

            val display = SftpActionBuilder.buildDisplayCommand(cmd, batchSidecar)
            assertFalse(display.contains(batchSidecar.guestFilePath))
            assertTrue(display.contains(SftpBatchFileSidecar.REDACTED_BATCH_PATH))

            // IPv6 host must be bracketed so OpenSSH sftp does not parse ':' as host:path.
            val ipv6Cmd = SftpActionBuilder.buildListDirectoryCommand(
                manifest = sftpManifest,
                baseValues = mapOf("host" to "2001:db8::10", "port" to "22"),
                batchSidecar = batchSidecar,
            )
            assertEquals("[2001:db8::10]", ipv6Cmd.last())

            // Bounded copy enforces 25 MiB cap (tested with smaller custom maxBytes).
            dlSidecar.hostFile.writeBytes(ByteArray(128) { 7 })
            val out = ByteArrayOutputStream()
            assertEquals(128L, dlSidecar.copyBoundedToOutputStream(out, maxBytes = 256L))
            assertEquals(128, out.size())

            assertThrows(IOException::class.java) {
                dlSidecar.copyBoundedToOutputStream(ByteArrayOutputStream(), maxBytes = 64L)
            }

            // Reject non-confined destination path in download batch.
            assertThrows(IllegalArgumentException::class.java) {
                SftpActionBuilder.buildDownloadBatchLines(
                    currentPath = emptyList(),
                    fileName = "audit.log",
                    guestDestPath = "/etc/cron.d/pwn",
                )
            }

            // Reject uninstalled module.
            assertThrows(ModuleNotInstalledException::class.java) {
                SftpActionBuilder.buildListDirectoryCommand(
                    manifest = sftpManifest,
                    baseValues = mapOf("host" to "10.10.10.10"),
                    batchSidecar = batchSidecar,
                    isInstalled = { false },
                )
            }
        } finally {
            batchSidecar.cleanup()
            dlSidecar.cleanup()
        }
        assertFalse(batchSidecar.hostFile.exists())
        assertFalse(dlSidecar.hostFile.exists())
    }

    @Test
    fun listParserParsesPosixLsMarksSymlinksAndUnsafeNamesAndDetectsAuthHint(): Unit = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val lines = listOf(
            LogLine(1L, StreamType.STDOUT, "sftp> ls -la"),
            LogLine(2L, StreamType.STDOUT, "total 16"),
            LogLine(3L, StreamType.STDOUT, "drwxr-xr-x    2 root     root          4096 Jan  1 12:00 ."),
            LogLine(4L, StreamType.STDOUT, "drwxr-xr-x    3 root     root          4096 Jan  1 12:00 .."),
            LogLine(5L, StreamType.STDOUT, "drwxr-xr-x    2 demo     demo          4096 Jan  2 09:30 docs"),
            LogLine(6L, StreamType.STDOUT, "-rw-r--r--    1 demo     demo          1024 Feb 10  2025 report.txt"),
            LogLine(7L, StreamType.STDOUT, "lrwxrwxrwx    1 demo     demo            11 Jan  2 09:31 passwd_link -> /etc/passwd"),
            LogLine(8L, StreamType.STDOUT, "-rw-r--r--    1 demo     demo            42 Jan  2 09:32 !evil;id"),
        )

        val parsed = SftpListParser.parseLogLinesAsync(lines, dispatcher = dispatcher)
        assertFalse(parsed.truncated)
        assertFalse(parsed.authRequiresInteractiveHint)
        assertEquals(4, parsed.entries.size)

        assertTrue(parsed.entries[0].isDirectory)
        assertEquals("docs", parsed.entries[0].name)
        assertTrue(parsed.entries[0].isSafeName)

        assertFalse(parsed.entries[1].isDirectory)
        assertEquals("report.txt", parsed.entries[1].name)
        assertEquals(1024L, parsed.entries[1].sizeBytes)
        assertTrue(parsed.entries[1].isSafeName)

        assertEquals("passwd_link", parsed.entries[2].name)
        assertFalse("Symlinks must be marked unsafe", parsed.entries[2].isSafeName)
        assertNotNull(parsed.entries[2].unsafeReason)

        assertEquals("!evil;id", parsed.entries[3].name)
        assertFalse("Bang/semicolon filename must be marked unsafe", parsed.entries[3].isSafeName)

        // Auth failure in BatchMode triggers interactive hint.
        val authErr = SftpListParser.parseLogLinesAsync(
            lines = listOf(LogLine(1L, StreamType.STDERR, "demo@10.10.10.10: Permission denied (publickey,password).")),
            dispatcher = dispatcher,
        )
        assertTrue(authErr.authRequiresInteractiveHint)
        assertTrue(authErr.entries.isEmpty())

        // OOM cap at 250 entries.
        val many = (1..RemoteFileExplorerCaps.MAX_ENTRIES + 20).map { i ->
            "-rw-r--r-- 1 demo demo 10 Jan  1 12:00 file_$i.txt"
        }
        val capped = SftpListParser.parseLinesAsync(many, dispatcher = dispatcher)
        assertTrue(capped.truncated)
        assertEquals(RemoteFileExplorerCaps.MAX_ENTRIES, capped.entries.size)
    }
}

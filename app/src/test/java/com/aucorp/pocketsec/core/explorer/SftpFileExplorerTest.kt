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
import kotlinx.coroutines.CancellationException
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
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermissions
import java.util.concurrent.atomic.AtomicBoolean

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

    @Test
    fun listParserParsesRealOpenSshSftpOutputWithQuestionMarkLinksAclNumericIdsSpacesAndIsoDates(): Unit = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val lines = listOf(
            LogLine(1L, StreamType.STDOUT, "sftp> ls -la\r"),
            LogLine(2L, StreamType.STDOUT, "drwx------    ? u0_a194  u0_a194      3452 Dec 27 12:45 .\r"),
            LogLine(3L, StreamType.STDOUT, "drwx------    ? u0_a194  u0_a194      3452 Dec 27 12:45 ..\r"),
            LogLine(4L, StreamType.STDOUT, "drwx------    ? u0_a194  u0_a194      3452 Jan  1 11:35 .ssh\r"),
            LogLine(5L, StreamType.STDOUT, "-rw-------    ? u0_a194  u0_a194       360 Dec 27 12:45 p.phtml\r"),
            LogLine(6L, StreamType.STDOUT, "drwx------    ? u0_a194  u0_a194      4096 Dec 27 12:45 storage\r"),
            LogLine(7L, StreamType.STDOUT, "  -rw-r--r--+   1 1000     1000         2048 Feb  5  2024 my notes file.txt  \r\n"),
            LogLine(8L, StreamType.STDOUT, "lrwxrwxrwx    ? ?        ?              18 Jan  1 11:35 current_log -> /var/log/auth.log\r"),
            LogLine(9L, StreamType.STDOUT, "-rw-r--r--    1 0        0             512 2026-01-15 08:30:45 iso_report.log\n"),
        )

        val parsed = SftpListParser.parseLogLinesAsync(lines, dispatcher = dispatcher)
        assertFalse(parsed.truncated)
        assertFalse(parsed.authRequiresInteractiveHint)
        assertEquals(6, parsed.entries.size)

        val sshDir = parsed.entries[0]
        assertEquals(".ssh", sshDir.name)
        assertTrue(sshDir.isDirectory)
        assertFalse(sshDir.isSymlink)
        assertEquals(3452L, sshDir.sizeBytes)
        assertEquals("Jan  1 11:35", sshDir.modified)
        assertTrue(sshDir.isSafeName)

        val phpFile = parsed.entries[1]
        assertEquals("p.phtml", phpFile.name)
        assertFalse(phpFile.isDirectory)
        assertFalse(phpFile.isSymlink)
        assertEquals(360L, phpFile.sizeBytes)
        assertEquals("Dec 27 12:45", phpFile.modified)
        assertTrue(phpFile.isSafeName)

        val storageDir = parsed.entries[2]
        assertEquals("storage", storageDir.name)
        assertTrue(storageDir.isDirectory)
        assertFalse(storageDir.isSymlink)
        assertEquals(4096L, storageDir.sizeBytes)
        assertEquals("Dec 27 12:45", storageDir.modified)
        assertTrue(storageDir.isSafeName)

        val aclSpacedFile = parsed.entries[3]
        assertEquals("my notes file.txt", aclSpacedFile.name)
        assertFalse(aclSpacedFile.isDirectory)
        assertFalse(aclSpacedFile.isSymlink)
        assertEquals(2048L, aclSpacedFile.sizeBytes)
        assertEquals("Feb  5  2024", aclSpacedFile.modified)
        assertTrue(aclSpacedFile.isSafeName)

        val symlinkEntry = parsed.entries[4]
        assertEquals("current_log", symlinkEntry.name)
        assertFalse(symlinkEntry.isDirectory)
        assertTrue(symlinkEntry.isSymlink)
        assertEquals(18L, symlinkEntry.sizeBytes)
        assertEquals("Jan  1 11:35", symlinkEntry.modified)
        assertFalse("Symlink must be marked unsafe", symlinkEntry.isSafeName)
        assertNotNull(symlinkEntry.unsafeReason)
        assertTrue("Safe-named symlink should be deletable via rm", SftpPathValidator.isSafeDeletableEntry(symlinkEntry))

        val isoEntry = parsed.entries[5]
        assertEquals("iso_report.log", isoEntry.name)
        assertFalse(isoEntry.isDirectory)
        assertFalse(isoEntry.isSymlink)
        assertEquals(512L, isoEntry.sizeBytes)
        assertEquals("2026-01-15 08:30:45", isoEntry.modified)
        assertTrue(isoEntry.isSafeName)
    }

    @Test
    fun askpassSidecarAndActionBuilderSupportPasswordModeWithoutLeakingSecrets(): Unit {
        val rootfs = tempFolder.newFolder("rootfs-sftp-askpass")
        val secretPassword = "Sftp#Pass 2026!$"
        val batchSidecar = SftpBatchFileSidecar.create(rootfs, listOf("ls -la"))
        val askpassSidecar = SftpAskpassSidecar.create(rootfs, secretPassword)

        try {
            assertTrue(askpassSidecar.hostFile.isFile)
            assertTrue(askpassSidecar.helperHostFile.isFile)
            assertTrue(SftpAskpassSidecar.VALID_GUEST_PASS_FILE_REGEX.matches(askpassSidecar.guestFilePath))
            assertEquals(SftpAskpassSidecar.HELPER_CONTAINER_PATH, askpassSidecar.helperGuestPath)

            // Verify POSIX 0600 on pass sidecar and 0700 on helper script.
            val passPerms = runCatching { Files.getPosixFilePermissions(askpassSidecar.hostFile.toPath()) }.getOrNull()
            if (passPerms != null) {
                assertEquals(PosixFilePermissions.fromString("rw-------"), passPerms)
            }
            val helperPerms = runCatching { Files.getPosixFilePermissions(askpassSidecar.helperHostFile.toPath()) }.getOrNull()
            if (helperPerms != null) {
                assertEquals(PosixFilePermissions.fromString("rwx------"), helperPerms)
            }

            // Environment contains strictly the 4 allowlisted non-secret keys (never raw password).
            val env = askpassSidecar.buildEnvironment()
            assertEquals(
                mapOf(
                    SftpAskpassSidecar.ENV_SSH_ASKPASS to SftpAskpassSidecar.HELPER_CONTAINER_PATH,
                    SftpAskpassSidecar.ENV_SSH_ASKPASS_REQUIRE to SftpAskpassSidecar.ENV_SSH_ASKPASS_REQUIRE_FORCE,
                    SftpAskpassSidecar.ENV_DISPLAY to SftpAskpassSidecar.ENV_DISPLAY_VALUE,
                    SftpAskpassSidecar.ENV_SFTP_PASS_FILE to askpassSidecar.guestFilePath,
                ),
                env,
            )
            assertTrue(env.values.none { it.contains(secretPassword) })

            // useAskpass = true MUST emit `-o BatchMode=no` strictly BEFORE `-b` for both list and download,
            // omitting BatchMode=yes and setting NumberOfPasswordPrompts=1 + ConnectTimeout=10.
            val askpassListCmd = SftpActionBuilder.buildListDirectoryCommand(
                manifest = sftpManifest,
                baseValues = mapOf("host" to "10.10.10.10", "user" to "demo", "port" to "2222"),
                batchSidecar = batchSidecar,
                useAskpass = true,
            )
            val askpassDownloadCmd = SftpActionBuilder.buildDownloadCommand(
                manifest = sftpManifest,
                baseValues = mapOf("host" to "10.10.10.10", "user" to "demo", "port" to "2222"),
                batchSidecar = batchSidecar,
                useAskpass = true,
            )
            for (askpassCmd in listOf(askpassListCmd, askpassDownloadCmd)) {
                val batchFlagIdx = askpassCmd.indexOf("-b")
                assertTrue("Expected '-b' flag in askpass argv", batchFlagIdx > 0)
                val batchModeNoIdx = askpassCmd.indexOf("BatchMode=no")
                assertTrue("Expected '-o BatchMode=no' adjacent pair in askpass argv", batchModeNoIdx > 0 && askpassCmd[batchModeNoIdx - 1] == "-o")
                assertTrue(
                    "'-o BatchMode=no' MUST appear strictly before '-b' (got $batchModeNoIdx vs $batchFlagIdx)",
                    batchModeNoIdx < batchFlagIdx,
                )
                assertFalse("useAskpass=true must omit BatchMode=yes", askpassCmd.contains("BatchMode=yes"))
                assertTrue(askpassCmd.contains("StrictHostKeyChecking=accept-new"))
                assertTrue(askpassCmd.contains("NumberOfPasswordPrompts=1"))
                assertTrue(askpassCmd.contains("ConnectTimeout=10"))
                assertTrue(askpassCmd.none { it.contains(secretPassword) })
            }

            // useAskpass = false preserves `-o BatchMode=yes` before `-b` and ConnectTimeout=15, omitting BatchMode=no.
            val batchCmd = SftpActionBuilder.buildListDirectoryCommand(
                manifest = sftpManifest,
                baseValues = mapOf("host" to "10.10.10.10", "user" to "demo"),
                batchSidecar = batchSidecar,
                useAskpass = false,
            )
            val batchCmdFlagIdx = batchCmd.indexOf("-b")
            val batchModeYesIdx = batchCmd.indexOf("BatchMode=yes")
            assertTrue("Expected '-o BatchMode=yes' adjacent pair", batchModeYesIdx > 0 && batchCmd[batchModeYesIdx - 1] == "-o")
            assertTrue("'-o BatchMode=yes' must appear before '-b'", batchModeYesIdx < batchCmdFlagIdx)
            assertFalse("useAskpass=false must omit BatchMode=no", batchCmd.contains("BatchMode=no"))
            assertTrue(batchCmd.contains("ConnectTimeout=15"))
            assertFalse(batchCmd.contains("NumberOfPasswordPrompts=1"))

            // Display command redacts both batch path and askpass prefix and never leaks raw password.
            val display = SftpActionBuilder.buildDisplayCommand(
                argv = askpassListCmd,
                batchSidecar = batchSidecar,
                hasAskpass = true,
            )
            assertTrue(display.startsWith(SftpAskpassSidecar.REDACTED_ASKPASS_ENV))
            assertTrue(display.contains(SftpBatchFileSidecar.REDACTED_BATCH_PATH))
            assertFalse(display.contains(batchSidecar.guestFilePath))
            assertFalse(display.contains(secretPassword))
        } finally {
            batchSidecar.cleanup()
            askpassSidecar.cleanup()
        }
        assertFalse("Askpass password file must be deleted on cleanup()", askpassSidecar.hostFile.exists())
        assertTrue("Reusable static askpass helper stays staged", askpassSidecar.helperHostFile.isFile)

        // Reject empty password and control characters (without echoing secret in exception).
        assertThrows(IllegalArgumentException::class.java) {
            SftpAskpassSidecar.create(rootfs, "")
        }
        for (bad in listOf("abc\ndef", "abc\rdef", "abc\u0000def", "abc\u0007def")) {
            val ex = assertThrows(IllegalArgumentException::class.java) {
                SftpAskpassSidecar.create(rootfs, bad)
            }
            assertFalse(ex.message.orEmpty().contains("abc"))
        }

        // Reject symlinked /tmp and symlinked helper path.
        val outside = tempFolder.newFolder("outside-askpass")
        val symTmpRootfs = tempFolder.newFolder("rootfs-sym-tmp")
        Files.createSymbolicLink(File(symTmpRootfs, "tmp").toPath(), outside.toPath())
        assertThrows(SecurityException::class.java) {
            SftpAskpassSidecar.create(symTmpRootfs, "valid-pass")
        }

        val symHelperRootfs = tempFolder.newFolder("rootfs-sym-helper")
        File(symHelperRootfs, "usr/local/bin").mkdirs()
        val outsideTarget = File(outside, "fake-helper").apply { writeText("nope") }
        Files.createSymbolicLink(
            File(symHelperRootfs, SftpAskpassSidecar.HELPER_RELATIVE_PATH).toPath(),
            outsideTarget.toPath(),
        )
        assertThrows(SecurityException::class.java) {
            SftpAskpassSidecar.create(symHelperRootfs, "valid-pass")
        }
        assertEquals("nope", outsideTarget.readText())
    }

    @Test
    fun askpassHelperScriptPrintsPasswordOnceAndRefusesHostKeyAndOtpPrompts(): Unit {
        val rootfs = tempFolder.newFolder("rootfs-sftp-helper-exec")
        val trickyPassword = "p@ss w0rd!#\$%^&*()'\"\\"

        // 1. Standard SSH password prompt prints exact password and unlinks sidecar immediately.
        val sidecar1 = SftpAskpassSidecar.create(rootfs, trickyPassword)
        try {
            val (rc1, out1) = runAskpassHelper(sidecar1, "u0_a194@127.0.0.1's password: ")
            assertEquals(0, rc1)
            assertEquals("$trickyPassword\n", out1)
            assertFalse("Password sidecar must be unlinked after single read", sidecar1.hostFile.exists())

            // Re-running after consumption fails closed with empty output.
            val (rcAgain, outAgain) = runAskpassHelper(sidecar1, "u0_a194@127.0.0.1's password: ")
            assertTrue(rcAgain != 0)
            assertEquals("", outAgain)
        } finally {
            sidecar1.cleanup()
        }

        // 2. Key passphrase prompt prints exact password and unlinks sidecar.
        val sidecar2 = SftpAskpassSidecar.create(rootfs, trickyPassword)
        try {
            val (rc2, out2) = runAskpassHelper(sidecar2, "Enter passphrase for key '/work/id_ed25519': ")
            assertEquals(0, rc2)
            assertEquals("$trickyPassword\n", out2)
            assertFalse(sidecar2.hostFile.exists())
        } finally {
            sidecar2.cleanup()
        }

        // 3. Host-key confirmation and MFA/OTP/unknown prompts MUST exit non-zero with empty stdout.
        for (refusedPrompt in listOf(
            "Are you sure you want to continue connecting (yes/no/[fingerprint])? ",
            "The authenticity of host '10.10.10.10 (10.10.10.10)' can't be established.",
            "ED25519 key fingerprint is SHA256:abcdef123456.",
            "Verification code: ",
            "One-time password: ",
            "Enter one-time password (OTP): ",
            "2FA password: ",
            "TOTP password: ",
        )) {
            val sidecar = SftpAskpassSidecar.create(rootfs, trickyPassword)
            try {
                val (rc, out) = runAskpassHelper(sidecar, refusedPrompt)
                assertTrue("Helper must exit non-zero for '$refusedPrompt'", rc != 0)
                assertEquals("Helper must never leak password for '$refusedPrompt'", "", out)
            } finally {
                sidecar.cleanup()
            }
        }

        // 4. Traversal ('..') in POCKETSEC_SFTP_PASS_FILE must be rejected even if suffix matches.
        val sidecarTraversal = SftpAskpassSidecar.create(rootfs, trickyPassword)
        try {
            val traversalPath = "${sidecarTraversal.hostFile.parentFile.absolutePath}/../tmp/${sidecarTraversal.hostFile.name}"
            val pb = ProcessBuilder(sidecarTraversal.helperHostFile.absolutePath, "Password: ")
            pb.environment()[SftpAskpassSidecar.ENV_SFTP_PASS_FILE] = traversalPath
            val proc = pb.start()
            val stdout = proc.inputStream.readBytes().toString(Charsets.UTF_8)
            val exitCode = proc.waitFor()
            assertTrue("Traversal POCKETSEC_SFTP_PASS_FILE must exit non-zero", exitCode != 0)
            assertEquals("Traversal POCKETSEC_SFTP_PASS_FILE must never leak password", "", stdout)
        } finally {
            sidecarTraversal.cleanup()
        }
    }

    @Test
    fun uploadAndDeleteBatchAndCommandsEnforceConfinementAskpassOrderingAndNonRecursiveDelete(): Unit {
        val rootfs = tempFolder.newFolder("rootfs-sftp-upload-delete")
        val staged = RemoteUploadSidecar.stageFromStream(
            rootfsDir = rootfs,
            inputStream = ByteArrayInputStream("upload-data".toByteArray(Charsets.UTF_8)),
        )
        val uploadRootBatch = SftpActionBuilder.buildUploadBatchLines(
            currentPath = emptyList(),
            stagedGuestPath = staged.guestFilePath,
            remoteFileName = "report 2026.txt",
        )
        val uploadSubdirBatch = SftpActionBuilder.buildUploadBatch(
            currentPath = listOf("var", "uploads"),
            stagedGuestPath = staged.guestFilePath,
            remoteFileName = "report 2026.txt",
        )
        assertEquals(listOf("put \"${staged.guestFilePath}\" \"report 2026.txt\""), uploadRootBatch)
        assertEquals("put \"${staged.guestFilePath}\" \"var/uploads/report 2026.txt\"\n", uploadSubdirBatch)

        // Invalid staged guest paths must be rejected.
        for (badStagedPath in listOf(
            "/etc/passwd",
            "/tmp/pocketsec-sftp-dl-1234abcd.tmp",
            "/tmp/pocketsec-upload-../evil.tmp",
            "/tmp/pocketsec-upload-1234.bin",
            "",
        )) {
            assertThrows(IllegalArgumentException::class.java) {
                SftpActionBuilder.buildUploadBatchLines(
                    currentPath = emptyList(),
                    stagedGuestPath = badStagedPath,
                    remoteFileName = "safe.txt",
                )
            }
        }

        // Non-recursive delete batches: regular file -> rm, symlink -> rm, directory -> rmdir.
        assertEquals(
            listOf("rm \"report.txt\""),
            SftpActionBuilder.buildDeleteBatchLines(
                currentPath = emptyList(),
                entryName = "report.txt",
                isDirectory = false,
            ),
        )
        assertEquals(
            listOf("rm \"var/logs/current_log\""),
            SftpActionBuilder.buildDeleteBatchLines(
                currentPath = listOf("var", "logs"),
                entryName = "current_log",
                isDirectory = false,
            ),
        )
        assertEquals(
            "rmdir \"var/old_dir\"\n",
            SftpActionBuilder.buildDeleteBatch(
                currentPath = listOf("var"),
                entryName = "old_dir",
                isDirectory = true,
            ),
        )

        // isSafeDeletableEntry allows safe files, dirs, and safe-named symlinks, but rejects unsafe names.
        assertTrue(SftpPathValidator.isSafeDeletableEntry(RemoteFileEntry("report.txt", isDirectory = false, sizeBytes = 10)))
        assertTrue(SftpPathValidator.isSafeDeletableEntry(RemoteFileEntry("old_dir", isDirectory = true, sizeBytes = 4096)))
        assertTrue(
            SftpPathValidator.isSafeDeletableEntry(
                RemoteFileEntry("current_log", isDirectory = false, sizeBytes = 18, isSafeName = false, isSymlink = true)
            )
        )
        assertFalse(
            SftpPathValidator.isSafeDeletableEntry(
                RemoteFileEntry("!evil;id", isDirectory = false, sizeBytes = 10, isSafeName = false, isSymlink = true)
            )
        )
        assertFalse(SftpPathValidator.isSafeDeletableEntry(RemoteFileEntry(".", isDirectory = true, sizeBytes = 0)))
        assertFalse(SftpPathValidator.isSafeDeletableEntry(RemoteFileEntry("..", isDirectory = true, sizeBytes = 0)))

        // Reject traversal, shell escapes, quotes, globs (including [ and ]), leading dash, and control chars.
        for (badName in listOf(
            "",
            ".",
            "..",
            "-rf",
            "a/b",
            "a\\b",
            "!id",
            "a;rm -rf /",
            "a\"b",
            "a'b",
            "a`id`",
            "a\$HOME",
            "*.txt",
            "file?.bin",
            "log[0-9].txt",
            "[a-z].txt",
            "a[b",
            "a]b",
            "a\nb",
            "a\rb",
            "a\u0000b",
        )) {
            assertFalse("Expected '$badName' to be rejected by isSafePathSegment", SftpPathValidator.isSafePathSegment(badName))
            assertFalse(
                "Expected '$badName' to be rejected by isSafeDeletableEntry",
                SftpPathValidator.isSafeDeletableEntry(RemoteFileEntry(badName, isDirectory = false, sizeBytes = 10)),
            )
            assertThrows(IllegalArgumentException::class.java) {
                SftpActionBuilder.buildUploadBatchLines(
                    currentPath = emptyList(),
                    stagedGuestPath = staged.guestFilePath,
                    remoteFileName = badName,
                )
            }
            assertThrows(IllegalArgumentException::class.java) {
                SftpActionBuilder.buildDeleteBatchLines(
                    currentPath = emptyList(),
                    entryName = badName,
                    isDirectory = false,
                )
            }
            assertThrows(IllegalArgumentException::class.java) {
                SftpActionBuilder.buildDeleteBatchLines(
                    currentPath = emptyList(),
                    entryName = badName,
                    isDirectory = true,
                )
            }
            assertThrows(IllegalArgumentException::class.java) {
                SftpActionBuilder.buildDownloadBatchLines(
                    currentPath = emptyList(),
                    fileName = badName,
                    guestDestPath = "/tmp/pocketsec-sftp-dl-1234abcd.tmp",
                )
            }
            assertThrows(IllegalArgumentException::class.java) {
                SftpActionBuilder.buildListDirectoryBatchLines(currentPath = listOf(badName))
            }
        }

        val batchSidecar = SftpBatchFileSidecar.create(rootfs, uploadRootBatch)
        try {
            val baseValues = mapOf("host" to "10.10.10.10", "user" to "demo", "port" to "2222")

            // useAskpass = true: `-o BatchMode=no` strictly precedes `-b` for both upload and delete.
            for (askpassCmd in listOf(
                SftpActionBuilder.buildUploadCommand(sftpManifest, baseValues, batchSidecar, useAskpass = true),
                SftpActionBuilder.buildDeleteCommand(sftpManifest, baseValues, batchSidecar, useAskpass = true),
            )) {
                val bIdx = askpassCmd.indexOf("-b")
                val noIdx = askpassCmd.indexOf("BatchMode=no")
                assertTrue(bIdx > 0 && noIdx > 0 && askpassCmd[noIdx - 1] == "-o" && noIdx < bIdx)
                assertFalse(askpassCmd.contains("BatchMode=yes"))
            }

            // useAskpass = false: `-o BatchMode=yes` strictly precedes `-b` for both upload and delete.
            for (batchCmd in listOf(
                SftpActionBuilder.buildUploadCommand(sftpManifest, baseValues, batchSidecar, useAskpass = false),
                SftpActionBuilder.buildDeleteCommand(sftpManifest, baseValues, batchSidecar, useAskpass = false),
            )) {
                val bIdx = batchCmd.indexOf("-b")
                val yesIdx = batchCmd.indexOf("BatchMode=yes")
                assertTrue(bIdx > 0 && yesIdx > 0 && batchCmd[yesIdx - 1] == "-o" && yesIdx < bIdx)
                assertFalse(batchCmd.contains("BatchMode=no"))
            }
        } finally {
            batchSidecar.cleanup()
            staged.cleanup()
        }
        assertFalse(staged.hostFile.exists())
    }

    @Test
    fun remoteUploadSidecarEnforces0600CapSymlinkRejectionCleanupAndNameResolver(): Unit {
        val rootfs = tempFolder.newFolder("rootfs-upload-sidecar")
        val tmpDir = File(rootfs, "tmp")

        // 1. Exact cap boundary succeeds with 0600 permissions and cleans up on close().
        val payload = ByteArray(1024) { (it % 127).toByte() }
        val staged = RemoteUploadSidecar.stageFromStream(
            rootfsDir = rootfs,
            inputStream = ByteArrayInputStream(payload),
            reportedSizeBytes = 1024L,
            maxBytes = 1024L,
        )
        assertTrue(staged.hostFile.isFile)
        assertTrue(RemoteUploadSidecar.isValidGuestUploadPath(staged.guestFilePath))
        assertEquals(1024L, staged.sizeBytes)
        assertEquals(payload.size, staged.hostFile.readBytes().size)
        val perms = runCatching { Files.getPosixFilePermissions(staged.hostFile.toPath()) }.getOrNull()
        if (perms != null) {
            assertEquals(PosixFilePermissions.fromString("rw-------"), perms)
        }
        staged.close()
        assertFalse("Upload sidecar must be deleted on close()", staged.hostFile.exists())

        // 2. reportedSizeBytes > maxBytes throws RemoteUploadTooLargeException BEFORE creating any file or reading stream.
        val unreadStream = object : InputStream() {
            override fun read(): Int {
                throw AssertionError("Stream must not be read when reportedSizeBytes exceeds maxBytes")
            }
        }
        val preCheckEx = assertThrows(RemoteUploadTooLargeException::class.java) {
            RemoteUploadSidecar.stageFromStream(
                rootfsDir = rootfs,
                inputStream = unreadStream,
                reportedSizeBytes = RemoteFileExplorerCaps.MAX_UPLOAD_BYTES + 1L,
                maxBytes = RemoteFileExplorerCaps.MAX_UPLOAD_BYTES,
            )
        }
        assertEquals(RemoteFileExplorerCaps.MAX_UPLOAD_BYTES, preCheckEx.maxBytes)
        assertTrue(
            "No temp upload file may be left behind after reportedSizeBytes rejection",
            tmpDir.listFiles().orEmpty().none { it.name.startsWith(RemoteUploadSidecar.FILE_PREFIX) },
        )

        // 3. Streaming overflow at maxBytes + 1 (even with null or smaller reportedSizeBytes) deletes partial file.
        val overflowCap = 20_000L
        val overflowPayload = ByteArray((overflowCap + 1L).toInt()) { 0x41 }
        val streamOverflowEx = assertThrows(RemoteUploadTooLargeException::class.java) {
            RemoteUploadSidecar.stageFromStream(
                rootfsDir = rootfs,
                inputStream = ByteArrayInputStream(overflowPayload),
                reportedSizeBytes = 100L,
                maxBytes = overflowCap,
            )
        }
        assertEquals(overflowCap, streamOverflowEx.maxBytes)
        assertTrue(
            "Partial upload file must be deleted immediately on streaming overflow",
            tmpDir.listFiles().orEmpty().none { it.name.startsWith(RemoteUploadSidecar.FILE_PREFIX) },
        )

        // 4. Symlinked /tmp directory is strictly rejected.
        val outside = tempFolder.newFolder("outside-upload-tmp")
        val symRootfs = tempFolder.newFolder("rootfs-sym-upload")
        Files.createSymbolicLink(File(symRootfs, "tmp").toPath(), outside.toPath())
        assertThrows(SecurityException::class.java) {
            RemoteUploadSidecar.stageFromStream(
                rootfsDir = symRootfs,
                inputStream = ByteArrayInputStream("abc".toByteArray()),
            )
        }
        assertTrue("Nothing may be written into symlinked outside dir", outside.listFiles().orEmpty().isEmpty())

        // 5. RemoteUploadNameResolver accepts valid DISPLAY_NAME, falls back cleanly, and rejects unsafe DISPLAY_NAME.
        assertEquals(
            "quarterly report 2026.pdf",
            RemoteUploadNameResolver.extractAndValidateBaseName(
                rawDisplayName = "quarterly report 2026.pdf",
                fallbackUriSegment = "ignored",
                validateSegment = SftpPathValidator::validatePathSegment,
            ),
        )
        assertEquals(
            "audit.log",
            RemoteUploadNameResolver.extractAndValidateBaseName(
                rawDisplayName = null,
                fallbackUriSegment = "primary:Documents/audit.log",
                validateSegment = SftpPathValidator::validatePathSegment,
            ),
        )
        for (unsafeDisplayName in listOf(
            "../evil.txt",
            "dir/evil.txt",
            "dir\\evil.txt",
            ".",
            "..",
            "-evil",
            "!id",
            "file;rm -rf /",
            "a\"b",
            "a'b",
            "a`id`",
            "*.txt",
            "file?.bin",
            "log[0-9].txt",
            "[a-z].txt",
            "line1\nline2",
            "line1\rline2",
            "bad\u0000name",
        )) {
            assertThrows(
                "Expected RemoteUploadNameResolver to reject DISPLAY_NAME '$unsafeDisplayName'",
                IllegalArgumentException::class.java,
            ) {
                RemoteUploadNameResolver.extractAndValidateBaseName(
                    rawDisplayName = unsafeDisplayName,
                    fallbackUriSegment = "safe_fallback.txt",
                    validateSegment = SftpPathValidator::validatePathSegment,
                )
            }
        }
        assertThrows(IllegalArgumentException::class.java) {
            RemoteUploadNameResolver.extractAndValidateBaseName(
                rawDisplayName = null,
                fallbackUriSegment = null,
                validateSegment = SftpPathValidator::validatePathSegment,
            )
        }
    }

    @Test
    fun remoteUploadSidecarDeletesTempFileOnPreCreationAndMidStreamCancellation(): Unit {
        val rootfs = tempFolder.newFolder("rootfs-upload-cancel")
        val tmpDir = File(rootfs, "tmp")

        // 1. Pre-creation cancellation throws CancellationException without reading stream or creating temp file.
        val unreadStream = object : InputStream() {
            override fun read(): Int {
                throw AssertionError("Stream must not be read when already cancelled")
            }
        }
        assertThrows(CancellationException::class.java) {
            RemoteUploadSidecar.stageFromStream(
                rootfsDir = rootfs,
                inputStream = unreadStream,
                isCancelled = { true },
            )
        }
        assertTrue(
            "No temp file should be created when already cancelled",
            tmpDir.listFiles().orEmpty().none { it.name.startsWith(RemoteUploadSidecar.FILE_PREFIX) },
        )

        // 2. Mid-stream cancellation after writing initial bytes throws CancellationException and deletes partial temp file.
        val cancelled = AtomicBoolean(false)
        val streamClosed = AtomicBoolean(false)
        val midStreamCancellingInput = object : InputStream() {
            private var reads = 0

            override fun read(): Int = 0x42

            override fun read(b: ByteArray, off: Int, len: Int): Int {
                reads += 1
                if (reads == 1) {
                    val count = minOf(len, 4096)
                    for (i in 0 until count) {
                        b[off + i] = 0x42
                    }
                    return count
                }
                cancelled.set(true)
                return minOf(len, 4096)
            }

            override fun close() {
                streamClosed.set(true)
            }
        }

        assertThrows(CancellationException::class.java) {
            RemoteUploadSidecar.stageFromStream(
                rootfsDir = rootfs,
                inputStream = midStreamCancellingInput,
                isCancelled = { cancelled.get() },
            )
        }
        assertTrue("Input stream must be closed on cancellation", streamClosed.get())
        assertTrue(
            "Zero pocketsec-upload-*.tmp files may remain after mid-stream cancellation",
            tmpDir.listFiles().orEmpty().none { it.name.startsWith(RemoteUploadSidecar.FILE_PREFIX) },
        )
    }

    @Test
    fun createDirectoryValidatorBatchAndCommandsEnforceSingleLevelMkdirAskpassAndUtf8Cap(): Unit {
        val rootfs = tempFolder.newFolder("rootfs-sftp-mkdir")

        // Valid single-segment directory names including spaces and exact 255 UTF-8 byte boundary.
        val exact255Ascii = "a".repeat(255)
        val exact255Utf8 = "é".repeat(127) + "a" // 127 * 2 + 1 = 255 UTF-8 bytes
        for (valid in listOf("lab reports", "2026_notes", exact255Ascii, exact255Utf8)) {
            assertTrue("Expected '$valid' to be valid", RemoteDirectoryNameValidator.isValid(valid))
            assertEquals(valid, RemoteDirectoryNameValidator.validate(valid))
        }

        // Root and subdirectory single-level mkdir (NO -p).
        val rootLines = SftpActionBuilder.buildCreateDirectoryBatchLines(
            currentPath = emptyList(),
            dirName = "lab reports",
        )
        assertEquals(listOf("mkdir \"lab reports\""), rootLines)
        assertEquals(
            "mkdir \"lab reports\"\n",
            SftpActionBuilder.buildCreateDirectoryBatch(currentPath = emptyList(), dirName = "lab reports"),
        )
        assertEquals(
            listOf("mkdir \"var/uploads/2026_notes\""),
            SftpActionBuilder.buildCreateDirectoryBatchLines(
                currentPath = listOf("var", "uploads"),
                dirName = "2026_notes",
            ),
        )
        assertEquals(
            "mkdir \"var/uploads/2026_notes\"\n",
            SftpActionBuilder.buildCreateDirectoryBatch(
                currentPath = listOf("var", "uploads"),
                dirName = "2026_notes",
            ),
        )

        // Reject blank, traversal, leading dash, shell/glob metacharacters, control chars, and > 255 UTF-8 bytes.
        val invalidNames = listOf(
            "",
            "   ",
            ".",
            "..",
            " . ",
            " .. ",
            "-p",
            " -evil",
            "a/b",
            "a\\b",
            "a;id",
            "a\"b",
            "a'b",
            "a`id`",
            "!id",
            "*.txt",
            "dir?",
            "dir[0-9]",
            "dir]",
            "a\$HOME",
            "a\rb",
            "a\nb",
            "a\tb",
            "a\u007Fb",
            "a\u0000b",
            "a".repeat(256),
            "é".repeat(128), // 256 UTF-8 bytes
        )
        for (bad in invalidNames) {
            assertFalse("Expected RemoteDirectoryNameValidator to reject '$bad'", RemoteDirectoryNameValidator.isValid(bad))
            assertNotNull(RemoteDirectoryNameValidator.unsafeReason(bad))
            assertThrows(IllegalArgumentException::class.java) {
                RemoteDirectoryNameValidator.validate(bad)
            }
            assertThrows(IllegalArgumentException::class.java) {
                SftpActionBuilder.buildCreateDirectoryBatchLines(currentPath = emptyList(), dirName = bad)
            }
            assertThrows(IllegalArgumentException::class.java) {
                SftpActionBuilder.buildCreateDirectoryBatchLines(currentPath = listOf("var"), dirName = bad)
            }
        }

        // Command builder enforces BatchMode ordering for askpass and uninstalled module guard.
        val batchSidecar = SftpBatchFileSidecar.create(rootfs, rootLines)
        try {
            val baseValues = mapOf("host" to "10.10.10.10", "user" to "demo", "port" to "2222")

            val batchModeCmd = SftpActionBuilder.buildCreateDirectoryCommand(
                manifest = sftpManifest,
                baseValues = baseValues,
                batchSidecar = batchSidecar,
                useAskpass = false,
            )
            val batchFlagIdx = batchModeCmd.indexOf("-b")
            val batchYesIdx = batchModeCmd.indexOf("BatchMode=yes")
            assertTrue(batchFlagIdx > 0 && batchYesIdx > 0 && batchModeCmd[batchYesIdx - 1] == "-o" && batchYesIdx < batchFlagIdx)
            assertFalse(batchModeCmd.contains("BatchMode=no"))

            val askpassCmd = SftpActionBuilder.buildCreateDirectoryCommand(
                manifest = sftpManifest,
                baseValues = baseValues,
                batchSidecar = batchSidecar,
                useAskpass = true,
            )
            val askpassFlagIdx = askpassCmd.indexOf("-b")
            val batchNoIdx = askpassCmd.indexOf("BatchMode=no")
            assertTrue(askpassFlagIdx > 0 && batchNoIdx > 0 && askpassCmd[batchNoIdx - 1] == "-o" && batchNoIdx < askpassFlagIdx)
            assertFalse(askpassCmd.contains("BatchMode=yes"))

            assertThrows(ModuleNotInstalledException::class.java) {
                SftpActionBuilder.buildCreateDirectoryCommand(
                    manifest = sftpManifest,
                    baseValues = baseValues,
                    batchSidecar = batchSidecar,
                    isInstalled = { false },
                )
            }
        } finally {
            batchSidecar.cleanup()
        }
    }

    private fun runAskpassHelper(sidecar: SftpAskpassSidecar, prompt: String): Pair<Int, String> {
        val pb = ProcessBuilder(sidecar.helperHostFile.absolutePath, prompt)
        pb.environment()[SftpAskpassSidecar.ENV_SFTP_PASS_FILE] = sidecar.hostFile.absolutePath
        val proc = pb.start()
        val stdout = proc.inputStream.readBytes().toString(Charsets.UTF_8)
        val exitCode = proc.waitFor()
        return exitCode to stdout
    }
}

package com.aucorp.pocketsec.core.explorer

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermission

class SmbClientExplorerTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    @Test
    fun parsesSharesMarksSpecialAndParsesDirectoryListingsWithSafetyAndCap(): Unit {
        val shareOutput = """
            	Sharename       Type      Comment
            	---------       ----      -------
            	ADMIN${'$'}          Disk      Remote Admin
            	IPC${'$'}            IPC       Remote IPC
            	print${'$'}          Printer   Printer Drivers
            	backups         Disk      Lab Backups
            	public          Disk

            SMB1 disabled -- no workgroup available
        """.trimIndent().lines()

        val shares = SmbClientParser.parseShares(shareOutput)
        assertEquals(5, shares.size)
        assertTrue(shares.first { it.name == "ADMIN$" }.isSpecial)
        assertTrue(shares.first { it.name == "IPC$" }.isSpecial)
        assertTrue(shares.first { it.name == "print$" }.isSpecial)
        val backups = shares.first { it.name == "backups" }
        assertFalse(backups.isSpecial)
        assertTrue(backups.isSafeName)
        assertNull(backups.unsafeReason)
        assertEquals("Lab Backups", backups.comment)
        assertFalse(shares.first { it.name == "public" }.isSpecial)

        val lsOutput = listOf(
            "  .                                   D        0  Mon Dec 28 12:00:00 2026",
            "  ..                                  D        0  Mon Dec 28 12:00:00 2026",
            "  reports                            DA        0  Fri Oct 10 18:05:11 2025",
            "  flag.txt                            A       42  Mon Dec 28 12:01:02 2026",
            "  notes with spaces.txt               N     1024  Tue Nov  3 09:15:30 2026",
            "  !pwn;sh                             A       10  Mon Dec 28 12:01:02 2026",
            "  evil\"quote.txt                      A       10  Mon Dec 28 12:01:02 2026",
            "\t\t65535 blocks of size 1048576. 32768 blocks available",
        )
        val parsedDir = SmbClientParser.parseDirectoryListing(lsOutput)
        assertFalse(parsedDir.truncated)
        assertEquals(5, parsedDir.entries.size)
        assertTrue(parsedDir.entries[0].isDirectory)
        assertEquals("reports", parsedDir.entries[0].name)
        assertTrue(parsedDir.entries[0].isSafeName)
        assertEquals("flag.txt", parsedDir.entries[1].name)
        assertEquals(42L, parsedDir.entries[1].sizeBytes)
        assertEquals("notes with spaces.txt", parsedDir.entries[2].name)
        assertTrue(parsedDir.entries[2].isSafeName)
        assertFalse("Filename with '!' / ';' must be flagged unsafe", parsedDir.entries[3].isSafeName)
        assertFalse("Filename with '\"' must be flagged unsafe", parsedDir.entries[4].isSafeName)

        // Cap at MAX_ENTRIES = 250 and set truncated = true.
        val manyLines = (1..270).map { i ->
            "  file_$i.txt                         A       12  Mon Dec 28 12:01:02 2026"
        }
        val capped = SmbClientParser.parseDirectoryListing(manyLines)
        assertTrue(capped.truncated)
        assertEquals(RemoteFileExplorerCaps.MAX_ENTRIES, capped.entries.size)
    }

    @Test
    fun parseSharesFlagsUnsafeShareNamesWithReason(): Unit {
        val output = """
            	Sharename       Type      Comment
            	---------       ----      -------
            	safe_share      Disk      Clean share
            	bad;share       Disk      Command separator
            	!evil           Disk      Shell escape
        """.trimIndent().lines()

        val shares = SmbClientParser.parseShares(output)
        assertEquals(3, shares.size)

        val safe = shares.first { it.name == "safe_share" }
        assertTrue(safe.isSafeName)
        assertNull(safe.unsafeReason)

        val semi = shares.first { it.name == "bad;share" }
        assertFalse(semi.isSafeName)
        assertNotNull(semi.unsafeReason)

        val bang = shares.first { it.name == "!evil" }
        assertFalse(bang.isSafeName)
        assertNotNull(bang.unsafeReason)
    }

    @Test
    fun validatorAndActionBuilderStrictlyRejectSmbClientShellEscapeAndInjection(): Unit {
        val maliciousNames = listOf(
            "",
            ".",
            "..",
            "-evil",
            "!id",
            "foo; !id",
            "a\"b",
            "a'b",
            "a\\b",
            "a`id`",
            "a\$HOME",
            "*.txt",
            "file?.bin",
            "a/b",
            "a\nb",
            "a\rb",
            "a\u0000b",
            "x".repeat(256),
        )

        val validUploadPath = "/tmp/pocketsec-upload-1234abcd.tmp"
        for (bad in maliciousNames) {
            assertFalse("Expected '$bad' to fail SmbPathValidator", SmbPathValidator.isSafePathSegment(bad))
            assertThrows(IllegalArgumentException::class.java) {
                SmbClientActionBuilder.buildListDirectoryCommand(
                    host = "10.10.10.10",
                    share = bad,
                    noPass = true,
                )
            }
            assertThrows(IllegalArgumentException::class.java) {
                SmbClientActionBuilder.buildListDirectoryCommand(
                    host = "10.10.10.10",
                    share = "public",
                    pathSegments = listOf(bad),
                    noPass = true,
                )
            }
            assertThrows(IllegalArgumentException::class.java) {
                SmbClientActionBuilder.buildDownloadCommand(
                    host = "10.10.10.10",
                    share = "public",
                    fileName = bad,
                    guestTempDestPath = "/tmp/pocketsec-smb-dl-1234abcd.tmp",
                    noPass = true,
                )
            }
            assertThrows(IllegalArgumentException::class.java) {
                SmbClientActionBuilder.buildUploadCommand(
                    host = "10.10.10.10",
                    share = bad,
                    stagedGuestPath = validUploadPath,
                    remoteFileName = "ok.txt",
                    noPass = true,
                )
            }
            assertThrows(IllegalArgumentException::class.java) {
                SmbClientActionBuilder.buildUploadCommand(
                    host = "10.10.10.10",
                    share = "public",
                    pathSegments = listOf(bad),
                    stagedGuestPath = validUploadPath,
                    remoteFileName = "ok.txt",
                    noPass = true,
                )
            }
            assertThrows(IllegalArgumentException::class.java) {
                SmbClientActionBuilder.buildUploadCommand(
                    host = "10.10.10.10",
                    share = "public",
                    stagedGuestPath = validUploadPath,
                    remoteFileName = bad,
                    noPass = true,
                )
            }
            assertThrows(IllegalArgumentException::class.java) {
                SmbClientActionBuilder.buildDeleteCommand(
                    host = "10.10.10.10",
                    share = bad,
                    entryName = "ok.txt",
                    isDirectory = false,
                    noPass = true,
                )
            }
            assertThrows(IllegalArgumentException::class.java) {
                SmbClientActionBuilder.buildDeleteCommand(
                    host = "10.10.10.10",
                    share = "public",
                    pathSegments = listOf(bad),
                    entryName = "ok.txt",
                    isDirectory = false,
                    noPass = true,
                )
            }
            assertThrows(IllegalArgumentException::class.java) {
                SmbClientActionBuilder.buildDeleteCommand(
                    host = "10.10.10.10",
                    share = "public",
                    entryName = bad,
                    isDirectory = false,
                    noPass = true,
                )
            }
            assertThrows(IllegalArgumentException::class.java) {
                SmbClientActionBuilder.buildDeleteCommand(
                    host = "10.10.10.10",
                    share = "public",
                    entryName = bad,
                    isDirectory = true,
                    noPass = true,
                )
            }
        }

        // Valid commands build clean argument arrays with zero sh -c.
        val listCmd = SmbClientActionBuilder.buildListDirectoryCommand(
            host = "10.10.10.10",
            share = "backups",
            pathSegments = listOf("2026", "lab reports"),
            port = 445,
            noPass = true,
        )
        assertEquals(
            listOf("smbclient", "//10.10.10.10/backups", "-p", "445", "-N", "-c", "cd \"2026/lab reports\"; ls"),
            listCmd,
        )

        // Username containing '%' password leakage syntax is strictly rejected.
        assertThrows(IllegalArgumentException::class.java) {
            SmbClientActionBuilder.buildListSharesCommand(
                host = "10.10.10.10",
                user = "admin%secret",
            )
        }
    }

    @Test
    fun authSidecarUses0600RejectsNewlinesRedactsPreviewAndDownloadSidecarEnforces25MiBCap(): Unit {
        val rootfs = tempFolder.newFolder("rootfs-smb")

        // Auth file sidecar uses 0600 permissions and redacts path in display preview.
        val auth = SmbAuthFileSidecar.create(rootfs, username = "alice", password = "S3cret!Pass", domain = "LAB")
        try {
            assertTrue(auth.hostFile.isFile)
            val perms = Files.getPosixFilePermissions(auth.hostFile.toPath())
            assertEquals(setOf(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE), perms)
            assertEquals(
                "username = alice\npassword = S3cret!Pass\ndomain = LAB\n",
                auth.hostFile.readText(Charsets.UTF_8),
            )

            val argv = SmbClientActionBuilder.buildInteractiveConnectCommand(
                host = "10.10.10.10",
                share = "backups",
                port = 445,
                authSidecar = auth,
            )
            assertEquals(listOf("smbclient", "//10.10.10.10/backups", "-p", "445", "-A", auth.guestFilePath), argv)
            assertFalse("Password must never appear in argv", argv.any { it.contains("S3cret!Pass") })

            val preview = SmbClientActionBuilder.formatDisplayCommand(argv, authSidecar = auth)
            assertTrue(preview.contains(SmbAuthFileSidecar.REDACTED_AUTH_PATH))
            assertFalse(preview.contains(auth.guestFilePath))
        } finally {
            auth.cleanup()
        }
        assertFalse("SMB auth sidecar must be deleted on cleanup()", auth.hostFile.exists())

        // Reject newline / control-char injection in auth sidecar fields without echoing secrets.
        val ex = assertThrows(IllegalArgumentException::class.java) {
            SmbAuthFileSidecar.create(rootfs, username = "alice\npassword = evil", password = "ok")
        }
        assertFalse(ex.message!!.contains("evil"))

        // Download sidecar enforces bounded copy and deletes temp file on cleanup().
        val download = SmbDownloadSidecar.prepare(rootfs)
        try {
            download.hostFile.writeBytes("hello-smb".toByteArray(Charsets.UTF_8))
            assertTrue(download.isWithinSizeLimit())
            val out = ByteArrayOutputStream()
            val copied = download.copyBoundedToOutputStream(out, maxBytes = 1024L)
            assertEquals(9L, copied)
            assertEquals("hello-smb", out.toString(Charsets.UTF_8.name()))

            // Exceeding maxBytes throws IOException cleanly.
            assertThrows(IOException::class.java) {
                download.copyBoundedToOutputStream(ByteArrayOutputStream(), maxBytes = 4L)
            }
        } finally {
            download.cleanup()
        }
        assertFalse("Download temp sidecar must be deleted on cleanup()", download.hostFile.exists())
    }

    @Test
    fun uploadAndDeleteCommandsBuildSafeArgvRedactAuthSidecarAndEnforceNonRecursiveDelete(): Unit {
        val rootfs = tempFolder.newFolder("rootfs-smb-upload-delete")
        val auth = SmbAuthFileSidecar.create(rootfs, username = "alice", password = "S3cret!Pass", domain = "LAB")
        val staged = RemoteUploadSidecar.stageFromStream(
            rootfsDir = rootfs,
            inputStream = ByteArrayInputStream("smb-upload-body".toByteArray(Charsets.UTF_8)),
        )

        try {
            // Upload at share root with -N (guest/anonymous).
            val uploadRootNoPass = SmbClientActionBuilder.buildUploadCommand(
                host = "10.10.10.10",
                share = "public",
                stagedGuestPath = staged.guestFilePath,
                remoteFileName = "notes 2026.txt",
                noPass = true,
            )
            assertEquals(
                listOf(
                    "smbclient",
                    "//10.10.10.10/public",
                    "-N",
                    "-c",
                    "put \"${staged.guestFilePath}\" \"notes 2026.txt\"",
                ),
                uploadRootNoPass,
            )

            // Upload into subdir with -A auth sidecar and port, verifying display redaction.
            val uploadSubdirAuth = SmbClientActionBuilder.buildUploadCommand(
                host = "10.10.10.10",
                share = "backups",
                pathSegments = listOf("2026", "lab reports"),
                stagedGuestPath = staged.guestFilePath,
                remoteFileName = "audit.pdf",
                port = 445,
                authSidecar = auth,
            )
            assertEquals(
                listOf(
                    "smbclient",
                    "//10.10.10.10/backups",
                    "-p",
                    "445",
                    "-A",
                    auth.guestFilePath,
                    "-c",
                    "cd \"2026/lab reports\"; put \"${staged.guestFilePath}\" \"audit.pdf\"",
                ),
                uploadSubdirAuth,
            )
            assertFalse(uploadSubdirAuth.any { it.contains("S3cret!Pass") })
            val redactedPreview = SmbClientActionBuilder.formatDisplayCommand(uploadSubdirAuth, authSidecar = auth)
            assertTrue(redactedPreview.contains(SmbAuthFileSidecar.REDACTED_AUTH_PATH))
            assertFalse(redactedPreview.contains(auth.guestFilePath))

            // Invalid staged upload guest paths are strictly rejected.
            for (badStagedPath in listOf(
                "/etc/passwd",
                "/tmp/pocketsec-smb-dl-1234abcd.tmp",
                "/tmp/pocketsec-upload-../escape.tmp",
                "",
            )) {
                assertThrows(IllegalArgumentException::class.java) {
                    SmbClientActionBuilder.buildUploadCommand(
                        host = "10.10.10.10",
                        share = "public",
                        stagedGuestPath = badStagedPath,
                        remoteFileName = "audit.pdf",
                        noPass = true,
                    )
                }
            }

            // Delete file -> del (share root & subdir).
            val delRootFile = SmbClientActionBuilder.buildDeleteCommand(
                host = "10.10.10.10",
                share = "public",
                entryName = "flag.txt",
                isDirectory = false,
                noPass = true,
            )
            assertEquals(
                listOf("smbclient", "//10.10.10.10/public", "-N", "-c", "del \"flag.txt\""),
                delRootFile,
            )

            val delSubdirFile = SmbClientActionBuilder.buildDeleteCommand(
                host = "10.10.10.10",
                share = "backups",
                pathSegments = listOf("2026", "lab reports"),
                entryName = "old report.txt",
                isDirectory = false,
                port = 445,
                authSidecar = auth,
            )
            assertEquals(
                listOf(
                    "smbclient",
                    "//10.10.10.10/backups",
                    "-p",
                    "445",
                    "-A",
                    auth.guestFilePath,
                    "-c",
                    "cd \"2026/lab reports\"; del \"old report.txt\"",
                ),
                delSubdirFile,
            )

            // Delete directory -> non-recursive rmdir (share root & subdir).
            val rmdirRoot = SmbClientActionBuilder.buildDeleteCommand(
                host = "10.10.10.10",
                share = "public",
                entryName = "empty_dir",
                isDirectory = true,
                noPass = true,
            )
            assertEquals(
                listOf("smbclient", "//10.10.10.10/public", "-N", "-c", "rmdir \"empty_dir\""),
                rmdirRoot,
            )

            val rmdirSubdir = SmbClientActionBuilder.buildDeleteCommand(
                host = "10.10.10.10",
                share = "backups",
                pathSegments = listOf("2026"),
                entryName = "temp dir",
                isDirectory = true,
                authSidecar = auth,
            )
            assertEquals(
                listOf(
                    "smbclient",
                    "//10.10.10.10/backups",
                    "-A",
                    auth.guestFilePath,
                    "-c",
                    "cd \"2026\"; rmdir \"temp dir\"",
                ),
                rmdirSubdir,
            )

            // isSafeDeletableEntry checks.
            assertTrue(SmbPathValidator.isSafeDeletableEntry(RemoteFileEntry("flag.txt", isDirectory = false, sizeBytes = 42)))
            assertTrue(SmbPathValidator.isSafeDeletableEntry(RemoteFileEntry("empty_dir", isDirectory = true, sizeBytes = 0)))
            assertFalse(SmbPathValidator.isSafeDeletableEntry(RemoteFileEntry(".", isDirectory = true, sizeBytes = 0)))
            assertFalse(SmbPathValidator.isSafeDeletableEntry(RemoteFileEntry("..", isDirectory = true, sizeBytes = 0)))
            assertFalse(SmbPathValidator.isSafeDeletableEntry(RemoteFileEntry("bad'name", isDirectory = false, sizeBytes = 10)))
            assertFalse(SmbPathValidator.isSafeDeletableEntry(RemoteFileEntry("glob*.txt", isDirectory = false, sizeBytes = 10)))
        } finally {
            auth.cleanup()
            staged.cleanup()
        }
        assertFalse(auth.hostFile.exists())
        assertFalse(staged.hostFile.exists())
    }

    @Test
    fun createDirectoryCommandBuildsSafeArgvRedactsAuthAndRejectsUnsafeSharePathAndDirNames(): Unit {
        val rootfs = tempFolder.newFolder("rootfs-smb-mkdir")
        val auth = SmbAuthFileSidecar.create(rootfs, username = "alice", password = "S3cret!Pass", domain = "LAB")

        try {
            // Share root mkdir with -N.
            val rootNoPass = SmbClientActionBuilder.buildCreateDirectoryCommand(
                host = "10.10.10.10",
                share = "public",
                dirName = "lab reports",
                noPass = true,
            )
            assertEquals(
                listOf("smbclient", "//10.10.10.10/public", "-N", "-c", "mkdir \"lab reports\""),
                rootNoPass,
            )

            // Subdirectory mkdir with -A auth sidecar and port, redacting auth file path in preview.
            val subdirAuth = SmbClientActionBuilder.buildCreateDirectoryCommand(
                host = "10.10.10.10",
                share = "backups",
                pathSegments = listOf("2026", "lab reports"),
                dirName = "é".repeat(127) + "a", // exact 255 UTF-8 bytes
                port = 445,
                authSidecar = auth,
            )
            assertEquals(
                listOf(
                    "smbclient",
                    "//10.10.10.10/backups",
                    "-p",
                    "445",
                    "-A",
                    auth.guestFilePath,
                    "-c",
                    "cd \"2026/lab reports\"; mkdir \"${"é".repeat(127) + "a"}\"",
                ),
                subdirAuth,
            )
            assertFalse("Password must never appear in argv", subdirAuth.any { it.contains("S3cret!Pass") })
            val preview = SmbClientActionBuilder.formatDisplayCommand(subdirAuth, authSidecar = auth)
            assertTrue(preview.contains(SmbAuthFileSidecar.REDACTED_AUTH_PATH))
            assertFalse(preview.contains(auth.guestFilePath))

            // Reject blank and invalid share names.
            for (badShare in listOf("", "   ", ".", "..", "-evil", "bad;share", "a/b", "a\"b", "a'b", "share*", "a\nb")) {
                assertThrows(IllegalArgumentException::class.java) {
                    SmbClientActionBuilder.buildCreateDirectoryCommand(
                        host = "10.10.10.10",
                        share = badShare,
                        dirName = "valid_dir",
                        noPass = true,
                    )
                }
            }

            // Reject full forbidden chars, traversal, control chars, and > 255 UTF-8 bytes for dirName.
            val invalidDirNames = listOf(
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
            for (badDir in invalidDirNames) {
                assertThrows(IllegalArgumentException::class.java) {
                    SmbClientActionBuilder.buildCreateDirectoryCommand(
                        host = "10.10.10.10",
                        share = "public",
                        dirName = badDir,
                        noPass = true,
                    )
                }
            }

            // Reject forbidden chars, traversal, control chars, and > 255 UTF-8 bytes for pathSegments.
            val invalidPathSegments = listOf(
                "",
                "   ",
                ".",
                "..",
                " . ",
                " .. ",
                "-evil",
                "a/b",
                "a\\b",
                "a;id",
                "a\"b",
                "a'b",
                "a`id`",
                "!id",
                "*.txt",
                "dir?",
                "a\$HOME",
                "a\rb",
                "a\nb",
                "a\tb",
                "a\u007Fb",
                "a\u0000b",
                "a".repeat(256),
                "é".repeat(128), // 256 UTF-8 bytes
            )
            for (badSeg in invalidPathSegments) {
                assertThrows(IllegalArgumentException::class.java) {
                    SmbClientActionBuilder.buildCreateDirectoryCommand(
                        host = "10.10.10.10",
                        share = "public",
                        pathSegments = listOf(badSeg),
                        dirName = "valid_dir",
                        noPass = true,
                    )
                }
            }
        } finally {
            auth.cleanup()
        }
        assertFalse(auth.hostFile.exists())
    }
}

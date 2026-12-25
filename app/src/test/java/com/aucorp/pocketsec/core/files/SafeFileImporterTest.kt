package com.aucorp.pocketsec.core.files

import com.aucorp.pocketsec.data.files.WorkspaceFileRepository
import com.aucorp.pocketsec.data.packages.StorageUsageCalculator
import com.aucorp.pocketsec.domain.model.FilePickerMode
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.ByteArrayInputStream
import java.io.File
import java.nio.file.Files

class SafeFileImporterTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    @Test
    fun sanitizesUntrustedFilenamesStrictlyWithin64Chars() {
        assertEquals("evil.jpg", SafeFileImporter.sanitizeFileName("../evil.jpg"))
        assertEquals("win.txt", SafeFileImporter.sanitizeFileName("..\\..\\win.txt"))
        assertEquals("flag.txt", SafeFileImporter.sanitizeFileName("-flag.txt"))
        assertEquals("hidden", SafeFileImporter.sanitizeFileName(".hidden"))
        assertEquals("my_file_id.jpg", SafeFileImporter.sanitizeFileName("my file;id.jpg"))
        assertEquals("imported_file", SafeFileImporter.sanitizeFileName(null))
        assertEquals("imported_file", SafeFileImporter.sanitizeFileName("   "))
        assertEquals("imported_file", SafeFileImporter.sanitizeFileName("..."))
        assertEquals("imported_file", SafeFileImporter.sanitizeFileName("---"))

        val longName = "${"a".repeat(100)}.txt"
        val sanitizedLong = SafeFileImporter.sanitizeFileName(longName)
        assertEquals(64, sanitizedLong.length)
        assertTrue(sanitizedLong.endsWith(".txt"))
        assertFalse(sanitizedLong.contains(".."))
    }

    @Test
    fun enforcesHardImportSizeCapAndDeletesPartialFileOnOverflow() {
        assertEquals(50L * 1024L * 1024L, SafeFileImporter.MAX_IMPORT_BYTES)

        val rootfs = tempFolder.newFolder("rootfs-limit")
        val oversizedPayload = ByteArray(70 * 1024) { 0x42 } // 70 KiB > 64 KiB cap

        assertThrows(FileImportException.FileTooLargeException::class.java) {
            SafeFileImporter.importEphemeral(
                rootfsDir = rootfs,
                toolId = "exiftool",
                rawFileName = "huge.jpg",
                inputStream = ByteArrayInputStream(oversizedPayload),
                maxBytes = 64L * 1024L,
            )
        }

        val toolDir = File(rootfs, "work/.ephemeral/exiftool")
        assertTrue(toolDir.isDirectory)
        assertTrue("No partial or destination files may remain after overflow", toolDir.listFiles().orEmpty().isEmpty())

        assertThrows(FileImportException.FileTooLargeException::class.java) {
            SafeFileImporter.importPersistentWordlist(
                rootfsDir = rootfs,
                rawFileName = "giant.txt",
                inputStream = ByteArrayInputStream(oversizedPayload),
                maxBytes = 64L * 1024L,
            )
        }
        val userDir = File(rootfs, "work/wordlists/user")
        assertTrue("No partial wordlist files may remain after overflow", userDir.listFiles().orEmpty().isEmpty())
    }

    @Test
    fun ephemeralPolicyAutoReplacesPriorToolFileAndStartupSweepPreservesUserWordlists() {
        val rootfs = tempFolder.newFolder("rootfs-ephemeral")

        val first = SafeFileImporter.importEphemeral(
            rootfsDir = rootfs,
            toolId = "exiftool",
            rawFileName = "first.jpg",
            inputStream = ByteArrayInputStream("photo-1".toByteArray()),
        )
        assertEquals("/work/.ephemeral/exiftool/first.jpg", first.guestPath)
        assertTrue(first.hostFile.isFile)
        assertFalse("Imported file must never be executable", first.hostFile.canExecute())

        // Second import for same tool automatically removes prior ephemeral file.
        val second = SafeFileImporter.importEphemeral(
            rootfsDir = rootfs,
            toolId = "exiftool",
            rawFileName = "second.png",
            inputStream = ByteArrayInputStream("photo-2".toByteArray()),
        )
        assertEquals("/work/.ephemeral/exiftool/second.png", second.guestPath)
        assertFalse("Prior ephemeral file for same tool must be deleted", first.hostFile.exists())
        assertTrue(second.hostFile.isFile)

        // Also create another tool's ephemeral file and a persistent user wordlist.
        val r2File = SafeFileImporter.importEphemeral(
            rootfsDir = rootfs,
            toolId = "radare2",
            rawFileName = "crackme.elf",
            inputStream = ByteArrayInputStream("elf-bytes".toByteArray()),
        )
        val userWordlist = SafeFileImporter.importPersistentWordlist(
            rootfsDir = rootfs,
            rawFileName = "rockyou.txt",
            inputStream = ByteArrayInputStream("password\n123456\n".toByteArray()),
        )

        // Startup cleanup wipes all ephemeral copies while preserving user wordlists.
        val cleaned = SafeFileImporter.cleanupAllEphemeral(rootfs)
        assertTrue("Expected at least 2 ephemeral files deleted, got $cleaned", cleaned >= 2)
        assertFalse(second.hostFile.exists())
        assertFalse(r2File.hostFile.exists())
        assertTrue("User persistent wordlist must survive ephemeral cleanup", userWordlist.hostFile.isFile)
    }

    @Test
    fun persistentWordlistsHandleCollisionsListUserAndBundledAndRejectUnsafeDeletes() = runTest {
        val rootfs = tempFolder.newFolder("rootfs-wordlists")
        val logsDir = tempFolder.newFolder("logs-wordlists")

        // Create a bundled read-only wordlist inside /usr/share/wordlists/
        val bundledFile = File(rootfs, "usr/share/wordlists/ctf-mini-wordlists/common.txt").apply {
            parentFile?.mkdirs()
            writeText("admin\nlogin\n")
        }

        val repo = WorkspaceFileRepository(rootfsDir = rootfs)

        // Import same filename twice -> collision-safe rockyou.txt and rockyou_1.txt
        val w1 = repo.importFromStream(
            mode = FilePickerMode.PERSISTENT_WORDLIST,
            toolId = "ffuf",
            rawFileName = "rockyou.txt",
            inputStream = ByteArrayInputStream("pass1\n".toByteArray()),
        )
        val w2 = repo.importFromStream(
            mode = FilePickerMode.PERSISTENT_WORDLIST,
            toolId = "ffuf",
            rawFileName = "rockyou.txt",
            inputStream = ByteArrayInputStream("pass2\n".toByteArray()),
        )
        assertEquals("/work/wordlists/user/rockyou.txt", w1.guestPath)
        assertEquals("/work/wordlists/user/rockyou_1.txt", w2.guestPath)

        // Also import an ephemeral file to verify StorageBreakdown tracks both wordlists and ephemeral bytes.
        val eph = repo.importFromStream(
            mode = FilePickerMode.EPHEMERAL,
            toolId = "john",
            rawFileName = "hashes.txt",
            inputStream = ByteArrayInputStream("user:hash\n".toByteArray()),
        )

        val listed = repo.refreshWordlists()
        assertEquals(3, listed.size)
        // User wordlists appear first and are deletable; bundled wordlists appear after and are read-only.
        assertTrue(listed[0].isUserImported && listed[0].isDeletable)
        assertTrue(listed[1].isUserImported && listed[1].isDeletable)
        assertFalse(listed[2].isUserImported)
        assertFalse(listed[2].isDeletable)
        assertEquals("/usr/share/wordlists/ctf-mini-wordlists/common.txt", listed[2].guestPath)

        // Verify StorageUsageCalculator includes both usr/share/wordlists and work/wordlists/user, plus ephemeralBytes.
        val breakdown = StorageUsageCalculator.calculateBreakdown(
            rootfsDir = rootfs,
            logsDir = logsDir,
            installedModules = emptyList(),
        )
        assertEquals(
            bundledFile.length() + w1.sizeBytes + w2.sizeBytes,
            breakdown.wordlistsBytes,
        )
        assertEquals(eph.sizeBytes, breakdown.ephemeralBytes)

        // Deleting a user wordlist succeeds.
        assertTrue(repo.deleteUserWordlist("/work/wordlists/user/rockyou.txt"))
        assertFalse(w1.hostFile.exists())
        assertEquals(2, repo.wordlists.value.size)

        // Refuses deleting bundled wordlists, traversal paths, and symlinks.
        assertFalse(repo.deleteUserWordlist("/usr/share/wordlists/ctf-mini-wordlists/common.txt"))
        assertTrue(bundledFile.isFile)
        assertFalse(repo.deleteUserWordlist("/work/wordlists/user/../../../etc/passwd"))
        assertFalse(repo.deleteUserWordlist("/work/wordlists/user/../hashes.txt"))

        val outsideSecret = tempFolder.newFile("outside-secret.txt").apply { writeText("keep") }
        val symlinkInUserDir = File(rootfs, "work/wordlists/user/evil_link.txt")
        Files.createSymbolicLink(symlinkInUserDir.toPath(), outsideSecret.toPath())
        assertFalse(repo.deleteUserWordlist("/work/wordlists/user/evil_link.txt"))
        assertTrue(outsideSecret.exists())
    }

    @Test
    fun dirbWordlistPackFiltersDocsSourceBuildFilesOrdersRootFirstAndGroupsCleanly() = runTest {
        val rootfs = tempFolder.newFolder("rootfs-dirb-filter")
        val dirbRoot = File(rootfs, "usr/share/wordlists/ctf-mini-wordlists/dirb-2.22")

        // Non-wordlist docs, licenses, C source, and autotools build files that must be excluded.
        File(dirbRoot, "docs/FAQ.txt").apply { parentFile?.mkdirs(); writeText("faq\n") }
        File(dirbRoot, "docs/TODO.txt").apply { parentFile?.mkdirs(); writeText("todo\n") }
        File(dirbRoot, "LICENSE.txt").apply { parentFile?.mkdirs(); writeText("GPL-2.0\n") }
        File(dirbRoot, "README.txt").apply { parentFile?.mkdirs(); writeText("readme\n") }
        File(dirbRoot, "src/dirb.c").apply { parentFile?.mkdirs(); writeText("int main(){}\n") }
        File(dirbRoot, "Makefile.am").apply { parentFile?.mkdirs(); writeText("SUBDIRS=src\n") }
        File(dirbRoot, "configure.in").apply { parentFile?.mkdirs(); writeText("AC_INIT\n") }

        // Real wordlists inside dirb-2.22/wordlists/
        File(dirbRoot, "wordlists/common.txt").apply { parentFile?.mkdirs(); writeText("admin\nlogin\n") }
        File(dirbRoot, "wordlists/big.txt").apply { parentFile?.mkdirs(); writeText("alpha\nbeta\n") }
        File(dirbRoot, "wordlists/vulns/apache.txt").apply { parentFile?.mkdirs(); writeText("server-status\n") }
        File(dirbRoot, "wordlists/others/names.txt").apply { parentFile?.mkdirs(); writeText("alice\nbob\n") }

        val repo = WorkspaceFileRepository(rootfsDir = rootfs)
        repo.importFromStream(
            mode = FilePickerMode.PERSISTENT_WORDLIST,
            toolId = "ffuf",
            rawFileName = "my-custom.txt",
            inputStream = ByteArrayInputStream("custom1\ncustom2\n".toByteArray()),
        )

        val all = repo.refreshWordlists()
        val custom = WorkspaceFileRepository.filterCustomWordlists(all)
        val packs = WorkspaceFileRepository.groupBundledWordlists(all)

        assertEquals(1, custom.size)
        assertTrue(custom.single().isCustom)
        assertEquals("my-custom.txt", custom.single().displayName)
        assertEquals("/work/wordlists/user/my-custom.txt", custom.single().containerPath)

        assertEquals(1, packs.size)
        val ctfPack = packs.single()
        assertEquals("ctf-mini-wordlists", ctfPack.packId)
        assertEquals("CTF Mini Wordlists", ctfPack.packName)

        // Root-level files sorted alphabetically first, followed by subfolder files alphabetically.
        assertEquals(
            listOf("big.txt", "common.txt", "others/names.txt", "vulns/apache.txt"),
            ctfPack.wordlists.map { it.displayName },
        )
        assertEquals(
            listOf(
                "/usr/share/wordlists/ctf-mini-wordlists/dirb-2.22/wordlists/big.txt",
                "/usr/share/wordlists/ctf-mini-wordlists/dirb-2.22/wordlists/common.txt",
                "/usr/share/wordlists/ctf-mini-wordlists/dirb-2.22/wordlists/others/names.txt",
                "/usr/share/wordlists/ctf-mini-wordlists/dirb-2.22/wordlists/vulns/apache.txt",
            ),
            ctfPack.wordlists.map { it.containerPath },
        )
        assertTrue(ctfPack.wordlists.all { !it.isCustom && it.packId == "ctf-mini-wordlists" && it.packName == "CTF Mini Wordlists" })
        assertEquals(ctfPack.wordlists, repo.listPackWordlists("ctf-mini-wordlists"))
    }
}

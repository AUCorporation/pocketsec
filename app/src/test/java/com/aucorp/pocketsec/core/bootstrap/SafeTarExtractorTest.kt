package com.aucorp.pocketsec.core.bootstrap

import org.apache.commons.compress.archivers.tar.TarArchiveEntry
import org.apache.commons.compress.archivers.tar.TarArchiveOutputStream
import org.apache.commons.compress.archivers.tar.TarConstants
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.file.Files
import java.nio.file.Paths
import java.nio.file.attribute.PosixFilePermission
import java.util.zip.GZIPOutputStream

class SafeTarExtractorTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    @Test
    fun extractsValidFilesExecutableBitsBusyBoxSymlinksAndHardlinks() {
        val archiveBytes = buildTarGz { tar ->
            addDir(tar, "./")
            addDir(tar, "./bin/")
            addDir(tar, "./usr/")
            addDir(tar, "./usr/bin/")
            addDir(tar, "./etc/")
            addFile(tar, "./bin/busybox", "#!/bin/sh\necho busybox\n".toByteArray(), mode = 0b111_101_101) // 0755
            addFile(tar, "./etc/hostname", "pocketsec\n".toByteArray(), mode = 0b110_100_100) // 0644
            // Relative BusyBox symlink inside bin/
            addSymlink(tar, "./bin/sh", "busybox")
            // Relative symlink traversing up within rootfs
            addSymlink(tar, "./usr/bin/env", "../../bin/busybox")
            // Rootfs-internal absolute symlink (standard in Alpine minirootfs)
            addSymlink(tar, "./usr/bin/awk", "/bin/busybox")
            // Hardlink within rootfs
            addHardlink(tar, "./bin/ash", "./bin/busybox")
            // Device node should be safely skipped without error
            addCharDevice(tar, "./dev/null")
        }

        val destDir = tempFolder.newFolder("rootfs")
        val stats = SafeTarExtractor.extractTarGz(ByteArrayInputStream(archiveBytes), destDir)

        assertEquals(1, stats.skippedSpecialEntries)

        val busybox = File(destDir, "bin/busybox")
        assertTrue(busybox.isFile)
        assertTrue("Executable bit should be preserved", busybox.canExecute())

        val hostname = File(destDir, "etc/hostname")
        assertEquals("pocketsec\n", hostname.readText(Charsets.UTF_8))
        assertFalse("Non-executable file should not have execute bit", hostname.canExecute())

        val shLink = File(destDir, "bin/sh").toPath()
        assertTrue(Files.isSymbolicLink(shLink))
        assertEquals(Paths.get("busybox"), Files.readSymbolicLink(shLink))

        val envLink = File(destDir, "usr/bin/env").toPath()
        assertTrue(Files.isSymbolicLink(envLink))
        assertEquals(Paths.get("../../bin/busybox"), Files.readSymbolicLink(envLink))

        val awkLink = File(destDir, "usr/bin/awk").toPath()
        assertTrue(Files.isSymbolicLink(awkLink))
        assertEquals(Paths.get("/bin/busybox"), Files.readSymbolicLink(awkLink))

        val ashHardlink = File(destDir, "bin/ash")
        assertTrue(ashHardlink.isFile)
        assertEquals(busybox.readText(), ashHardlink.readText())
    }

    @Test
    fun rejectsZipSlipPathTraversalEntry() {
        val archiveBytes = buildTarGz { tar ->
            addFile(tar, "../escape.txt", "pwned".toByteArray(), mode = 0b110_100_100)
        }

        val destDir = tempFolder.newFolder("rootfs-zipslip")
        assertThrows(TarSecurityException::class.java) {
            SafeTarExtractor.extractTarGz(ByteArrayInputStream(archiveBytes), destDir)
        }
        assertFalse(File(destDir.parentFile, "escape.txt").exists())
    }

    @Test
    fun rejectsRelativeSymlinkEscapingRootfs() {
        val archiveBytes = buildTarGz { tar ->
            addDir(tar, "bin/")
            addSymlink(tar, "bin/escape", "../../../etc/passwd")
        }

        val destDir = tempFolder.newFolder("rootfs-rel-symlink")
        assertThrows(TarSecurityException::class.java) {
            SafeTarExtractor.extractTarGz(ByteArrayInputStream(archiveBytes), destDir)
        }
        assertFalse(Files.isSymbolicLink(File(destDir, "bin/escape").toPath()))
    }

    @Test
    fun rejectsAbsoluteSymlinkEscapingRootfs() {
        val archiveBytes = buildTarGz { tar ->
            addDir(tar, "etc/")
            addSymlink(tar, "etc/escape", "/../../etc/shadow")
        }

        val destDir = tempFolder.newFolder("rootfs-abs-symlink")
        assertThrows(TarSecurityException::class.java) {
            SafeTarExtractor.extractTarGz(ByteArrayInputStream(archiveBytes), destDir)
        }
    }

    @Test
    fun rejectsSymlinkParentTraversalAttackForAbsoluteAndRelativeSymlinks() {
        // Case 1: Tar creates a rootfs-internal symlink `sub -> /tmp`, then attempts to write `sub/pwn.txt`.
        val absoluteParentAttack = buildTarGz { tar ->
            addSymlink(tar, "sub", "/tmp")
            addFile(tar, "sub/pwn.txt", "evil".toByteArray(), mode = 0b110_100_100)
        }
        val destDir1 = tempFolder.newFolder("rootfs-symlink-parent-abs")
        assertThrows(TarSecurityException::class.java) {
            SafeTarExtractor.extractTarGz(ByteArrayInputStream(absoluteParentAttack), destDir1)
        }

        // Case 2: Tar creates `sub -> ../..`, then attempts to write `sub/pwn.txt`.
        val relativeParentAttack = buildTarGz { tar ->
            addSymlink(tar, "sub", "../..")
            addFile(tar, "sub/pwn.txt", "evil".toByteArray(), mode = 0b110_100_100)
        }
        val destDir2 = tempFolder.newFolder("rootfs-symlink-parent-rel")
        assertThrows(TarSecurityException::class.java) {
            SafeTarExtractor.extractTarGz(ByteArrayInputStream(relativeParentAttack), destDir2)
        }
    }

    @Test
    fun rejectsHardlinkEscapingRootfs() {
        val archiveBytes = buildTarGz { tar ->
            addHardlink(tar, "leak.txt", "../../etc/passwd")
        }

        val destDir = tempFolder.newFolder("rootfs-hardlink")
        assertThrows(TarSecurityException::class.java) {
            SafeTarExtractor.extractTarGz(ByteArrayInputStream(archiveBytes), destDir)
        }
    }

    @Test
    fun rejectsChainedRelativeSymlinkEscapeAndRootTargetAndDisallowedAbsoluteSymlinks() {
        // Chained relative symlink escape: a/b/l1 -> ../../ then l2 -> a/b/l1/../..
        val chainedArchive = buildTarGz { tar ->
            addDir(tar, "a/")
            addDir(tar, "a/b/")
            addSymlink(tar, "a/b/l1", "../..")
            addSymlink(tar, "l2", "a/b/l1/../..")
        }
        val destChained = tempFolder.newFolder("rootfs-chained")
        assertThrows(TarSecurityException::class.java) {
            SafeTarExtractor.extractTarGz(ByteArrayInputStream(chainedArchive), destChained)
        }

        // Root target "/" must always be rejected.
        val rootLinkArchive = buildTarGz { tar ->
            addSymlink(tar, "rootlink", "/")
        }
        val destRootLink = tempFolder.newFolder("rootfs-rootlink")
        assertThrows(TarSecurityException::class.java) {
            SafeTarExtractor.extractTarGz(
                inputStream = ByteArrayInputStream(rootLinkArchive),
                destinationDir = destRootLink,
                allowAbsoluteSymlinks = true,
            )
        }

        // Absolute symlink must be rejected when allowAbsoluteSymlinks = false (non-rootfs archives).
        val absArchive = buildTarGz { tar ->
            addSymlink(tar, "bin/awk", "/bin/busybox")
        }
        val destNoAbs = tempFolder.newFolder("pkg-no-abs")
        assertThrows(TarSecurityException::class.java) {
            SafeTarExtractor.extractTarGz(
                inputStream = ByteArrayInputStream(absArchive),
                destinationDir = destNoAbs,
                allowAbsoluteSymlinks = false,
            )
        }
    }

    @Test
    fun honorsOwnerOnlyReadPermissionsForMode0600() {
        val archiveBytes = buildTarGz { tar ->
            addFile(tar, "secret.key", "private".toByteArray(), mode = 0b110_000_000) // 0600
        }
        val destDir = tempFolder.newFolder("rootfs-perms")
        SafeTarExtractor.extractTarGz(ByteArrayInputStream(archiveBytes), destDir)

        val secretFile = File(destDir, "secret.key")
        assertTrue(secretFile.isFile)
        val perms = runCatching { Files.getPosixFilePermissions(secretFile.toPath()) }.getOrNull()
        if (perms != null) {
            assertTrue(PosixFilePermission.OWNER_READ in perms)
            assertTrue(PosixFilePermission.OWNER_WRITE in perms)
            assertFalse("0600 file must not be group-readable", PosixFilePermission.GROUP_READ in perms)
            assertFalse("0600 file must not be world-readable", PosixFilePermission.OTHERS_READ in perms)
        }
    }

    @Test
    fun rejectsTarBombExceedingMaxTotalBytesOrMaxEntries() {
        val largeArchive = buildTarGz { tar ->
            addFile(tar, "big.bin", ByteArray(4096) { 0x41 }, mode = 0b110_100_100)
        }
        val destDirBytes = tempFolder.newFolder("rootfs-bomb-bytes")
        assertThrows(TarSecurityException::class.java) {
            SafeTarExtractor.extractTarGz(
                inputStream = ByteArrayInputStream(largeArchive),
                destinationDir = destDirBytes,
                maxEntries = 100,
                maxTotalBytes = 1024L,
            )
        }

        val manyEntriesArchive = buildTarGz { tar ->
            for (i in 1..10) {
                addFile(tar, "file-$i.txt", "x".toByteArray(), mode = 0b110_100_100)
            }
        }
        val destDirEntries = tempFolder.newFolder("rootfs-bomb-entries")
        assertThrows(TarSecurityException::class.java) {
            SafeTarExtractor.extractTarGz(
                inputStream = ByteArrayInputStream(manyEntriesArchive),
                destinationDir = destDirEntries,
                maxEntries = 5,
                maxTotalBytes = 1024L * 1024L,
            )
        }
    }

    private fun buildTarGz(builder: (TarArchiveOutputStream) -> Unit): ByteArray {
        val out = ByteArrayOutputStream()
        GZIPOutputStream(out).use { gzip ->
            TarArchiveOutputStream(gzip).use { tar ->
                tar.setLongFileMode(TarArchiveOutputStream.LONGFILE_POSIX)
                builder(tar)
                tar.finish()
            }
        }
        return out.toByteArray()
    }

    private fun addDir(tar: TarArchiveOutputStream, name: String) {
        val entry = TarArchiveEntry(name, TarConstants.LF_DIR)
        entry.mode = 0b111_101_101 // 0755
        tar.putArchiveEntry(entry)
        tar.closeArchiveEntry()
    }

    private fun addFile(tar: TarArchiveOutputStream, name: String, content: ByteArray, mode: Int) {
        val entry = TarArchiveEntry(name, TarConstants.LF_NORMAL)
        entry.size = content.size.toLong()
        entry.mode = mode
        tar.putArchiveEntry(entry)
        tar.write(content)
        tar.closeArchiveEntry()
    }

    private fun addSymlink(tar: TarArchiveOutputStream, name: String, target: String) {
        val entry = TarArchiveEntry(name, TarConstants.LF_SYMLINK)
        entry.linkName = target
        tar.putArchiveEntry(entry)
        tar.closeArchiveEntry()
    }

    private fun addHardlink(tar: TarArchiveOutputStream, name: String, target: String) {
        val entry = TarArchiveEntry(name, TarConstants.LF_LINK)
        entry.linkName = target
        tar.putArchiveEntry(entry)
        tar.closeArchiveEntry()
    }

    private fun addCharDevice(tar: TarArchiveOutputStream, name: String) {
        val entry = TarArchiveEntry(name, TarConstants.LF_CHR)
        tar.putArchiveEntry(entry)
        tar.closeArchiveEntry()
    }
}

package com.aucorp.pocketsec.core.execution

import com.aucorp.pocketsec.data.packages.InstalledModuleRecord
import com.aucorp.pocketsec.data.packages.StorageUsageCalculator
import com.aucorp.pocketsec.domain.model.InstallSource
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.nio.file.Files

class OutputArchiverTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    @Test
    fun listsArchiveDetailsPreviewsWithByteAndLineTruncationAndClearsSafely() {
        val logsDir = tempFolder.newFolder("logs")
        val archiver = OutputArchiver(logsDir)

        val olderFile = archiver.exportTxt(
            toolId = "nmap",
            lines = (1..20).map { i -> LogLine(i.toLong(), StreamType.STDOUT, "port-$i open") },
            timestampMs = 1_000L,
        )
        olderFile.setLastModified(1_000L)

        val newerFile = archiver.exportXml(
            toolId = "ffuf",
            lines = listOf(LogLine(2_000L, StreamType.STDOUT, "/admin [200]")),
            timestampMs = 2_000L,
        )
        newerFile.setLastModified(2_000L)

        // Ignored non-.txt/.xml file and symlink
        File(logsDir, "ignore.bin").writeBytes(ByteArray(32))
        val outside = tempFolder.newFile("outside.txt").apply { writeText("secret") }
        Files.createSymbolicLink(File(logsDir, "evil.txt").toPath(), outside.toPath())

        val details = archiver.listArchiveDetails()
        assertEquals(2, details.size)
        assertEquals("ffuf_2000.xml", details[0].fileName)
        assertEquals("ffuf", details[0].toolName)
        assertEquals("xml", details[0].extension)
        assertEquals("nmap_1000.txt", details[1].fileName)
        assertEquals("nmap", details[1].toolName)
        assertEquals("txt", details[1].extension)

        // Bounded line truncation
        val linePreview = archiver.readArchivePreview(
            fileName = olderFile.name,
            maxBytes = 64 * 1024,
            maxLines = 5,
        )
        assertEquals(5, linePreview.lineCount)
        assertTrue("Expected truncated=true when exceeding maxLines", linePreview.truncated)

        // Bounded byte truncation
        val bytePreview = archiver.readArchivePreview(
            fileName = olderFile.name,
            maxBytes = 40,
            maxLines = 500,
        )
        assertTrue("Expected truncated=true when exceeding maxBytes", bytePreview.truncated)
        assertTrue(bytePreview.content.toByteArray(Charsets.UTF_8).size <= 40)

        // Full preview fits without truncation
        val fullPreview = archiver.readArchivePreview(newerFile.name)
        assertFalse(fullPreview.truncated)
        assertTrue(fullPreview.content.contains("/admin [200]"))

        // Shareable file resolution works for real archive
        assertEquals(olderFile.canonicalFile, archiver.resolveShareableFile(olderFile.name))

        // Delete one archive, then clear remaining (must never touch symlink target)
        assertTrue(archiver.deleteArchive(olderFile.name))
        assertEquals(1, archiver.clearAllArchives())
        assertTrue(archiver.listArchiveDetails().isEmpty())
        assertTrue("Outside symlink target must remain intact", outside.exists())
        assertEquals("secret", outside.readText())
    }

    @Test
    fun resolveShareableFileRejectsTraversalSlashesAndSymlinks() {
        val logsDir = tempFolder.newFolder("logs-sec")
        val archiver = OutputArchiver(logsDir)
        val outside = tempFolder.newFile("secret.txt").apply { writeText("top-secret") }
        Files.createSymbolicLink(File(logsDir, "link.txt").toPath(), outside.toPath())

        assertThrows(IllegalArgumentException::class.java) {
            archiver.resolveShareableFile("../secret.txt")
        }
        assertThrows(IllegalArgumentException::class.java) {
            archiver.resolveShareableFile("sub/file.txt")
        }
        assertThrows(IllegalArgumentException::class.java) {
            archiver.resolveShareableFile("notes.sh")
        }
        assertThrows(SecurityException::class.java) {
            archiver.resolveShareableFile("link.txt")
        }
    }

    @Test
    fun storageBreakdownComputesRootfsWordlistsModulesAndLogsWithoutFollowingSymlinks() {
        val rootfsDir = tempFolder.newFolder("rootfs-storage")
        val logsDir = tempFolder.newFolder("logs-storage")
        val outsideFile = tempFolder.newFile("outside-huge.bin").apply {
            writeBytes(ByteArray(50_000) { 0x77 })
        }

        val busybox = File(rootfsDir, "bin/busybox").apply {
            parentFile?.mkdirs()
            writeBytes(ByteArray(1_000))
        }
        val ffufBin = File(rootfsDir, "usr/local/bin/ffuf").apply {
            parentFile?.mkdirs()
            writeBytes(ByteArray(400))
        }
        val wordlistDir = File(rootfsDir, "usr/share/wordlists/ctf-mini-wordlists").apply {
            mkdirs()
        }
        val commonTxt = File(wordlistDir, "common.txt").apply {
            writeBytes(ByteArray(250))
        }
        val logFile = File(logsDir, "nmap_123.txt").apply {
            writeBytes(ByteArray(120))
        }

        // Symlink inside rootfs pointing outside must NOT be counted.
        Files.createSymbolicLink(File(rootfsDir, "escape-link").toPath(), outsideFile.toPath())

        val records = listOf(
            InstalledModuleRecord(
                moduleId = "ffuf",
                installSource = InstallSource.STATIC_BINARY,
                installedPaths = listOf(ffufBin.absolutePath),
                installedAtEpochMs = 1L,
            ),
            InstalledModuleRecord(
                moduleId = "ctf-mini-wordlists",
                installSource = InstallSource.WORDLIST_PACK,
                installedPaths = listOf(wordlistDir.absolutePath),
                installedAtEpochMs = 2L,
            ),
        )

        val breakdown = StorageUsageCalculator.calculateBreakdown(
            rootfsDir = rootfsDir,
            logsDir = logsDir,
            installedModules = records,
        )

        assertEquals(1_000L + 400L + 250L, breakdown.alpineRootfsBytes)
        assertEquals(250L, breakdown.wordlistsBytes)
        assertEquals(400L + 250L, breakdown.installedModulesBytes)
        assertEquals(120L, breakdown.savedLogsBytes)
        assertEquals(400L, breakdown.perModuleBytes["ffuf"])
        assertEquals(250L, breakdown.perModuleBytes["ctf-mini-wordlists"])
        assertEquals(1_650L + 120L, breakdown.totalAppManagedBytes)
        assertTrue(busybox.isFile && commonTxt.isFile && logFile.isFile)
    }
}

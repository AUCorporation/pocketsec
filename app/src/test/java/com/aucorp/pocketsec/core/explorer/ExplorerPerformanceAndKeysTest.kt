package com.aucorp.pocketsec.core.explorer

import com.aucorp.pocketsec.core.execution.LogLine
import com.aucorp.pocketsec.core.execution.StreamType
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Runnable
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.file.Files
import java.util.concurrent.atomic.AtomicInteger
import kotlin.coroutines.CoroutineContext

class ExplorerPerformanceAndKeysTest {

    private class RecordingDispatcher(
        private val delegate: CoroutineDispatcher,
    ) : CoroutineDispatcher() {
        val dispatchCount = AtomicInteger(0)

        override fun dispatch(context: CoroutineContext, block: Runnable) {
            dispatchCount.incrementAndGet()
            delegate.dispatch(context, block)
        }
    }

    @Test
    fun searchSploitParseLogLinesAsyncDispatchesAndMatchesSync(): Unit = runTest {
        val parseDispatcher = RecordingDispatcher(StandardTestDispatcher(testScheduler))
        val lines = listOf(
            LogLine(1L, StreamType.STDOUT, "Found 1 matching exploit(s) (showing 1):"),
            LogLine(2L, StreamType.STDOUT, "[EDB-51234] OpenSSH Auth Bypass"),
            LogLine(3L, StreamType.STDOUT, "  Platform: linux | Type: remote | Verified: true"),
            LogLine(4L, StreamType.STDOUT, "  Date: 2024-01-15"),
            LogLine(5L, StreamType.STDOUT, "  Path: exploits/linux/remote/51234.py"),
        )

        val expected = SearchSploitExplorerParser.parseLogLines(lines)
        val actual = SearchSploitExplorerParser.parseLogLinesAsync(lines, dispatcher = parseDispatcher)

        assertTrue("Expected parseLogLinesAsync to dispatch on supplied dispatcher", parseDispatcher.dispatchCount.get() >= 1)
        assertEquals(expected, actual)
        assertEquals(1, actual.entries.size)
        assertEquals("51234", actual.entries[0].id)
    }

    @Test
    fun nmapParseBytesAsyncAndSidecarParseAndCleanupAsyncDispatchAndDeleteTempFile(): Unit = runTest {
        val ioDispatcher = RecordingDispatcher(StandardTestDispatcher(testScheduler))
        val parseDispatcher = RecordingDispatcher(StandardTestDispatcher(testScheduler))
        val xml = """
            <?xml version="1.0" encoding="UTF-8"?>
            <!DOCTYPE nmaprun>
            <nmaprun scanner="nmap">
              <host>
                <status state="up"/>
                <address addr="10.10.10.10" addrtype="ipv4"/>
                <hostnames><hostname name="box.local"/></hostnames>
                <ports>
                  <port protocol="tcp" portid="22">
                    <state state="open"/>
                    <service name="ssh" product="OpenSSH" version="9.6"/>
                  </port>
                </ports>
              </host>
            </nmaprun>
        """.trimIndent()
        val bytes = xml.toByteArray(Charsets.UTF_8)

        val syncSummary = NmapXmlParser.parseBytes(bytes)
        val asyncSummary = NmapXmlParser.parseBytesAsync(bytes, dispatcher = parseDispatcher)
        assertTrue("Expected parseBytesAsync to dispatch on parseDispatcher", parseDispatcher.dispatchCount.get() >= 1)
        assertEquals(syncSummary, asyncSummary)

        val rootfsDir = Files.createTempDirectory("pocketsec-nmap-async-test").toFile()
        try {
            val sidecar = NmapXmlSidecar.prepare(listOf("nmap", "-sV", "10.10.10.10"), rootfsDir)
            val hostFile = requireNotNull(sidecar.hostXmlFile)
            hostFile.writeBytes(bytes)
            assertTrue(hostFile.exists())

            val beforeIo = ioDispatcher.dispatchCount.get()
            val beforeParse = parseDispatcher.dispatchCount.get()
            val sidecarSummary = sidecar.parseAndCleanupAsync(
                ioDispatcher = ioDispatcher,
                parseDispatcher = parseDispatcher,
            )

            assertTrue("Expected sidecar file I/O + cleanup on ioDispatcher", ioDispatcher.dispatchCount.get() > beforeIo)
            assertTrue("Expected sidecar XML parsing on parseDispatcher", parseDispatcher.dispatchCount.get() > beforeParse)
            assertFalse("Expected sidecar temp XML to be deleted after parseAndCleanupAsync", hostFile.exists())
            assertEquals(syncSummary, sidecarSummary)

            // Missing sidecar file returns null cleanly without invoking parseDispatcher.
            val missingSidecar = NmapXmlSidecar.prepare(listOf("nmap", "10.10.10.10"), rootfsDir)
            val parseBeforeMissing = parseDispatcher.dispatchCount.get()
            val missingResult = missingSidecar.parseAndCleanupAsync(
                ioDispatcher = ioDispatcher,
                parseDispatcher = parseDispatcher,
            )
            assertNull(missingResult)
            assertEquals(parseBeforeMissing, parseDispatcher.dispatchCount.get())

            // Oversized (> 4 MiB) sidecar returns parseError and still deletes temp file.
            val oversizedSidecar = NmapXmlSidecar.prepare(listOf("nmap", "10.10.10.10"), rootfsDir)
            val oversizedFile = requireNotNull(oversizedSidecar.hostXmlFile)
            oversizedFile.writeBytes(ByteArray(NmapXmlParser.MAX_XML_BYTES + 16) { ' '.code.toByte() })
            val oversizedResult = oversizedSidecar.parseAndCleanupAsync(
                ioDispatcher = ioDispatcher,
                parseDispatcher = parseDispatcher,
            )
            assertNotNull(oversizedResult)
            assertNotNull(oversizedResult!!.parseError)
            assertTrue(oversizedResult.hosts.isEmpty())
            assertFalse("Expected oversized sidecar file to be deleted", oversizedFile.exists())
        } finally {
            rootfsDir.deleteRecursively()
        }
    }

    @Test
    fun sqlmapParseLogLinesAsyncDispatchesAndMatchesSync(): Unit = runTest {
        val parseDispatcher = RecordingDispatcher(StandardTestDispatcher(testScheduler))
        val lines = listOf(
            LogLine(1L, StreamType.STDOUT, "available databases [2]:"),
            LogLine(2L, StreamType.STDOUT, "[*] app_db"),
            LogLine(3L, StreamType.STDOUT, "[*] information_schema"),
            LogLine(4L, StreamType.STDOUT, "Database: app_db"),
            LogLine(5L, StreamType.STDOUT, "[1 table]"),
            LogLine(6L, StreamType.STDOUT, "+-------+"),
            LogLine(7L, StreamType.STDOUT, "| users |"),
            LogLine(8L, StreamType.STDOUT, "+-------+"),
        )

        val expected = SqlmapGuidedExplorerParser.parseLogLines(lines)
        val actual = SqlmapGuidedExplorerParser.parseLogLinesAsync(lines, dispatcher = parseDispatcher)

        assertTrue(parseDispatcher.dispatchCount.get() >= 1)
        assertEquals(expected, actual)
        assertEquals(listOf("app_db", "information_schema"), actual.databases)
        assertEquals(listOf("users"), actual.tablesByDb["app_db"])
    }

    @Test
    fun mariaDbBatchParserAsyncMethodsDispatchAndMatchSync(): Unit = runTest {
        val parseDispatcher = RecordingDispatcher(StandardTestDispatcher(testScheduler))

        val dbLines = listOf(
            LogLine(1L, StreamType.STDOUT, "Database"),
            LogLine(2L, StreamType.STDOUT, "shop_db"),
        )
        assertEquals(
            MariaDbBatchParser.parseDatabasesFromLogLines(dbLines),
            MariaDbBatchParser.parseDatabasesFromLogLinesAsync(dbLines, dispatcher = parseDispatcher),
        )

        val tableLines = listOf(
            LogLine(1L, StreamType.STDOUT, "Tables_in_shop_db"),
            LogLine(2L, StreamType.STDOUT, "orders"),
        )
        assertEquals(
            MariaDbBatchParser.parseTablesFromLogLines(tableLines),
            MariaDbBatchParser.parseTablesFromLogLinesAsync(tableLines, dispatcher = parseDispatcher),
        )

        val columnLines = listOf(
            LogLine(1L, StreamType.STDOUT, "Field\tType\tNull\tKey\tDefault\tExtra"),
            LogLine(2L, StreamType.STDOUT, "id\tint(11)\tNO\tPRI\tNULL\tauto_increment"),
        )
        assertEquals(
            MariaDbBatchParser.parseColumnsFromLogLines(columnLines),
            MariaDbBatchParser.parseColumnsFromLogLinesAsync(columnLines, dispatcher = parseDispatcher),
        )

        val previewLines = listOf(
            LogLine(1L, StreamType.STDOUT, "id\ttotal"),
            LogLine(2L, StreamType.STDOUT, "1\t42.50"),
        )
        assertEquals(
            MariaDbBatchParser.parsePreviewFromLogLines(previewLines, "shop_db", "orders"),
            MariaDbBatchParser.parsePreviewFromLogLinesAsync(
                lines = previewLines,
                database = "shop_db",
                table = "orders",
                dispatcher = parseDispatcher,
            ),
        )

        assertTrue("Expected at least 4 dispatches across MariaDB async parsers", parseDispatcher.dispatchCount.get() >= 4)
    }

    @Test
    fun smbClientParserAsyncMethodsDispatchAndMatchSync(): Unit = runTest {
        val parseDispatcher = RecordingDispatcher(StandardTestDispatcher(testScheduler))

        val shareLines = listOf(
            LogLine(1L, StreamType.STDOUT, "\tSharename       Type      Comment"),
            LogLine(2L, StreamType.STDOUT, "\t---------       ----      -------"),
            LogLine(3L, StreamType.STDOUT, "\tpublic          Disk      Public share"),
            LogLine(4L, StreamType.STDOUT, "\tIPC$            IPC       IPC Service"),
        )
        assertEquals(
            SmbClientParser.parseSharesFromLogLines(shareLines),
            SmbClientParser.parseSharesFromLogLinesAsync(shareLines, dispatcher = parseDispatcher),
        )

        val dirLines = listOf(
            LogLine(1L, StreamType.STDOUT, "  notes.txt                           A       128  Mon Jan  1 12:00:00 2024"),
            LogLine(2L, StreamType.STDOUT, "  docs                                D         0  Mon Jan  1 12:00:00 2024"),
        )
        assertEquals(
            SmbClientParser.parseDirectoryListingFromLogLines(dirLines),
            SmbClientParser.parseDirectoryListingFromLogLinesAsync(dirLines, dispatcher = parseDispatcher),
        )

        assertTrue("Expected at least 2 dispatches across SMB async parsers", parseDispatcher.dispatchCount.get() >= 2)
    }

    @Test
    fun radare2JsonParserAsyncMethodsDispatchAndMatchSync(): Unit = runTest {
        val parseDispatcher = RecordingDispatcher(StandardTestDispatcher(testScheduler))

        val sectionLines = listOf(
            LogLine(1L, StreamType.STDOUT, """[{"name":".text","vaddr":4198400,"size":4096,"perm":"-r-x"}]"""),
        )
        assertEquals(
            Radare2JsonParser.parseSectionsFromLogLines(sectionLines),
            Radare2JsonParser.parseSectionsFromLogLinesAsync(sectionLines, dispatcher = parseDispatcher),
        )

        val stringLines = listOf(
            LogLine(1L, StreamType.STDOUT, """[{"vaddr":4202496,"section":".rodata","type":"ascii","string":"hello"}]"""),
        )
        assertEquals(
            Radare2JsonParser.parseStringsFromLogLines(stringLines),
            Radare2JsonParser.parseStringsFromLogLinesAsync(stringLines, dispatcher = parseDispatcher),
        )

        val functionLines = listOf(
            LogLine(1L, StreamType.STDOUT, """[{"offset":4198464,"name":"sym.main","size":64,"cc":2,"nbbs":2}]"""),
        )
        assertEquals(
            Radare2JsonParser.parseFunctionsFromLogLines(functionLines),
            Radare2JsonParser.parseFunctionsFromLogLinesAsync(functionLines, dispatcher = parseDispatcher),
        )

        val disasmLines = listOf(
            LogLine(1L, StreamType.STDOUT, "0x00401040  push rbp"),
            LogLine(2L, StreamType.STDOUT, "0x00401041  ret"),
        )
        assertEquals(
            Radare2JsonParser.parseDisassemblyFromLogLines(disasmLines, "sym.main", "0x401040"),
            Radare2JsonParser.parseDisassemblyFromLogLinesAsync(
                lines = disasmLines,
                functionName = "sym.main",
                offsetHex = "0x401040",
                dispatcher = parseDispatcher,
            ),
        )

        assertTrue("Expected at least 4 dispatches across Radare2 async parsers", parseDispatcher.dispatchCount.get() >= 4)
    }

    @Test
    fun virtualizationKeysAreDeterministicAndCollisionFreeAcrossAllSixExplorers(): Unit {
        val allKeys = ArrayList<String>()

        // 1. SearchSploit duplicate entries
        val dupExploit = SearchSploitEntry(
            id = "51234",
            title = "Same Title",
            type = "remote",
            platform = "linux",
            datePublished = "2024-01-01",
            relativePath = "exploits/linux/remote/51234.py",
            exploitDbUrl = "https://www.exploit-db.com/exploits/51234",
        )
        val edb0 = ExplorerVirtualizationKeys.searchSploitCardKey(0, dupExploit)
        val edb1 = ExplorerVirtualizationKeys.searchSploitCardKey(1, dupExploit)
        assertEquals(edb0, ExplorerVirtualizationKeys.searchSploitCardKey(0, dupExploit))
        assertNotEquals(edb0, edb1)
        allKeys += listOf(edb0, edb1)

        // 2. Nmap duplicate hosts & ports + index-digit boundary (1, 23) vs (12, 3)
        val dupPort = NmapPortResult(80, "tcp", "open", "http", "nginx", "1.24")
        val dupHost = NmapHostResult("10.10.10.10", "web.local", "up", listOf(dupPort, dupPort))
        val host0 = ExplorerVirtualizationKeys.nmapHostKey(0, dupHost)
        val host1 = ExplorerVirtualizationKeys.nmapHostKey(1, dupHost)
        assertNotEquals(host0, host1)
        val port00 = ExplorerVirtualizationKeys.nmapPortKey(0, 0, dupPort)
        val port01 = ExplorerVirtualizationKeys.nmapPortKey(0, 1, dupPort)
        val port123 = ExplorerVirtualizationKeys.nmapPortKey(1, 23, dupPort)
        val port123Alt = ExplorerVirtualizationKeys.nmapPortKey(12, 3, dupPort)
        assertNotEquals(port00, port01)
        assertNotEquals(port123, port123Alt)
        allKeys += listOf(host0, host1, port00, port01, port123, port123Alt)

        // 3. Sqlmap duplicate DBs, tables, columns + delimiter boundary ("a:b", "c") vs ("a", "b:c")
        val sqlCol = SqlmapColumn("id", "int")
        val sqlDb0 = ExplorerVirtualizationKeys.sqlmapDatabaseKey(0, "app")
        val sqlDb1 = ExplorerVirtualizationKeys.sqlmapDatabaseKey(1, "app")
        val sqlTbl0 = ExplorerVirtualizationKeys.sqlmapTableKey(0, "app", "users")
        val sqlTbl1 = ExplorerVirtualizationKeys.sqlmapTableKey(1, "app", "users")
        val sqlTblColonA = ExplorerVirtualizationKeys.sqlmapTableKey(0, "a:b", "c")
        val sqlTblColonB = ExplorerVirtualizationKeys.sqlmapTableKey(0, "a", "b:c")
        val sqlCol0 = ExplorerVirtualizationKeys.sqlmapColumnKey(0, "app", "users", sqlCol)
        val sqlCol1 = ExplorerVirtualizationKeys.sqlmapColumnKey(1, "app", "users", sqlCol)
        val sqlColColonA = ExplorerVirtualizationKeys.sqlmapColumnKey(0, "a:b", "c", sqlCol)
        val sqlColColonB = ExplorerVirtualizationKeys.sqlmapColumnKey(0, "a", "b:c", sqlCol)
        assertNotEquals(sqlDb0, sqlDb1)
        assertNotEquals(sqlTbl0, sqlTbl1)
        assertNotEquals(sqlTblColonA, sqlTblColonB)
        assertNotEquals(sqlCol0, sqlCol1)
        assertNotEquals(sqlColColonA, sqlColColonB)
        allKeys += listOf(
            sqlDb0, sqlDb1, sqlTbl0, sqlTbl1, sqlTblColonA, sqlTblColonB,
            sqlCol0, sqlCol1, sqlColColonA, sqlColColonB,
        )

        // 4. DB Explorer (MariaDB) duplicate DBs, tables, columns + delimiter boundary
        val dbCol = DbColumnInfo("id", "int(11)", nullable = false, key = "PRI")
        val dbExpDb0 = ExplorerVirtualizationKeys.dbExplorerDatabaseKey(0, "app")
        val dbExpDb1 = ExplorerVirtualizationKeys.dbExplorerDatabaseKey(1, "app")
        val dbExpTbl0 = ExplorerVirtualizationKeys.dbExplorerTableKey(0, "app", "users")
        val dbExpTbl1 = ExplorerVirtualizationKeys.dbExplorerTableKey(1, "app", "users")
        val dbExpTblColonA = ExplorerVirtualizationKeys.dbExplorerTableKey(0, "a:b", "c")
        val dbExpTblColonB = ExplorerVirtualizationKeys.dbExplorerTableKey(0, "a", "b:c")
        val dbExpCol0 = ExplorerVirtualizationKeys.dbExplorerColumnKey(0, "app", "users", dbCol)
        val dbExpCol1 = ExplorerVirtualizationKeys.dbExplorerColumnKey(1, "app", "users", dbCol)
        val dbExpColColonA = ExplorerVirtualizationKeys.dbExplorerColumnKey(0, "a:b", "c", dbCol)
        val dbExpColColonB = ExplorerVirtualizationKeys.dbExplorerColumnKey(0, "a", "b:c", dbCol)
        assertNotEquals(dbExpDb0, dbExpDb1)
        assertNotEquals(dbExpTbl0, dbExpTbl1)
        assertNotEquals(dbExpTblColonA, dbExpTblColonB)
        assertNotEquals(dbExpCol0, dbExpCol1)
        assertNotEquals(dbExpColColonA, dbExpColColonB)
        allKeys += listOf(
            dbExpDb0, dbExpDb1, dbExpTbl0, dbExpTbl1, dbExpTblColonA, dbExpTblColonB,
            dbExpCol0, dbExpCol1, dbExpColColonA, dbExpColColonB,
        )

        // 5. Remote File Explorer (SMB) duplicate shares & files
        val dupShare = RemoteShareEntry("public", "Disk", "Shared files")
        val dupFile = RemoteFileEntry("readme.txt", isDirectory = false, sizeBytes = 42L)
        val share0 = ExplorerVirtualizationKeys.remoteShareKey(0, dupShare)
        val share1 = ExplorerVirtualizationKeys.remoteShareKey(1, dupShare)
        val file0 = ExplorerVirtualizationKeys.remoteFileEntryKey(0, dupFile)
        val file1 = ExplorerVirtualizationKeys.remoteFileEntryKey(1, dupFile)
        assertNotEquals(share0, share1)
        assertNotEquals(file0, file1)
        allKeys += listOf(share0, share1, file0, file1)

        // 6. Radare2 duplicate sections, strings, functions (same offset/name), and disassembly lines
        val dupSec = Radare2SectionEntry(".text", 0x401000L, 4096L, "-r-x")
        val dupStr = Radare2StringEntry(0x402000L, ".rodata", "ascii", "hello")
        val dupFcn = Radare2FunctionEntry("sym.main", 0x401040L, 128L, 3, 4)
        val sec0 = ExplorerVirtualizationKeys.radare2SectionKey(0, dupSec)
        val sec1 = ExplorerVirtualizationKeys.radare2SectionKey(1, dupSec)
        val str0 = ExplorerVirtualizationKeys.radare2StringKey(0, dupStr)
        val str1 = ExplorerVirtualizationKeys.radare2StringKey(1, dupStr)
        val fcn0 = ExplorerVirtualizationKeys.radare2FunctionKey(0, dupFcn)
        val fcn1 = ExplorerVirtualizationKeys.radare2FunctionKey(1, dupFcn)
        val disasm0 = ExplorerVirtualizationKeys.radare2DisassemblyLineKey("0x401040", 0)
        val disasm1 = ExplorerVirtualizationKeys.radare2DisassemblyLineKey("0x401040", 1)
        assertNotEquals(sec0, sec1)
        assertNotEquals(str0, str1)
        assertNotEquals(fcn0, fcn1)
        assertNotEquals(disasm0, disasm1)
        allKeys += listOf(sec0, sec1, str0, str1, fcn0, fcn1, disasm0, disasm1)

        // Global cross-explorer uniqueness check (zero collisions even if mixed in a single LazyColumn)
        assertEquals(
            "All generated virtualization keys must be globally unique across all 6 explorers",
            allKeys.size,
            allKeys.toSet().size,
        )
    }
}

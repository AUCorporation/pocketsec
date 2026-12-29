package com.aucorp.pocketsec.ui.screens.detail

import com.aucorp.pocketsec.core.explorer.DbColumnInfo
import com.aucorp.pocketsec.core.explorer.ExplorerVirtualizationKeys
import com.aucorp.pocketsec.core.explorer.NmapHostResult
import com.aucorp.pocketsec.core.explorer.NmapPortResult
import com.aucorp.pocketsec.core.explorer.PortHandoffTarget
import com.aucorp.pocketsec.core.explorer.Radare2FunctionEntry
import com.aucorp.pocketsec.core.explorer.Radare2SectionEntry
import com.aucorp.pocketsec.core.explorer.Radare2StringEntry
import com.aucorp.pocketsec.core.explorer.RemoteFileEntry
import com.aucorp.pocketsec.core.explorer.RemoteShareEntry
import com.aucorp.pocketsec.core.explorer.SearchSploitEntry
import com.aucorp.pocketsec.core.explorer.SqlmapColumn
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class ExplorerVirtualizationUiTest {

    @Test
    fun tableColumnLayoutIsBoundedAndSafeOnEmptyOrOversizedCells() {
        val empty = computeTableColumnLayout(headers = emptyList(), rows = emptyList())
        assertTrue(empty.columnWidthsDp.isEmpty())

        val layout = computeTableColumnLayout(
            headers = listOf("id", "payload"),
            rows = listOf(
                listOf("1", "x".repeat(500)),
                listOf("2"),
            ),
            minWidthDp = 80f,
            maxWidthDp = 220f,
        )
        assertEquals(2, layout.columnWidthsDp.size)
        assertEquals(80f, layout.columnWidthsDp[0], 0.01f)
        assertEquals(220f, layout.columnWidthsDp[1], 0.01f)
    }

    @Test
    fun searchSploitFilterStateFiltersByQueryAndTypeDeterministically() {
        val entries = listOf(
            SearchSploitEntry("100", "OpenSSH Auth Bypass", "remote", "linux", "2024-01-01", "linux/remote/100.py", null, true, "CVE-2024-0001"),
            SearchSploitEntry("101", "OpenSSH Local PrivEsc", "local", "linux", "2024-02-01", "linux/local/101.c", null, false, ""),
            SearchSploitEntry("102", "Apache RCE", "remote", "unix", "2023-05-01", "unix/remote/102.rb", null, true, ""),
        )

        val remoteSsh = VisualExplorerUiPolicy.filterSearchSploitEntries(
            entries = entries,
            query = "openssh",
            selectedType = "remote",
        )
        assertEquals(listOf("100"), remoteSsh.map { it.id })

        val byCve = VisualExplorerUiPolicy.filterSearchSploitEntries(
            entries = entries,
            query = "CVE-2024-0001",
            selectedType = null,
        )
        assertEquals(listOf("100"), byCve.map { it.id })
    }

    @Test
    fun virtualizationKeysRemainUniqueAcrossDuplicateEntries() {
        val dupSs = SearchSploitEntry("42", "Dup", "remote", "linux", "", "p/42.py", null)
        assertNotEquals(
            ExplorerVirtualizationKeys.searchSploitCardKey(0, dupSs),
            ExplorerVirtualizationKeys.searchSploitCardKey(1, dupSs),
        )

        val host = NmapHostResult("10.0.0.1", null, "up", emptyList())
        val port = NmapPortResult(80, "tcp", "open", "http", "", "")
        assertNotEquals(
            ExplorerVirtualizationKeys.nmapHostKey(0, host),
            ExplorerVirtualizationKeys.nmapHostKey(1, host),
        )
        assertNotEquals(
            ExplorerVirtualizationKeys.nmapPortKey(0, 0, port),
            ExplorerVirtualizationKeys.nmapPortKey(0, 1, port),
        )

        val sqlCol = SqlmapColumn("id", "int")
        assertNotEquals(
            ExplorerVirtualizationKeys.sqlmapColumnKey(0, "a:b", "t", sqlCol),
            ExplorerVirtualizationKeys.sqlmapColumnKey(1, "a:b", "t", sqlCol),
        )

        val dbCol = DbColumnInfo("id", "int")
        assertNotEquals(
            ExplorerVirtualizationKeys.dbExplorerColumnKey(0, "db", "tbl", dbCol),
            ExplorerVirtualizationKeys.dbExplorerColumnKey(1, "db", "tbl", dbCol),
        )

        val share = RemoteShareEntry("public", "Disk")
        assertNotEquals(
            ExplorerVirtualizationKeys.remoteShareKey(0, share),
            ExplorerVirtualizationKeys.remoteShareKey(1, share),
        )

        val file = RemoteFileEntry("flag.txt", false, 10L)
        assertNotEquals(
            ExplorerVirtualizationKeys.remoteFileEntryKey(0, file),
            ExplorerVirtualizationKeys.remoteFileEntryKey(1, file),
        )

        val sec = Radare2SectionEntry(".text", 0x1000L, 64L, "r-x")
        val str = Radare2StringEntry(0x2000L, ".rodata", "ascii", "hi")
        val fn = Radare2FunctionEntry("sym.main", 0x1000L, 32L, 1, 1)
        assertNotEquals(
            ExplorerVirtualizationKeys.radare2SectionKey(0, sec),
            ExplorerVirtualizationKeys.radare2SectionKey(1, sec),
        )
        assertNotEquals(
            ExplorerVirtualizationKeys.radare2StringKey(0, str),
            ExplorerVirtualizationKeys.radare2StringKey(1, str),
        )
        assertNotEquals(
            ExplorerVirtualizationKeys.radare2FunctionKey(0, fn),
            ExplorerVirtualizationKeys.radare2FunctionKey(1, fn),
        )
        assertNotEquals(
            ExplorerVirtualizationKeys.radare2DisassemblyLineKey("0x1000", 0),
            ExplorerVirtualizationKeys.radare2DisassemblyLineKey("0x1000", 1),
        )
    }

    @Test
    fun installSaveLogAndHandoffPoliciesPreserved() {
        assertFalse(VisualExplorerUiPolicy.canTriggerFileExplorerAction(isRunning = false, isInstalled = false))
        assertTrue(VisualExplorerUiPolicy.canSaveLog(OutputViewMode.EXPLORER, rawLinesCount = 1))
        assertTrue(VisualExplorerUiPolicy.canSaveLog(OutputViewMode.RAW_OUTPUT, rawLinesCount = 1))

        val target = PortHandoffTarget("ssh", "SSH", mapOf("target" to "10.0.0.1", "port" to "22"))
        assertTrue(
            VisualExplorerUiPolicy.resolveHandoffTarget(target, setOf("ssh")) is HandoffResolution.OpenTool
        )
        assertTrue(
            VisualExplorerUiPolicy.resolveHandoffTarget(target, emptySet()) is HandoffResolution.NotInstalled
        )
    }
}

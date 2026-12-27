package com.aucorp.pocketsec.core.explorer

import com.aucorp.pocketsec.core.execution.LogLine
import com.aucorp.pocketsec.core.execution.StreamType
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SearchSploitExplorerTest {

    @Test
    fun parsesRealPocketSecSearchSploitOutputWithAndWithoutWww(): Unit {
        val outputWithWww = """
            Found 2 matching exploit(s) (showing 2):

            [EDB-50592] Apache Log4j 2 - Remote Code Execution, JNDI (Log4Shell)
              Platform: java | Type: webapps | Verified: True
              Codes: CVE-2021-44228;OSVDB-1
              Path: exploits/java/webapps/50592.txt
              URL: https://www.exploit-db.com/exploits/50592
            [EDB-99999] OpenSSH 7.7 - Denial of Service (DoS)
              Platform: linux | Type: dos | Verified: False
              Path: exploits/linux/dos/99999.c
              URL: https://www.exploit-db.com/exploits/99999
        """.trimIndent()

        val parsed = SearchSploitExplorerParser.parseText(outputWithWww)
        assertEquals(2, parsed.totalReported)
        assertFalse(parsed.truncated)
        assertEquals(2, parsed.entries.size)

        val first = parsed.entries[0]
        assertEquals("50592", first.id)
        assertEquals("Apache Log4j 2 - Remote Code Execution, JNDI (Log4Shell)", first.title)
        assertEquals("webapps", first.type)
        assertEquals("java", first.platform)
        assertEquals("", first.datePublished)
        assertEquals("exploits/java/webapps/50592.txt", first.relativePath)
        assertEquals("https://www.exploit-db.com/exploits/50592", first.exploitDbUrl)
        assertTrue(first.verified)
        assertEquals("CVE-2021-44228;OSVDB-1", first.codes)

        val second = parsed.entries[1]
        assertEquals("99999", second.id)
        assertEquals("dos", second.type)
        assertEquals("linux", second.platform)
        assertFalse(second.verified)
        assertEquals("https://www.exploit-db.com/exploits/99999", second.exploitDbUrl)

        // Without --www: valid numeric ID still produces safe canonical exploit-db URL.
        val outputWithoutWww = """
            Found 1 matching exploit(s) (showing 1):

            [EDB-45233] OpenSSH 7.7 - Username Enumeration
              Platform: linux | Type: remote | Verified: True
              Path: exploits/linux/remote/45233.py
        """.trimIndent()

        val parsedNoWww = SearchSploitExplorerParser.parseText(outputWithoutWww)
        assertEquals(1, parsedNoWww.entries.size)
        assertEquals("https://www.exploit-db.com/exploits/45233", parsedNoWww.entries[0].exploitDbUrl)
    }

    @Test
    fun generatesExploitDbUrlStrictlyForDigitOnlyIds(): Unit {
        val output = """
            Found 3 matching exploit(s) (showing 3):

            [EDB-12345] Valid Numeric Entry
              Platform: linux | Type: remote | Verified: True
              Path: exploits/linux/remote/12345.py
            [EDB-12345abc] Non-Numeric Entry
              Platform: linux | Type: remote | Verified: False
              URL: https://evil.example/exploit
            [EDB-../evil] Path Traversal ID
              Platform: - | Type: - | Verified: False
        """.trimIndent()

        val result = SearchSploitExplorerParser.parseText(output)
        assertEquals(3, result.entries.size)
        assertEquals("https://www.exploit-db.com/exploits/12345", result.entries[0].exploitDbUrl)
        assertNull(result.entries[1].exploitDbUrl)
        assertNull(result.entries[2].exploitDbUrl)
        assertEquals("", result.entries[2].platform)
        assertEquals("", result.entries[2].type)
    }

    @Test
    fun enforcesMaxEntriesOomCapAndTruncatedFlag(): Unit {
        val lines = ArrayList<String>(SearchSploitExplorerParser.MAX_ENTRIES * 3 + 4)
        val total = SearchSploitExplorerParser.MAX_ENTRIES + 25
        lines.add("Found $total matching exploit(s) (showing $total):")
        lines.add("")
        for (i in 1..total) {
            lines.add("[EDB-$i] Sample Exploit $i")
            lines.add("  Platform: linux | Type: remote | Verified: True")
            lines.add("  Path: exploits/linux/remote/$i.py")
        }

        val result = SearchSploitExplorerParser.parse(lines)
        assertEquals(SearchSploitExplorerParser.MAX_ENTRIES, result.entries.size)
        assertEquals(total, result.totalReported)
        assertTrue(result.truncated)

        // Omitted footer from --limit also sets truncated = true.
        val limited = SearchSploitExplorerParser.parseText(
            """
            Found 10 matching exploit(s) (showing 1):

            [EDB-45233] OpenSSH 7.7 - Username Enumeration
              Platform: linux | Type: remote | Verified: True
              Path: exploits/linux/remote/45233.py

            ... 9 more result(s) omitted (increase --limit or refine filters).
            """.trimIndent()
        )
        assertEquals(1, limited.entries.size)
        assertEquals(10, limited.totalReported)
        assertTrue(limited.truncated)
    }

    @Test
    fun handlesEmptyNoMatchesMalformedAndLogLinesSafely(): Unit {
        val empty = SearchSploitExplorerParser.parseText("")
        assertTrue(empty.entries.isEmpty())
        assertNull(empty.totalReported)
        assertFalse(empty.truncated)

        val noMatch = SearchSploitExplorerParser.parseText("No matching exploits found.")
        assertTrue(noMatch.entries.isEmpty())
        assertEquals(0, noMatch.totalReported)
        assertFalse(noMatch.truncated)

        val malformed = SearchSploitExplorerParser.parseText("Error: Exploit-DB CSV index not found\nrandom garbage")
        assertTrue(malformed.entries.isEmpty())
        assertFalse(malformed.truncated)

        val logLines = listOf(
            LogLine(1L, StreamType.SYSTEM, "[PocketSec] Starting..."),
            LogLine(2L, StreamType.STDOUT, "Found 1 matching exploit(s) (showing 1):"),
            LogLine(3L, StreamType.STDOUT, "[EDB-49001] Windows Print Spooler"),
            LogLine(4L, StreamType.STDOUT, "  Platform: windows | Type: local | Verified: True"),
            LogLine(5L, StreamType.STDOUT, "  Path: exploits/windows/local/49001.rb"),
            LogLine(6L, StreamType.STDERR, "[EDB-99999] Should Ignore Stderr"),
        )
        val parsedLogs = SearchSploitExplorerParser.parseLogLines(logLines)
        assertEquals(1, parsedLogs.entries.size)
        assertEquals("49001", parsedLogs.entries[0].id)
    }
}

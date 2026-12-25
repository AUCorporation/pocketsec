package com.aucorp.pocketsec.data.packages

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

class SearchSploitRunnerTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    private fun setupFixtures(): Pair<File, File> {
        val scriptFile = tempFolder.newFile("pocketsec-searchsploit").apply {
            writeText(SearchSploitRunnerScript.SCRIPT_CONTENT, Charsets.UTF_8)
            setExecutable(true, false)
        }
        val csvFile = tempFolder.newFile("files_exploits.csv").apply {
            writeText(
                """
                id,file,description,date_published,author,type,platform,port,date_added,date_updated,verified,codes,tags,aliases,screenshot_url,application_url,source_url
                50592,exploits/java/webapps/50592.txt,"Apache Log4j 2 - Remote Code Execution, JNDI (Log4Shell)",2021-12-10,tester,webapps,java,8080,2021-12-10,2021-12-10,1,"CVE-2021-44228;OSVDB-1",log4shell,rce,,,
                45233,exploits/linux/remote/45233.py,"OpenSSH 7.7 - Username Enumeration",2018-08-20,tester,remote,linux,22,2018-08-20,2018-08-20,1,"CVE-2018-15473",ssh-enum,,,,
                99999,exploits/linux/dos/99999.c,"OpenSSH 7.7 - Denial of Service (DoS)",2018-09-01,tester,dos,linux,22,2018-09-01,2018-09-01,0,"",openssh-dos,,,,
                49001,exploits/windows/local/49001.rb,"Windows Print Spooler - Privilege Escalation",2021-07-01,tester,local,windows,,2021-07-01,2021-07-01,1,"CVE-2021-34527;CVE-2021-1675",printnightmare,spooler,,,
                """.trimIndent() + "\n",
                Charsets.UTF_8,
            )
        }
        return scriptFile to csvFile
    }

    private fun runRunner(scriptFile: File, vararg args: String): Pair<Int, String> {
        val pythonBin = if (File("/usr/bin/python3").canExecute()) "/usr/bin/python3" else "python3"
        val process = ProcessBuilder(listOf(pythonBin, scriptFile.absolutePath) + args)
            .redirectErrorStream(true)
            .start()
        val output = process.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
        val exitCode = process.waitFor()
        return exitCode to output
    }

    @Test
    fun queriesExploitDbCsvAcrossAllFlagsAndFiltersCleanly() {
        val (scriptFile, csvFile) = setupFixtures()
        val csvArg = csvFile.absolutePath

        // 1. Multi-word AND --query + --exclude + --www
        val (code1, out1) = runRunner(
            scriptFile,
            "--csv", csvArg,
            "--query", "openssh 7",
            "--exclude", "dos",
            "--www",
        )
        assertEquals(0, code1)
        assertTrue(out1.contains("[EDB-45233] OpenSSH 7.7 - Username Enumeration"))
        assertTrue(out1.contains("Verified: True"))
        assertTrue(out1.contains("URL: https://www.exploit-db.com/exploits/45233"))
        assertFalse("Excluded DoS entry must not appear", out1.contains("[EDB-99999]"))
        assertFalse("Output must contain zero ANSI escape codes", out1.contains('\u001b'))

        // 2. --title-only matches description only (tag 'printnightmare' is NOT in description)
        val (code2Full, out2Full) = runRunner(scriptFile, "--csv", csvArg, "--query", "printnightmare")
        assertEquals(0, code2Full)
        assertTrue(out2Full.contains("[EDB-49001]"))

        val (code2Title, out2Title) = runRunner(
            scriptFile,
            "--csv", csvArg,
            "--query", "printnightmare",
            "--title-only",
        )
        assertEquals(0, code2Title)
        assertTrue(out2Title.contains("No matching exploits found."))

        // 3. --cve matches case-insensitively inside semicolon-delimited codes column (RFC-4180 quoted commas)
        val (code3, out3) = runRunner(scriptFile, "--csv", csvArg, "--cve", "cve-2021-44228", "--www")
        assertEquals(0, code3)
        assertTrue(out3.contains("[EDB-50592] Apache Log4j 2 - Remote Code Execution, JNDI (Log4Shell)"))
        assertTrue(out3.contains("https://www.exploit-db.com/exploits/50592"))

        // 4. --edb-id exact match
        val (code4, out4) = runRunner(scriptFile, "--csv", csvArg, "--edb-id", "49001")
        assertEquals(0, code4)
        assertTrue(out4.contains("[EDB-49001]"))
        assertFalse(out4.contains("[EDB-50592]"))

        // 5. --platform and --type filters
        val (code5, out5) = runRunner(
            scriptFile,
            "--csv", csvArg,
            "--query", "openssh",
            "--platform", "linux",
            "--type", "dos",
        )
        assertEquals(0, code5)
        assertTrue(out5.contains("[EDB-99999]"))
        assertTrue(out5.contains("Verified: False"))
        assertFalse(out5.contains("[EDB-45233]"))

        // 6. --limit caps displayed rows and reports omitted count
        val (code6, out6) = runRunner(scriptFile, "--csv", csvArg, "--query", "openssh", "--limit", "1")
        assertEquals(0, code6)
        assertTrue(out6.contains("Found 2 matching exploit(s) (showing 1):"))
        assertTrue(out6.contains("1 more result(s) omitted"))

        // 7. Zero matches exits cleanly with code 0
        val (code7, out7) = runRunner(scriptFile, "--csv", csvArg, "--query", "nonexistent_term_xyz")
        assertEquals(0, code7)
        assertTrue(out7.contains("No matching exploits found."))

        // 8. Missing CSV file exits with code 1
        val missingCsv = File(tempFolder.root, "missing.csv")
        val (code8, out8) = runRunner(scriptFile, "--csv", missingCsv.absolutePath, "--query", "openssh")
        assertEquals(1, code8)
        assertTrue(out8.contains("not found"))
    }
}

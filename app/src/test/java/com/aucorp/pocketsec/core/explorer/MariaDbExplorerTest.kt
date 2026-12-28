package com.aucorp.pocketsec.core.explorer

import com.aucorp.pocketsec.core.ExecutionMode
import com.aucorp.pocketsec.data.AssetReader
import com.aucorp.pocketsec.data.CatalogRepository
import com.aucorp.pocketsec.domain.InteractiveExecutionPolicy
import com.aucorp.pocketsec.domain.SafeCommandBuilder
import com.aucorp.pocketsec.domain.model.InputFormat
import com.aucorp.pocketsec.domain.model.ParameterType
import com.aucorp.pocketsec.domain.model.ToolExecutionMode
import com.aucorp.pocketsec.domain.model.ToolManifest
import com.aucorp.pocketsec.domain.model.ToolParameter
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermission

class MariaDbExplorerTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    private lateinit var mariadbManifest: ToolManifest

    @Before
    fun setUp() {
        val assetsDir = resolveAssetsDir()
        val repo = CatalogRepository(
            assetReader = object : AssetReader {
                override fun readText(assetPath: String): String {
                    return File(assetsDir, assetPath).readText(Charsets.UTF_8)
                }
            }
        )
        val loaded = repo.loadManifest("mariadb")
        val hasQueryParam = loaded.parameters.any { it.id == "query" }
        val params = if (hasQueryParam) {
            loaded.parameters
        } else {
            loaded.parameters + ToolParameter(
                id = "query",
                label = "SQL Query (-e)",
                flag = "-e",
                type = ParameterType.TEXT,
                inputFormat = InputFormat.GENERIC,
            )
        }
        mariadbManifest = loaded.copy(
            executionMode = ToolExecutionMode.HYBRID,
            parameters = params,
        )
    }

    @Test
    fun batchParserUnescapesTsvCellsPreservesNullAndEnforcesCaps(): Unit {
        // Databases & tables parsing filters invalid identifiers and strips headers.
        val dbs = MariaDbBatchParser.parseDatabases(
            listOf("Database", "information_schema", "app_db", "--evil", "bad db", "ctf_flags")
        )
        assertEquals(listOf("information_schema", "app_db", "ctf_flags"), dbs)

        val tables = MariaDbBatchParser.parseTables(
            listOf("Tables_in_app_db", "users", "audit_logs", "-bad", "drop;table")
        )
        assertEquals(listOf("users", "audit_logs"), tables)

        // Columns parsing extracts name, type, nullable, and key.
        val cols = MariaDbBatchParser.parseColumns(
            listOf(
                "Field\tType\tNull\tKey\tDefault\tExtra",
                "id\tint(11)\tNO\tPRI\tNULL\tauto_increment",
                "bio\ttext\tYES\t\tNULL\t",
            )
        )
        assertEquals(
            listOf(
                DbColumnInfo(name = "id", type = "int(11)", nullable = false, key = "PRI"),
                DbColumnInfo(name = "bio", type = "text", nullable = true, key = ""),
            ),
            cols,
        )

        // TSV escaping (\t, \n, \r, \\, NULL) must not misalign columns.
        val escapedLines = listOf(
            "id\tnote\tsecret",
            "1\tline1\\nline2\\tindented\\r\\\\end\tNULL",
        )
        val preview = MariaDbBatchParser.parsePreview(escapedLines, database = "app_db", table = "users")
        assertFalse(preview.truncated)
        assertEquals(listOf("id", "note", "secret"), preview.headers)
        assertEquals(1, preview.rows.size)
        assertEquals(listOf("1", "line1\nline2\tindented\r\\end", "NULL"), preview.rows[0])

        // Enforce 50x50x256 caps and truncated = true.
        val wideHeader = (1..65).joinToString("\t") { if (it == 1) "H".repeat(300) else "col_$it" }
        val wideLines = ArrayList<String>(70)
        wideLines.add(wideHeader)
        for (r in 1..60) {
            wideLines.add((1..65).joinToString("\t") { c -> if (c == 2) "V".repeat(400) else "r${r}_c${c}" })
        }
        val capped = MariaDbBatchParser.parsePreview(wideLines, database = "app_db", table = "wide")
        assertTrue(capped.truncated)
        assertEquals(DbExplorerCaps.MAX_COLUMNS, capped.headers.size)
        assertEquals(DbExplorerCaps.MAX_ROWS, capped.rows.size)
        assertEquals(DbExplorerCaps.MAX_COLUMNS, capped.rows[0].size)
        assertTrue(capped.headers.all { it.length <= DbExplorerCaps.MAX_CELL_CHARS })
        assertTrue(capped.rows.all { row -> row.all { it.length <= DbExplorerCaps.MAX_CELL_CHARS } })
        assertEquals("app_db:wide", DbExplorerCaps.tableKey("app_db", "wide"))
    }

    @Test
    fun identifierValidatorAndActionBuilderRejectInjectionAndPlaceDefaultsExtraFileFirst(): Unit {
        for (bad in listOf("", "-u", "--init", "db;DROP", "bad`tick", "has space", "a\nb", "a".repeat(129))) {
            assertFalse("Expected '$bad' to be rejected", MariaDbIdentifierValidator.isValidIdentifier(bad))
            assertThrows(IllegalArgumentException::class.java) {
                MariaDbIdentifierValidator.quoteIdentifier(bad)
            }
        }
        assertEquals("`app_db`", MariaDbIdentifierValidator.quoteIdentifier("app_db"))

        val rootfs = tempFolder.newFolder("rootfs-mariadb")
        val rawSecret = "p@ss\"word\\123!"
        val sidecar = MariaDbCredentialSidecar.create(rootfs, rawSecret)
        try {
            assertTrue(sidecar.hostFile.isFile)
            assertTrue(sidecar.guestFilePath.startsWith("/tmp/pocketsec-my-"))
            assertTrue(sidecar.guestFilePath.endsWith(".cnf"))

            val perms = Files.getPosixFilePermissions(sidecar.hostFile.toPath())
            assertEquals(setOf(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE), perms)
            assertEquals(
                "[client]\npassword=\"p@ss\\\"word\\\\123!\"\n",
                sidecar.hostFile.readText(Charsets.UTF_8),
            )

            val baseValues = mapOf<String, Any?>(
                "host" to "10.10.10.10",
                "port" to "3306",
                "user" to "root",
                "database" to "ignored_db",
                "query" to "SELECT 1",
                "skip_ssl" to true,
            )

            val argv = MariaDbActionBuilder.buildCommand(
                manifest = mariadbManifest,
                baseValues = baseValues,
                executionMode = ExecutionMode.PROOT,
                step = MariaDbExplorerStep.PREVIEW_TABLE,
                database = "app_db",
                table = "users",
                credentialSidecar = sidecar,
            )

            // --defaults-extra-file MUST be index 1 immediately after "mariadb".
            assertEquals("mariadb", argv[0])
            assertEquals("--defaults-extra-file=${sidecar.guestFilePath}", argv[1])
            assertFalse("Password must never appear in argv", argv.any { it.contains(rawSecret) })
            assertFalse("-D" in argv)
            assertEquals(listOf("--batch", "-e", "SELECT * FROM `app_db`.`users` LIMIT 50;"), argv.takeLast(3))

            // Preview command redacts sidecar path and never leaks password.
            val display = MariaDbActionBuilder.buildDisplayCommand(
                manifest = mariadbManifest,
                baseValues = baseValues,
                executionMode = ExecutionMode.PROOT,
                step = MariaDbExplorerStep.LIST_DATABASES,
                hasPassword = true,
            )
            assertTrue(display.startsWith("mariadb ${MariaDbCredentialSidecar.REDACTED_DEFAULTS_FLAG} "))
            assertFalse(display.contains(rawSecret))
            assertFalse(display.contains(sidecar.guestFilePath))
        } finally {
            sidecar.cleanup()
        }
        assertFalse("Sidecar file must be deleted on cleanup()", sidecar.hostFile.exists())

        // Reject control characters / newlines in password without echoing secret in exception message.
        val ex = assertThrows(IllegalArgumentException::class.java) {
            MariaDbCredentialSidecar.create(rootfs, "secret\n[mysqld]\ninit=pwn")
        }
        assertFalse(ex.message!!.contains("secret"))
        assertFalse(ex.message!!.contains("pwn"))
    }

    @Test
    fun hybridPolicySuppressesMariaDbOneShotQueryInInteractiveMode(): Unit {
        val values = linkedMapOf<String, Any?>(
            "host" to "10.10.10.10",
            "port" to "3306",
            "user" to "root",
            "query" to "SHOW DATABASES;",
        )

        val interactiveDecision = InteractiveExecutionPolicy.evaluate(
            manifest = mariadbManifest,
            formValues = values,
            interactiveToggleEnabled = true,
        )
        assertTrue(interactiveDecision.useInteractivePty)
        assertTrue(interactiveDecision.canEnableInteractiveMode)
        assertEquals(setOf("query"), interactiveDecision.suppressedParameterIds)
        assertEquals(InteractiveExecutionPolicy.MARIADB_QUERY_CARD_SUPPRESSION_NOTE, interactiveDecision.suppressionNote)
        assertEquals(
            InteractiveExecutionPolicy.MARIADB_QUERY_SUPPRESSION_NOTE,
            interactiveDecision.suppressedParameterNotes["query"],
        )

        val interactiveArgv = SafeCommandBuilder.buildForInteractiveMode(
            manifest = mariadbManifest,
            values = values,
            executionMode = ExecutionMode.PROOT,
            interactiveToggleEnabled = true,
        )
        assertFalse("-e" in interactiveArgv)
        assertEquals(listOf("mariadb", "-h", "10.10.10.10", "-P", "3306", "-u", "root"), interactiveArgv)

        // Standard mode retains -e query.
        val standardArgv = SafeCommandBuilder.buildForInteractiveMode(
            manifest = mariadbManifest,
            values = values,
            executionMode = ExecutionMode.PROOT,
            interactiveToggleEnabled = false,
        )
        assertEquals(
            listOf("mariadb", "-h", "10.10.10.10", "-P", "3306", "-u", "root", "-e", "SHOW DATABASES;"),
            standardArgv,
        )
    }

    private companion object {
        fun resolveAssetsDir(): File {
            val candidates = listOf(
                File("src/main/assets"),
                File("app/src/main/assets"),
            )
            return candidates.firstOrNull { it.isDirectory }
                ?: error("Unable to locate app/src/main/assets from ${File(".").absolutePath}")
        }
    }
}

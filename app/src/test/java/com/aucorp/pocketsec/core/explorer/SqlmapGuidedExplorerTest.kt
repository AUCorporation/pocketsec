package com.aucorp.pocketsec.core.explorer

import com.aucorp.pocketsec.core.ExecutionMode
import com.aucorp.pocketsec.data.AssetReader
import com.aucorp.pocketsec.data.CatalogRepository
import com.aucorp.pocketsec.domain.CommandBuildException
import com.aucorp.pocketsec.domain.model.ToolManifest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File

class SqlmapGuidedExplorerTest {

    private lateinit var sqlmapManifest: ToolManifest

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
        sqlmapManifest = repo.loadManifest("sqlmap")
    }

    @Test
    fun parsesDbsTablesColumnsAndBoundedDumpFromRealisticSqlmapOutput(): Unit {
        val dbsOut = """
            [12:00:01] [INFO] fetching database names
            available databases [4]:
            [*] information_schema
            [*] dvwa
            [*] --os-shell
            [*] app_db${'$'}1
        """.trimIndent()
        val parsedDbs = SqlmapGuidedExplorerParser.parseText(dbsOut)
        assertEquals(listOf("information_schema", "dvwa", "app_db\$1"), parsedDbs.databases)
        assertFalse("Leading-dash DB name must be filtered out", "--os-shell" in parsedDbs.databases)

        val tablesOut = """
            Database: dvwa
            [3 tables]
            +-----------+
            | guestbook |
            | users     |
            | -bad_tbl  |
            +-----------+
        """.trimIndent()
        val parsedTables = SqlmapGuidedExplorerParser.parseText(tablesOut)
        assertEquals(listOf("guestbook", "users"), parsedTables.tablesByDb["dvwa"])

        val columnsOut = """
            Database: dvwa
            Table: users
            [3 columns]
            +----------+-------------+
            | Column   | Type        |
            +----------+-------------+
            | user_id  | int(6)      |
            | user     | varchar(15) |
            | password | varchar(32) |
            +----------+-------------+
        """.trimIndent()
        val parsedColumns = SqlmapGuidedExplorerParser.parseText(columnsOut)
        assertEquals(
            listOf(
                SqlmapColumn("user_id", "int(6)"),
                SqlmapColumn("user", "varchar(15)"),
                SqlmapColumn("password", "varchar(32)"),
            ),
            parsedColumns.columnsByTable["users"],
        )
        assertNull(parsedColumns.dumpTable)

        // Dump output with >20 rows enforces MAX_DUMP_ROWS = 20 and marks truncated = true.
        val dumpLines = ArrayList<String>()
        dumpLines.add("Database: dvwa")
        dumpLines.add("Table: users")
        dumpLines.add("[25 entries]")
        dumpLines.add("+---------+--------+")
        dumpLines.add("| user_id | user   |")
        dumpLines.add("+---------+--------+")
        for (i in 1..25) {
            dumpLines.add("| $i | user_$i |")
        }
        dumpLines.add("+---------+--------+")

        val parsedDump = SqlmapGuidedExplorerParser.parse(dumpLines)
        val dump = parsedDump.dumpTable
        assertNotNull(dump)
        assertEquals("dvwa", dump!!.database)
        assertEquals("users", dump.table)
        assertEquals(listOf("user_id", "user"), dump.headers)
        assertEquals(20, dump.rows.size)
        assertEquals(listOf("1", "user_1"), dump.rows.first())
        assertEquals(listOf("20", "user_20"), dump.rows.last())
        assertTrue(dump.truncated)
    }

    @Test
    fun validatorAndActionBuilderRejectAllMalformedAndFlagInjectionIdentifiers(): Unit {
        val validIds = listOf("dvwa", "users_v2", "public.accounts", "v\$session", "app-db_01", "a".repeat(128))
        for (id in validIds) {
            assertTrue("Expected '$id' to be valid", SqlmapGuidedValidator.isValidIdentifier(id))
        }

        val invalidIds = listOf(
            "",
            "-o",
            "--os-shell",
            "db name",
            "db;id",
            "db'OR'1'='1",
            "db\"name",
            "db\nname",
            "db\rname",
            "db\u0000name",
            "a".repeat(129),
        )
        for (bad in invalidIds) {
            assertFalse("Expected '$bad' to be rejected", SqlmapGuidedValidator.isValidIdentifier(bad))
            assertThrows(IllegalArgumentException::class.java) {
                SqlmapGuidedActionBuilder.buildCommand(
                    manifest = sqlmapManifest,
                    baseValues = mapOf("url" to "http://10.10.10.10/item.php?id=1"),
                    executionMode = ExecutionMode.PROOT,
                    step = SqlmapGuidedStep.LIST_TABLES,
                    database = bad,
                )
            }
            assertThrows(IllegalArgumentException::class.java) {
                SqlmapGuidedActionBuilder.buildCommand(
                    manifest = sqlmapManifest,
                    baseValues = mapOf("url" to "http://10.10.10.10/item.php?id=1"),
                    executionMode = ExecutionMode.PROOT,
                    step = SqlmapGuidedStep.DUMP_PREVIEW,
                    database = "dvwa",
                    table = bad,
                )
            }
        }
    }

    @Test
    fun actionBuilderStripsConflictingFlagsPreservesBaseSettingsForcesBatchAndBoundsDump(): Unit {
        val baseValues = mapOf<String, Any?>(
            "url" to "http://10.10.10.10/item.php?id=1&cat=2",
            "dbs" to true,
            "tables" to true,
            "current_db" to true,
            "dump_all" to true,
            "level" to "3",
            "risk" to "2",
            "random_agent" to true,
            "timeout" to "45",
        )

        val dbsArgv = SqlmapGuidedActionBuilder.buildCommand(
            manifest = sqlmapManifest,
            baseValues = baseValues,
            executionMode = ExecutionMode.PROOT,
            step = SqlmapGuidedStep.LIST_DATABASES,
        )
        assertEquals(
            listOf(
                "sqlmap",
                "-u", "http://10.10.10.10/item.php?id=1&cat=2",
                "--batch",
                "--level", "3",
                "--risk", "2",
                "--random-agent",
                "--timeout", "45",
                "--dbs",
            ),
            dbsArgv,
        )
        assertFalse("--dump-all" in dbsArgv)
        assertFalse("--current-db" in dbsArgv)
        assertFalse("--tables" in dbsArgv)

        val tablesArgv = SqlmapGuidedActionBuilder.buildCommand(
            manifest = sqlmapManifest,
            baseValues = baseValues,
            executionMode = ExecutionMode.PROOT,
            step = SqlmapGuidedStep.LIST_TABLES,
            database = "dvwa",
        )
        assertEquals(listOf("-D", "dvwa", "--tables"), tablesArgv.takeLast(3))
        assertTrue("--batch" in tablesArgv)
        assertFalse("--dbs" in tablesArgv)

        val columnsArgv = SqlmapGuidedActionBuilder.buildCommand(
            manifest = sqlmapManifest,
            baseValues = baseValues,
            executionMode = ExecutionMode.PROOT,
            step = SqlmapGuidedStep.LIST_COLUMNS,
            database = "dvwa",
            table = "users",
        )
        assertEquals(listOf("-D", "dvwa", "-T", "users", "--columns"), columnsArgv.takeLast(5))

        val dumpArgv = SqlmapGuidedActionBuilder.buildCommand(
            manifest = sqlmapManifest,
            baseValues = baseValues,
            executionMode = ExecutionMode.PROOT,
            step = SqlmapGuidedStep.DUMP_PREVIEW,
            database = "dvwa",
            table = "users",
        )
        assertEquals(
            listOf("-D", "dvwa", "-T", "users", "--dump", "--start", "1", "--stop", "20"),
            dumpArgv.takeLast(9),
        )

        // Base URL injection is still strictly rejected via SafeCommandBuilder.
        assertThrows(CommandBuildException.InvalidInputException::class.java) {
            SqlmapGuidedActionBuilder.buildCommand(
                manifest = sqlmapManifest,
                baseValues = mapOf("url" to "http://10.10.10.10/item.php?id=1;id"),
                executionMode = ExecutionMode.PROOT,
                step = SqlmapGuidedStep.LIST_DATABASES,
            )
        }
    }

    @Test
    fun parserHandlesNonInjectableOrEmptyOutputSafely(): Unit {
        val empty = SqlmapGuidedExplorerParser.parseText("")
        assertTrue(empty.databases.isEmpty())
        assertTrue(empty.tablesByDb.isEmpty())
        assertTrue(empty.columnsByTable.isEmpty())
        assertNull(empty.dumpTable)

        val nonInjectable = SqlmapGuidedExplorerParser.parseText(
            "[12:00:00] [CRITICAL] all tested parameters do not appear to be injectable."
        )
        assertTrue(nonInjectable.databases.isEmpty())
        assertNull(nonInjectable.dumpTable)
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

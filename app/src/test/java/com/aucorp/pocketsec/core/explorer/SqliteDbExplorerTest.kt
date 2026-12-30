package com.aucorp.pocketsec.core.explorer

import com.aucorp.pocketsec.core.execution.LogLine
import com.aucorp.pocketsec.core.execution.ModuleNotInstalledException
import com.aucorp.pocketsec.core.execution.StreamType
import com.aucorp.pocketsec.domain.ModuleCategory
import com.aucorp.pocketsec.domain.model.ExplorerMode
import com.aucorp.pocketsec.domain.model.InputFormat
import com.aucorp.pocketsec.domain.model.InstallSource
import com.aucorp.pocketsec.domain.model.LegalDistribution
import com.aucorp.pocketsec.domain.model.ModuleLegal
import com.aucorp.pocketsec.domain.model.ParameterType
import com.aucorp.pocketsec.domain.model.ToolExecutionMode
import com.aucorp.pocketsec.domain.model.ToolManifest
import com.aucorp.pocketsec.domain.model.ToolParameter
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class SqliteDbExplorerTest {

    private val sqliteManifest = ToolManifest(
        id = "sqlite3",
        name = "SQLite3",
        executionMode = ToolExecutionMode.HYBRID,
        explorerMode = ExplorerMode.DB_EXPLORER,
        category = ModuleCategory.FORENSICS,
        binary = "sqlite3",
        installSource = InstallSource.ALPINE_APK,
        packages = listOf("sqlite"),
        estimatedSizeMb = 1.5,
        guidePath = "guides/sqlite3.md",
        legal = ModuleLegal(
            licenseSpdx = "blessing",
            upstreamUrl = "https://www.sqlite.org/",
            licenseUrl = "https://www.sqlite.org/copyright.html",
            distribution = LegalDistribution.RUNTIME_DOWNLOAD,
        ),
        parameters = listOf(
            ToolParameter(
                id = "db_file",
                label = "Database File",
                type = ParameterType.TEXT,
                inputFormat = InputFormat.FILE_PATH,
                position = 1,
                required = true,
            ),
            ToolParameter(
                id = "readonly",
                label = "Read-Only",
                flag = "-readonly",
                type = ParameterType.TOGGLE,
            ),
            ToolParameter(
                id = "sql_query",
                label = "SQL Query",
                type = ParameterType.TEXT,
                position = 2,
            ),
        ),
    )

    @Test
    fun actionBuilderEnforcesReadOnlyJsonModeAndInstalledGuard(): Unit {
        val form = mapOf<String, Any?>(
            "db_file" to "/work/app.db",
            "readonly" to false, // Explorer must ALWAYS enforce -readonly regardless of toggle.
            "sql_query" to "DROP TABLE users;",
        )

        assertEquals(
            listOf("sqlite3", "-readonly", "-json", "/work/app.db", "PRAGMA database_list;"),
            SqliteActionBuilder.buildCommand(sqliteManifest, form, SqliteExplorerStep.LIST_DATABASES),
        )
        assertEquals(
            listOf(
                "sqlite3",
                "-readonly",
                "-json",
                "/work/app.db",
                "SELECT name FROM sqlite_master WHERE type IN ('table','view') AND name NOT LIKE 'sqlite_%' ORDER BY name;",
            ),
            SqliteActionBuilder.buildCommand(sqliteManifest, form, SqliteExplorerStep.LIST_TABLES, database = "main"),
        )
        assertEquals(
            listOf(
                "sqlite3",
                "-readonly",
                "-json",
                "/work/app.db",
                "PRAGMA \"aux\".table_info(\"users\");",
            ),
            SqliteActionBuilder.buildCommand(
                sqliteManifest,
                form,
                SqliteExplorerStep.LIST_COLUMNS,
                database = "aux",
                table = "users",
            ),
        )
        assertEquals(
            listOf(
                "sqlite3",
                "-readonly",
                "-json",
                "/work/app.db",
                "SELECT * FROM \"users\" LIMIT 50;",
            ),
            SqliteActionBuilder.buildCommand(
                sqliteManifest,
                form,
                SqliteExplorerStep.PREVIEW_TABLE,
                database = "main",
                table = "users",
            ),
        )

        assertThrows(ModuleNotInstalledException::class.java) {
            SqliteActionBuilder.buildCommand(
                manifest = sqliteManifest,
                formValues = form,
                step = SqliteExplorerStep.LIST_DATABASES,
                isInstalled = { false },
            )
        }
    }

    @Test
    fun validatorAndActionBuilderRejectInjectionAndPathTraversal(): Unit {
        for (badId in listOf("", "-flag", "users; DROP TABLE x", "a\"b", "a b", "bad\nname", "bad\u0000")) {
            assertFalse("Expected invalid identifier '$badId'", SqliteIdentifierValidator.isValidIdentifier(badId))
            assertThrows(IllegalArgumentException::class.java) {
                SqliteIdentifierValidator.requireValidIdentifier(badId)
            }
        }

        for (badPath in listOf("", "/etc/passwd", "/work/../etc/passwd", "-readonly", "/work/a;id")) {
            assertThrows(IllegalArgumentException::class.java) {
                SqliteActionBuilder.buildCommand(
                    manifest = sqliteManifest,
                    formValues = mapOf("db_file" to badPath),
                    step = SqliteExplorerStep.LIST_DATABASES,
                )
            }
        }
    }

    @Test
    fun jsonParserParsesDatabasesTablesColumnsPreviewAndEnforcesOomCaps(): Unit = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)

        val dbs = SqliteJsonParser.parseDatabasesAsync(
            """[{"seq":0,"name":"main","file":"/work/app.db"},{"seq":1,"name":"bad;drop","file":""}]""",
            dispatcher = dispatcher,
        )
        assertEquals(listOf("main"), dbs)

        val tables = SqliteJsonParser.parseTablesAsync(
            """[{"name":"users"},{"name":"orders"},{"name":"--inject"}]""",
            dispatcher = dispatcher,
        )
        assertEquals(listOf("users", "orders"), tables)

        val cols = SqliteJsonParser.parseColumnsAsync(
            """[{"cid":0,"name":"id","type":"INTEGER","notnull":1,"dflt_value":null,"pk":1},{"cid":1,"name":"email","type":"TEXT","notnull":0,"dflt_value":null,"pk":0}]""",
            dispatcher = dispatcher,
        )
        assertEquals(
            listOf(
                DbColumnInfo("id", "INTEGER", nullable = false, key = "PRI"),
                DbColumnInfo("email", "TEXT", nullable = true, key = ""),
            ),
            cols,
        )

        // Empty stdout -> clean empty preview without crashing.
        val emptyPreview = SqliteJsonParser.parseTablePreviewAsync("", "main", "empty_tbl", dispatcher)
        assertTrue(emptyPreview.headers.isEmpty())
        assertTrue(emptyPreview.rows.isEmpty())
        assertFalse(emptyPreview.truncated)

        // OOM cap: > 50 rows, > 50 columns, > 256 char cell.
        val longCell = "X".repeat(DbExplorerCaps.MAX_CELL_CHARS + 50)
        val manyRowsJson = (0 until DbExplorerCaps.MAX_ROWS + 10).joinToString(prefix = "[", postfix = "]") { r ->
            val fields = (0 until DbExplorerCaps.MAX_COLUMNS + 5).joinToString(",") { c ->
                val v = if (r == 0 && c == 0) longCell else "v_${r}_$c"
                """"col_$c":"$v""""
            }
            "{$fields}"
        }
        val cappedPreview = SqliteJsonParser.parseTablePreviewFromLogLinesAsync(
            lines = listOf(LogLine(1L, StreamType.STDOUT, manyRowsJson)),
            database = "main",
            table = "wide_table",
            dispatcher = dispatcher,
        )
        assertTrue(cappedPreview.truncated)
        assertEquals(DbExplorerCaps.MAX_COLUMNS, cappedPreview.headers.size)
        assertEquals(DbExplorerCaps.MAX_ROWS, cappedPreview.rows.size)
        assertEquals(DbExplorerCaps.MAX_CELL_CHARS, cappedPreview.rows[0][0].length)
        assertTrue(cappedPreview.rows[0][0].endsWith("…"))
    }
}

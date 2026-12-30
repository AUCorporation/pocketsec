package com.aucorp.pocketsec.core.explorer

import com.aucorp.pocketsec.core.ExecutionMode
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
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class PostgresDbExplorerTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    private val psqlManifest = ToolManifest(
        id = "psql",
        name = "PostgreSQL Client",
        executionMode = ToolExecutionMode.HYBRID,
        explorerMode = ExplorerMode.DB_EXPLORER,
        category = ModuleCategory.DATABASE,
        binary = "psql",
        installSource = InstallSource.ALPINE_APK,
        packages = listOf("postgresql-client"),
        estimatedSizeMb = 8.0,
        guidePath = "guides/psql.md",
        legal = ModuleLegal(
            licenseSpdx = "PostgreSQL",
            upstreamUrl = "https://www.postgresql.org/",
            licenseUrl = "https://www.postgresql.org/about/licence/",
            distribution = LegalDistribution.RUNTIME_DOWNLOAD,
        ),
        parameters = listOf(
            ToolParameter("host", "Host", flag = "-h", type = ParameterType.TEXT, inputFormat = InputFormat.IP_OR_HOST, required = true),
            ToolParameter("port", "Port", flag = "-p", type = ParameterType.NUMBER, inputFormat = InputFormat.INTEGER),
            ToolParameter("user", "User", flag = "-U", type = ParameterType.TEXT, inputFormat = InputFormat.GENERIC, required = true),
            ToolParameter("database", "Database", flag = "-d", type = ParameterType.TEXT, inputFormat = InputFormat.GENERIC),
            ToolParameter("command", "Command", flag = "-c", type = ParameterType.TEXT, inputFormat = InputFormat.GENERIC),
        ),
    )

    @Test
    fun pgPassSidecarEscapesFieldsSets0600AndNeverLeaksPasswordInDisplayOrArgv(): Unit {
        val rootfs = tempFolder.newFolder("rootfs-pg")
        val secretPassword = "p@ss:word\\123"
        val sidecar = PgPassFileSidecar.create(
            rootfsDir = rootfs,
            host = "10.10.10.10",
            port = 5432,
            database = null,
            username = "pg:admin",
            password = secretPassword,
        )

        try {
            assertTrue(sidecar.hostFile.isFile)
            assertTrue(sidecar.guestFilePath.startsWith("/tmp/pocketsec-pgpass-"))
            assertEquals(
                "10.10.10.10:5432:*:pg\\:admin:p@ss\\:word\\\\123\n",
                sidecar.hostFile.readText(Charsets.UTF_8),
            )

            val inv = PostgresActionBuilder.buildInvocation(
                manifest = psqlManifest,
                baseValues = mapOf(
                    "host" to "10.10.10.10",
                    "port" to "5432",
                    "user" to "postgres",
                    "command" to "DROP DATABASE prod",
                ),
                executionMode = ExecutionMode.PROOT,
                step = PostgresExplorerStep.PREVIEW_TABLE,
                database = "app_db",
                table = "public.users",
                pgPassSidecar = sidecar,
                hasPassword = true,
            )

            assertEquals(PostgresActionBuilder.READ_ONLY_PGOPTIONS, inv.extraEnvironment["PGOPTIONS"])
            assertEquals(sidecar.guestFilePath, inv.extraEnvironment["PGPASSFILE"])
            assertFalse("Password must never appear in argv", inv.argv.any { secretPassword in it })
            assertFalse("Password must never appear in displayCommand", secretPassword in inv.displayCommand)
            assertTrue(inv.displayCommand.startsWith(PgPassFileSidecar.REDACTED_PGPASS_ENV))
            assertTrue("-w" in inv.argv)
            assertTrue("-X" in inv.argv)
            assertFalse("-t" in inv.argv)
            assertTrue(inv.argv.last().contains("""SELECT * FROM "public"."users" LIMIT 50;"""))
        } finally {
            sidecar.cleanup()
        }
        assertFalse("Sidecar must be deleted by cleanup()", sidecar.hostFile.exists())

        // Reject control chars in password without echoing the secret.
        val ex = assertThrows(IllegalArgumentException::class.java) {
            PgPassFileSidecar.create(
                rootfsDir = rootfs,
                host = "10.10.10.10",
                username = "postgres",
                password = "secret\n*:*:*:*:pwned",
            )
        }
        assertFalse("Exception message must never echo secret password", ex.message.orEmpty().contains("pwned"))
    }

    @Test
    fun actionBuilderEnforcesInstalledGuardAndValidatesQualifiedIdentifiers(): Unit {
        val base = mapOf<String, Any?>("host" to "10.10.10.10", "user" to "postgres")

        // LIST_DATABASES preserves form `-d postgres` when configured, and omits `-d` when blank.
        val listWithFormDb = PostgresActionBuilder.buildInvocation(
            manifest = psqlManifest,
            baseValues = base + ("database" to "postgres"),
            executionMode = ExecutionMode.PROOT,
            step = PostgresExplorerStep.LIST_DATABASES,
        )
        val dIdx = listWithFormDb.argv.indexOf("-d")
        assertTrue("Expected form -d database to be preserved during LIST_DATABASES", dIdx >= 0)
        assertEquals("postgres", listWithFormDb.argv[dIdx + 1])

        val listWithoutFormDb = PostgresActionBuilder.buildInvocation(
            manifest = psqlManifest,
            baseValues = base,
            executionMode = ExecutionMode.PROOT,
            step = PostgresExplorerStep.LIST_DATABASES,
        )
        assertFalse("Expected -d to be omitted when form database is blank", "-d" in listWithoutFormDb.argv)

        val colsInv = PostgresActionBuilder.buildInvocation(
            manifest = psqlManifest,
            baseValues = base,
            executionMode = ExecutionMode.PROOT,
            step = PostgresExplorerStep.LIST_COLUMNS,
            database = "app_db",
            table = "audit.events",
        )
        assertTrue("-t" in colsInv.argv)
        assertTrue(colsInv.argv.last().contains("table_schema = 'audit' AND table_name = 'events'"))

        assertThrows(ModuleNotInstalledException::class.java) {
            PostgresActionBuilder.buildInvocation(
                manifest = psqlManifest,
                baseValues = base,
                executionMode = ExecutionMode.PROOT,
                step = PostgresExplorerStep.LIST_DATABASES,
                isInstalled = { false },
            )
        }

        for (badTable in listOf("", "public.users; DROP TABLE x", "a.b.c", "-evil", "public.bad'name")) {
            assertThrows(IllegalArgumentException::class.java) {
                PostgresActionBuilder.buildInvocation(
                    manifest = psqlManifest,
                    baseValues = base,
                    executionMode = ExecutionMode.PROOT,
                    step = PostgresExplorerStep.PREVIEW_TABLE,
                    database = "app_db",
                    table = badTable,
                )
            }
        }
    }

    @Test
    fun delimitedParserParsesTsvOutputAndEnforcesOomCaps(): Unit = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)

        val dbs = PostgresDelimitedParser.parseDatabasesFromLogLinesAsync(
            lines = listOf(
                LogLine(1L, StreamType.STDOUT, "postgres"),
                LogLine(2L, StreamType.STDOUT, "app_db"),
                LogLine(3L, StreamType.STDOUT, "evil;drop"),
            ),
            dispatcher = dispatcher,
        )
        assertEquals(listOf("postgres", "app_db"), dbs)

        val tables = PostgresDelimitedParser.parseTablesAsync(
            lines = listOf("public.users", "audit.logs", "bad;table"),
            dispatcher = dispatcher,
        )
        assertEquals(listOf("public.users", "audit.logs"), tables)

        val columns = PostgresDelimitedParser.parseColumnsAsync(
            lines = listOf("id\tinteger\tNO", "bio\ttext\tYES"),
            dispatcher = dispatcher,
        )
        assertEquals(
            listOf(
                DbColumnInfo("id", "integer", nullable = false),
                DbColumnInfo("bio", "text", nullable = true),
            ),
            columns,
        )

        val longVal = "Z".repeat(DbExplorerCaps.MAX_CELL_CHARS + 30)
        val previewLines = buildList {
            add((0 until DbExplorerCaps.MAX_COLUMNS + 4).joinToString("\t") { "c$it" })
            for (r in 0 until DbExplorerCaps.MAX_ROWS + 5) {
                add((0 until DbExplorerCaps.MAX_COLUMNS + 4).joinToString("\t") { c ->
                    if (r == 0 && c == 0) longVal else "v_${r}_$c"
                })
            }
        }
        val preview = PostgresDelimitedParser.parseTablePreviewAsync(
            lines = previewLines,
            database = "app_db",
            table = "public.users",
            dispatcher = dispatcher,
        )
        assertTrue(preview.truncated)
        assertEquals(DbExplorerCaps.MAX_COLUMNS, preview.headers.size)
        assertEquals(DbExplorerCaps.MAX_ROWS, preview.rows.size)
        assertEquals(DbExplorerCaps.MAX_CELL_CHARS, preview.rows[0][0].length)
        assertTrue(preview.rows[0][0].endsWith("…"))
    }
}

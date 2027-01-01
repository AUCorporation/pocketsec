package com.aucorp.pocketsec.ui.screens.detail

import com.aucorp.pocketsec.core.ExecutionMode
import com.aucorp.pocketsec.core.execution.InteractiveSessionUiState
import com.aucorp.pocketsec.core.execution.TerminalReadiness
import com.aucorp.pocketsec.core.explorer.MariaDbExplorerStep
import com.aucorp.pocketsec.core.explorer.PgPassFileSidecar
import com.aucorp.pocketsec.core.explorer.PortHandoffTarget
import com.aucorp.pocketsec.core.explorer.PostgresExplorerStep
import com.aucorp.pocketsec.core.explorer.RemoteFileEntry
import com.aucorp.pocketsec.core.explorer.SftpAskpassSidecar
import com.aucorp.pocketsec.core.explorer.SqliteExplorerStep
import com.aucorp.pocketsec.core.explorer.SqlmapColumn
import com.aucorp.pocketsec.core.explorer.SqlmapDumpTable
import com.aucorp.pocketsec.core.explorer.SqlmapGuidedExplorerParser
import com.aucorp.pocketsec.core.explorer.SqlmapGuidedParseResult
import com.aucorp.pocketsec.core.explorer.SqlmapGuidedStep
import com.aucorp.pocketsec.data.AssetReader
import com.aucorp.pocketsec.data.CatalogRepository
import com.aucorp.pocketsec.domain.RedisClientPolicy
import com.aucorp.pocketsec.ui.form.CommandPreview
import com.aucorp.pocketsec.ui.form.ToolFormStateReducer
import com.aucorp.pocketsec.ui.screens.terminal.InteractiveSessionUiPolicy
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class VisualExplorerUiPolicyTest {

    private val repository = CatalogRepository(FileAssetReader(resolveAssetsDir()))
    private val reducer = ToolFormStateReducer()

    @Test
    fun interactiveBadgeMatchesExactFifteenCapableTools(): Unit {
        val manifests = repository.loadAllManifests()
        val badgedIds = manifests
            .filter { InteractiveSessionUiPolicy.shouldShowInteractiveBadge(it) }
            .map { it.id }
            .toSet()

        assertEquals(
            setOf(
                "ssh",
                "netcat",
                "radare2",
                "searchsploit",
                "nmap",
                "sqlmap",
                "mariadb",
                "smbclient",
                "sqlite3",
                "psql",
                "sftp",
                "redis-cli",
                "socat",
                "penelope",
                "nuclei",
            ),
            badgedIds,
        )
        assertFalse(InteractiveSessionUiPolicy.shouldShowInteractiveBadge(repository.loadManifest("curl")))
        assertFalse(InteractiveSessionUiPolicy.shouldShowInteractiveBadge(repository.loadManifest("dig")))
        assertFalse(
            InteractiveSessionUiPolicy.shouldShowInteractiveBadge(
                repository.loadManifest("ctf-mini-wordlists")
            )
        )
    }

    @Test
    fun explorerSelectorDefaultsAndSaveLogAvailability() {
        val nmap = repository.loadManifest("nmap")
        val searchsploit = repository.loadManifest("searchsploit")
        val sqlmap = repository.loadManifest("sqlmap")
        val curl = repository.loadManifest("curl")

        assertTrue(VisualExplorerUiPolicy.shouldShowOutputModeSelector(nmap))
        assertTrue(VisualExplorerUiPolicy.shouldShowOutputModeSelector(searchsploit))
        assertTrue(VisualExplorerUiPolicy.shouldShowOutputModeSelector(sqlmap))
        assertFalse(VisualExplorerUiPolicy.shouldShowOutputModeSelector(curl))

        assertEquals(OutputViewMode.EXPLORER, VisualExplorerUiPolicy.defaultOutputViewMode(nmap))
        assertEquals(OutputViewMode.EXPLORER, VisualExplorerUiPolicy.defaultOutputViewMode(searchsploit))
        assertEquals(OutputViewMode.EXPLORER, VisualExplorerUiPolicy.defaultOutputViewMode(sqlmap))
        assertEquals(OutputViewMode.RAW_OUTPUT, VisualExplorerUiPolicy.defaultOutputViewMode(curl))

        assertTrue(VisualExplorerUiPolicy.shouldShowExplorerEmptyState(hasStructuredData = false))
        assertFalse(VisualExplorerUiPolicy.shouldShowExplorerEmptyState(hasStructuredData = true))

        // Save Log remains available in both Explorer and Raw Output views when raw lines exist.
        assertFalse(VisualExplorerUiPolicy.canSaveLog(OutputViewMode.EXPLORER, rawLinesCount = 0))
        assertTrue(VisualExplorerUiPolicy.canSaveLog(OutputViewMode.EXPLORER, rawLinesCount = 12))
        assertTrue(VisualExplorerUiPolicy.canSaveLog(OutputViewMode.RAW_OUTPUT, rawLinesCount = 12))
    }

    @Test
    fun handoffResolutionDistinguishesInstalledAndMissingTargets() {
        val target = PortHandoffTarget(
            toolId = "nikto",
            label = "Scan with Nikto",
            prefillValues = mapOf("target" to "10.0.0.1", "port" to "443", "force_ssl" to "true"),
        )
        val catalogNames = mapOf("nikto" to "Nikto", "ffuf" to "ffuf")

        val installed = VisualExplorerUiPolicy.resolveHandoffTarget(
            target = target,
            installedModuleIds = setOf("nmap", "nikto"),
            catalogNames = catalogNames,
        )
        assertTrue(installed is HandoffResolution.OpenTool)
        val open = installed as HandoffResolution.OpenTool
        assertEquals("nikto", open.toolId)
        assertEquals(target.prefillValues, open.prefillValues)

        val missing = VisualExplorerUiPolicy.resolveHandoffTarget(
            target = target,
            installedModuleIds = setOf("nmap"),
            catalogNames = catalogNames,
        )
        assertTrue(missing is HandoffResolution.NotInstalled)
        val notInstalled = missing as HandoffResolution.NotInstalled
        assertEquals("nikto", notInstalled.toolId)
        assertEquals("Nikto", notInstalled.displayName)
    }

    @Test
    fun applyPrefillValuesCoercesBooleansSetsFieldsAndIgnoresUnknownKeys() {
        // nikto: force_ssl = "true" coerces to Boolean
        val nikto = repository.loadManifest("nikto")
        var niktoState = reducer.initialState(nikto, ExecutionMode.PROOT, isLowRamDevice = false)
        niktoState = reducer.applyPrefillValues(
            state = niktoState,
            prefillValues = mapOf(
                "target" to "10.0.0.1",
                "port" to "443",
                "force_ssl" to "true",
                "nonexistent_key" to "ignored",
            ),
        ).state
        assertEquals("10.0.0.1", niktoState.values["target"])
        assertEquals("443", niktoState.values["port"])
        assertEquals(true, niktoState.values["force_ssl"])
        assertFalse("nonexistent_key" in niktoState.values)
        assertTrue(niktoState.preview is CommandPreview.Ready)

        // netcat: udp_mode = "true" coerces to Boolean
        val netcat = repository.loadManifest("netcat")
        var ncState = reducer.initialState(netcat, ExecutionMode.PROOT, isLowRamDevice = false)
        ncState = reducer.applyPrefillValues(
            state = ncState,
            prefillValues = mapOf("target" to "10.0.0.1", "port" to "53", "udp_mode" to "true"),
        ).state
        assertEquals(true, ncState.values["udp_mode"])
        assertEquals("10.0.0.1", ncState.values["target"])
        assertEquals("53", ncState.values["port"])
        assertTrue(ncState.preview is CommandPreview.Ready)

        // ffuf: url prefilled cleanly
        val ffuf = repository.loadManifest("ffuf")
        var ffufState = reducer.initialState(ffuf, ExecutionMode.PROOT, isLowRamDevice = false)
        ffufState = reducer.applyPrefillValues(
            state = ffufState,
            prefillValues = mapOf("url" to "http://10.0.0.1:8080/FUZZ", "unknown" to "x"),
        ).state
        assertEquals("http://10.0.0.1:8080/FUZZ", ffufState.values["url"])
        assertFalse("unknown" in ffufState.values)

        // ssh: target + port prefilled
        val ssh = repository.loadManifest("ssh")
        var sshState = reducer.initialState(ssh, ExecutionMode.PROOT, isLowRamDevice = false)
        sshState = reducer.applyPrefillValues(
            state = sshState,
            prefillValues = mapOf("target" to "10.0.0.1", "port" to "2222"),
        ).state
        assertEquals("10.0.0.1", sshState.values["target"])
        assertEquals("2222", sshState.values["port"])
        assertTrue(sshState.preview is CommandPreview.Ready)

        // searchsploit: query prefilled
        val searchsploit = repository.loadManifest("searchsploit")
        var ssState = reducer.initialState(searchsploit, ExecutionMode.PROOT, isLowRamDevice = false)
        ssState = reducer.applyPrefillValues(
            state = ssState,
            prefillValues = mapOf("query" to "OpenSSH 8.2"),
        ).state
        assertEquals("OpenSSH 8.2", ssState.values["query"])
        assertTrue(ssState.preview is CommandPreview.Ready)
    }

    @Test
    fun sqlmapGuidedStepConcurrencyLockAndIdentifierValidation() {
        // Locked whenever running
        assertFalse(VisualExplorerUiPolicy.canTriggerGuidedStep(true, SqlmapGuidedStep.LIST_DATABASES))
        assertFalse(VisualExplorerUiPolicy.canTriggerGuidedStep(true, SqlmapGuidedStep.LIST_TABLES, database = "app"))
        assertFalse(
            VisualExplorerUiPolicy.canTriggerGuidedStep(
                true,
                SqlmapGuidedStep.DUMP_PREVIEW,
                database = "app",
                table = "users",
            )
        )

        // Invalid identifiers rejected even when idle
        assertFalse(
            VisualExplorerUiPolicy.canTriggerGuidedStep(false, SqlmapGuidedStep.LIST_TABLES, database = "--os-shell")
        )
        assertFalse(
            VisualExplorerUiPolicy.canTriggerGuidedStep(false, SqlmapGuidedStep.LIST_TABLES, database = "bad db")
        )
        assertFalse(
            VisualExplorerUiPolicy.canTriggerGuidedStep(
                false,
                SqlmapGuidedStep.LIST_COLUMNS,
                database = "app",
                table = "../users",
            )
        )

        // Valid + idle allowed
        assertTrue(VisualExplorerUiPolicy.canTriggerGuidedStep(false, SqlmapGuidedStep.LIST_DATABASES))
        assertTrue(VisualExplorerUiPolicy.canTriggerGuidedStep(false, SqlmapGuidedStep.LIST_TABLES, database = "app_db"))
        assertTrue(
            VisualExplorerUiPolicy.canTriggerGuidedStep(
                false,
                SqlmapGuidedStep.LIST_COLUMNS,
                database = "app_db",
                table = "users",
            )
        )
        assertTrue(
            VisualExplorerUiPolicy.canTriggerGuidedStep(
                false,
                SqlmapGuidedStep.DUMP_PREVIEW,
                database = "app_db",
                table = "users",
            )
        )

        // Merging preserves prior DBs/tables while updating columns and dump preview
        val initial = SqlmapGuidedUiState(databases = listOf("app_db"))
        val merged = VisualExplorerUiPolicy.mergeSqlmapResult(
            current = initial,
            parsed = SqlmapGuidedParseResult(
                databases = listOf("app_db", "info"),
                tablesByDb = mapOf("app_db" to listOf("users")),
                columnsByTable = mapOf("users" to listOf(SqlmapColumn("id", "int"))),
                dumpTable = SqlmapDumpTable(
                    database = "app_db",
                    table = "users",
                    headers = listOf("id"),
                    rows = listOf(listOf("1")),
                    truncated = false,
                ),
            ),
        )
        assertEquals(listOf("app_db", "info"), merged.databases)
        assertEquals(listOf("users"), merged.tablesByDb["app_db"])
        assertEquals(1, merged.columnsByTable["users"]?.size)
        assertEquals("users", merged.dumpTable?.table)
    }

    @Test
    fun sqlmapMergeKeepsCompositeDatabaseTableColumnsIsolated() {
        val dbAKey = SqlmapGuidedExplorerParser.tableKey("db_a", "users")
        val dbBKey = SqlmapGuidedExplorerParser.tableKey("db_b", "users")

        val stateAfterDbA = VisualExplorerUiPolicy.mergeSqlmapResult(
            current = SqlmapGuidedUiState(),
            parsed = SqlmapGuidedParseResult(
                databases = listOf("db_a"),
                tablesByDb = mapOf("db_a" to listOf("users")),
                columnsByTable = mapOf(dbAKey to listOf(SqlmapColumn("email", "varchar(120)"))),
                dumpTable = null,
            ),
        )
        val stateAfterDbB = VisualExplorerUiPolicy.mergeSqlmapResult(
            current = stateAfterDbA,
            parsed = SqlmapGuidedParseResult(
                databases = listOf("db_b"),
                tablesByDb = mapOf("db_b" to listOf("users")),
                columnsByTable = mapOf(dbBKey to listOf(SqlmapColumn("api_key", "text"))),
                dumpTable = null,
            ),
        )

        assertEquals("db_a:users", dbAKey)
        assertEquals("db_b:users", dbBKey)
        assertEquals(listOf(SqlmapColumn("email", "varchar(120)")), stateAfterDbB.columnsByTable[dbAKey])
        assertEquals(listOf(SqlmapColumn("api_key", "text")), stateAfterDbB.columnsByTable[dbBKey])
        assertEquals(null, stateAfterDbB.columnsByTable["users"])
    }

    @Test
    fun notInstalledModuleDisablesRunOpenTerminalAndGuidedSteps() {
        val readySession = InteractiveSessionUiState(
            toolId = "ssh",
            isRunning = true,
            readiness = TerminalReadiness.READY,
        )

        // When not installed, all execution entry points stay strictly disabled.
        assertFalse(
            InteractiveSessionUiPolicy.canRunTool(
                isInstalled = false,
                isRunFormEnabled = true,
                isAnyRunActive = false,
            )
        )
        assertFalse(
            InteractiveSessionUiPolicy.canOpenInteractiveTerminal(
                state = readySession,
                toolId = "ssh",
                isInstalled = false,
            )
        )
        assertFalse(
            VisualExplorerUiPolicy.canTriggerGuidedStep(
                isRunning = false,
                step = SqlmapGuidedStep.LIST_DATABASES,
                isInstalled = false,
            )
        )
        assertFalse(
            VisualExplorerUiPolicy.canTriggerGuidedStep(
                isRunning = false,
                step = SqlmapGuidedStep.DUMP_PREVIEW,
                database = "app_db",
                table = "users",
                isInstalled = false,
            )
        )

        // When installed and ready, controls enable normally.
        assertTrue(
            InteractiveSessionUiPolicy.canRunTool(
                isInstalled = true,
                isRunFormEnabled = true,
                isAnyRunActive = false,
            )
        )
        assertTrue(
            InteractiveSessionUiPolicy.canOpenInteractiveTerminal(
                state = readySession,
                toolId = "ssh",
                isInstalled = true,
            )
        )
        assertTrue(
            VisualExplorerUiPolicy.canTriggerGuidedStep(
                isRunning = false,
                step = SqlmapGuidedStep.LIST_DATABASES,
                isInstalled = true,
            )
        )
    }

    @Test
    fun dbAndFileExplorerPoliciesEnforceInstallLockRunningLockAndSafeNames() {
        // DB explorer step gating
        assertFalse(
            VisualExplorerUiPolicy.canTriggerDbExplorerStep(
                isRunning = false,
                step = MariaDbExplorerStep.LIST_DATABASES,
                isInstalled = false,
            )
        )
        assertFalse(
            VisualExplorerUiPolicy.canTriggerDbExplorerStep(
                isRunning = true,
                step = MariaDbExplorerStep.LIST_DATABASES,
                isInstalled = true,
            )
        )
        assertFalse(
            VisualExplorerUiPolicy.canTriggerDbExplorerStep(
                isRunning = false,
                step = MariaDbExplorerStep.LIST_TABLES,
                database = "--drop",
                isInstalled = true,
            )
        )
        assertTrue(
            VisualExplorerUiPolicy.canTriggerDbExplorerStep(
                isRunning = false,
                step = MariaDbExplorerStep.PREVIEW_TABLE,
                database = "app_db",
                table = "users",
                isInstalled = true,
            )
        )

        // File explorer gating rejects !isInstalled, isRunning, and unsafe RemoteFileEntry
        val safeFile = RemoteFileEntry("notes.txt", isDirectory = false, sizeBytes = 42L, isSafeName = true)
        val unsafeFile = RemoteFileEntry(
            "bad;id.txt",
            isDirectory = false,
            sizeBytes = 12L,
            isSafeName = false,
            unsafeReason = "Path name contains disallowed character for smbclient.",
        )
        assertFalse(VisualExplorerUiPolicy.canTriggerFileExplorerAction(isRunning = false, isInstalled = false, entry = safeFile))
        assertFalse(VisualExplorerUiPolicy.canTriggerFileExplorerAction(isRunning = true, isInstalled = true, entry = safeFile))
        assertFalse(VisualExplorerUiPolicy.canTriggerFileExplorerAction(isRunning = false, isInstalled = true, entry = unsafeFile))
        assertTrue(VisualExplorerUiPolicy.canTriggerFileExplorerAction(isRunning = false, isInstalled = true, entry = safeFile))

        // Save Log enabled in both Explorer and Raw Output views for mariadb and smbclient
        val mariadb = repository.loadManifest("mariadb")
        val smbclient = repository.loadManifest("smbclient")
        assertTrue(VisualExplorerUiPolicy.shouldShowOutputModeSelector(mariadb))
        assertTrue(VisualExplorerUiPolicy.shouldShowOutputModeSelector(smbclient))
        assertTrue(VisualExplorerUiPolicy.canSaveLog(OutputViewMode.EXPLORER, rawLinesCount = 5))
        assertTrue(VisualExplorerUiPolicy.canSaveLog(OutputViewMode.RAW_OUTPUT, rawLinesCount = 5))
    }

    @Test
    fun connectionKeysIsolateExplorerStateAndNmapHandoffsPrefillMariaDbAndSmb() {
        val dbKey1 = VisualExplorerUiPolicy.dbConnectionKey(
            mapOf("host" to "10.0.0.1", "port" to "3306", "user" to "root", "skip_ssl" to true)
        )
        val dbKey2 = VisualExplorerUiPolicy.dbConnectionKey(
            mapOf("host" to "10.0.0.2", "port" to "3306", "user" to "root", "skip_ssl" to true)
        )
        assertFalse(dbKey1 == dbKey2)

        val smbKey1 = VisualExplorerUiPolicy.smbConnectionKey(
            mapOf("list_host" to "10.0.0.1", "port" to "445", "no_pass" to false, "user" to "alice"),
            domain = "CORP",
        )
        val smbKey2 = VisualExplorerUiPolicy.smbConnectionKey(
            mapOf("list_host" to "10.0.0.1", "port" to "445", "no_pass" to false, "user" to "alice"),
            domain = "LAB",
        )
        assertFalse(smbKey1 == smbKey2)

        // Nmap handoff resolution for mariadb (3306) and smbclient (445)
        val mariaTarget = PortHandoffTarget("mariadb", "Open in MariaDB", mapOf("host" to "10.0.0.5", "port" to "3306"))
        val smbTarget = PortHandoffTarget("smbclient", "List SMB Shares", mapOf("list_host" to "10.0.0.5", "port" to "445"))

        val mariaOpen = VisualExplorerUiPolicy.resolveHandoffTarget(mariaTarget, setOf("mariadb"))
        assertTrue(mariaOpen is HandoffResolution.OpenTool)
        val smbMissing = VisualExplorerUiPolicy.resolveHandoffTarget(smbTarget, setOf("nmap"), mapOf("smbclient" to "smbclient"))
        assertTrue(smbMissing is HandoffResolution.NotInstalled)

        // applyPrefillValues populates mariadb host/port and smbclient list_host/port
        val mariadb = repository.loadManifest("mariadb")
        var mariaState = reducer.initialState(mariadb, ExecutionMode.PROOT, isLowRamDevice = false)
        mariaState = reducer.applyPrefillValues(mariaState, mariaTarget.prefillValues).state
        assertEquals("10.0.0.5", mariaState.values["host"])
        assertEquals("3306", mariaState.values["port"])

        val smbclient = repository.loadManifest("smbclient")
        var smbState = reducer.initialState(smbclient, ExecutionMode.PROOT, isLowRamDevice = false)
        smbState = reducer.applyPrefillValues(smbState, smbTarget.prefillValues).state
        assertEquals("10.0.0.5", smbState.values["list_host"])
        assertEquals("445", smbState.values["port"])
        assertTrue(smbState.preview is CommandPreview.Ready)
    }

    @Test
    fun v030BuiltInToolsPoliciesRedactionSkipSharesAndHandoffs(): Unit {
        val sqlite3 = repository.loadManifest("sqlite3")
        val psql = repository.loadManifest("psql")
        val sftp = repository.loadManifest("sftp")
        val redisCli = repository.loadManifest("redis-cli")
        val smbclient = repository.loadManifest("smbclient")

        // Explorer mode & share-skip flags
        assertTrue(VisualExplorerUiPolicy.shouldShowOutputModeSelector(sqlite3))
        assertTrue(VisualExplorerUiPolicy.shouldShowOutputModeSelector(psql))
        assertTrue(VisualExplorerUiPolicy.shouldShowOutputModeSelector(sftp))
        assertFalse(VisualExplorerUiPolicy.shouldShowOutputModeSelector(redisCli))
        assertTrue(VisualExplorerUiPolicy.shouldSkipSharesForFileExplorer(sftp))
        assertFalse(VisualExplorerUiPolicy.shouldSkipSharesForFileExplorer(smbclient))

        // Transient password card visibility
        assertFalse(VisualExplorerUiPolicy.showsTransientPasswordCard(sqlite3))
        assertTrue(VisualExplorerUiPolicy.showsTransientPasswordCard(psql))
        assertTrue(VisualExplorerUiPolicy.showsTransientPasswordCard(redisCli))
        assertTrue(VisualExplorerUiPolicy.showsTransientPasswordCard(sftp))

        val sftpBase = CommandPreview.Ready(
            argv = listOf("sftp", "ctf@10.0.0.9"),
            displayCommand = "sftp ctf@10.0.0.9",
        )
        val sftpRedacted = VisualExplorerUiPolicy.redactCommandPreview(
            manifest = sftp,
            basePreview = sftpBase,
            hasPassword = true,
            hasDomain = false,
            noPass = false,
        ) as CommandPreview.Ready
        assertTrue(sftpRedacted.displayCommand.startsWith(SftpAskpassSidecar.REDACTED_ASKPASS_ENV))
        val sftpUntouched = VisualExplorerUiPolicy.redactCommandPreview(
            manifest = sftp,
            basePreview = sftpBase,
            hasPassword = false,
            hasDomain = false,
            noPass = false,
        ) as CommandPreview.Ready
        assertEquals("sftp ctf@10.0.0.9", sftpUntouched.displayCommand)

        // Hybrid explorer live-session pause mode and action locks for all 5 hybrid explorer tools
        assertEquals(
            VisualExplorerUiPolicy.HybridExplorerEmptyStateMode.PAUSED_FOR_LIVE_SESSION,
            VisualExplorerUiPolicy.resolveHybridExplorerEmptyStateMode(isInteractiveSessionRunning = true),
        )
        assertEquals(
            VisualExplorerUiPolicy.HybridExplorerEmptyStateMode.STANDARD_EMPTY,
            VisualExplorerUiPolicy.resolveHybridExplorerEmptyStateMode(isInteractiveSessionRunning = false),
        )
        assertFalse(
            VisualExplorerUiPolicy.canTriggerDbExplorerStep(
                isRunning = false,
                step = MariaDbExplorerStep.LIST_DATABASES,
                isInteractiveSessionRunning = true,
            )
        )
        assertFalse(
            VisualExplorerUiPolicy.canTriggerPostgresExplorerStep(
                isRunning = false,
                step = PostgresExplorerStep.LIST_DATABASES,
                isInteractiveSessionRunning = true,
            )
        )
        assertFalse(
            VisualExplorerUiPolicy.canTriggerSqliteExplorerStep(
                isRunning = false,
                step = SqliteExplorerStep.LIST_DATABASES,
                isInteractiveSessionRunning = true,
            )
        )
        assertFalse(
            VisualExplorerUiPolicy.canTriggerFileExplorerAction(
                isRunning = false,
                isInteractiveSessionRunning = true,
            )
        )

        // Masked previews never leak passwords
        val psqlBase = CommandPreview.Ready(
            argv = listOf("psql", "-h", "10.0.0.5", "-U", "postgres"),
            displayCommand = "psql -h 10.0.0.5 -U postgres",
        )
        val psqlRedacted = VisualExplorerUiPolicy.redactCommandPreview(
            manifest = psql,
            basePreview = psqlBase,
            hasPassword = true,
            hasDomain = false,
            noPass = false,
            user = "postgres",
        ) as CommandPreview.Ready
        assertTrue(psqlRedacted.displayCommand.startsWith(PgPassFileSidecar.REDACTED_PGPASS_ENV))

        val redisBase = CommandPreview.Ready(
            argv = listOf("redis-cli", "-h", "10.0.0.5", "INFO", "server"),
            displayCommand = "redis-cli -h 10.0.0.5 INFO server",
        )
        val redisRedacted = VisualExplorerUiPolicy.redactCommandPreview(
            manifest = redisCli,
            basePreview = redisBase,
            hasPassword = true,
            hasDomain = false,
            noPass = false,
        ) as CommandPreview.Ready
        assertTrue(redisRedacted.displayCommand.startsWith(RedisClientPolicy.REDACTED_REDIS_AUTH_ENV))

        // SQLite & PostgreSQL explorer step guards
        assertTrue(
            VisualExplorerUiPolicy.canTriggerSqliteExplorerStep(
                isRunning = false,
                step = SqliteExplorerStep.LIST_DATABASES,
            )
        )
        assertFalse(
            VisualExplorerUiPolicy.canTriggerSqliteExplorerStep(
                isRunning = false,
                step = SqliteExplorerStep.LIST_TABLES,
                database = "--evil",
            )
        )
        assertFalse(
            VisualExplorerUiPolicy.canTriggerPostgresExplorerStep(
                isRunning = true,
                step = PostgresExplorerStep.LIST_DATABASES,
            )
        )
        assertTrue(
            VisualExplorerUiPolicy.canTriggerPostgresExplorerStep(
                isRunning = false,
                step = PostgresExplorerStep.PREVIEW_TABLE,
                database = "postgres",
                table = "public.users",
            )
        )

        // Connection keys isolate distinct targets
        assertFalse(
            VisualExplorerUiPolicy.dbConnectionKey(mapOf("db_file" to "/work/a.db"), "sqlite3") ==
                VisualExplorerUiPolicy.dbConnectionKey(mapOf("db_file" to "/work/b.db"), "sqlite3")
        )
        assertFalse(
            VisualExplorerUiPolicy.fileConnectionKey("sftp", mapOf("host" to "10.0.0.1", "user" to "a")) ==
                VisualExplorerUiPolicy.fileConnectionKey("sftp", mapOf("host" to "10.0.0.2", "user" to "a"))
        )

        // Nmap handoff resolution for psql, redis-cli, sftp, and nuclei
        val psqlTarget = PortHandoffTarget("psql", "Open in PostgreSQL", mapOf("host" to "10.0.0.9", "port" to "5432"))
        val redisTarget = PortHandoffTarget("redis-cli", "Open in Redis CLI", mapOf("host" to "10.0.0.9", "port" to "6379"))
        val sftpTarget = PortHandoffTarget("sftp", "Browse with SFTP", mapOf("host" to "10.0.0.9", "port" to "22"))
        val nucleiTarget = PortHandoffTarget("nuclei", "Scan with Nuclei", mapOf("target_url" to "https://10.0.0.9:443"))
        assertTrue(VisualExplorerUiPolicy.resolveHandoffTarget(psqlTarget, setOf("psql")) is HandoffResolution.OpenTool)
        assertTrue(VisualExplorerUiPolicy.resolveHandoffTarget(redisTarget, setOf("redis-cli")) is HandoffResolution.OpenTool)
        assertTrue(
            VisualExplorerUiPolicy.resolveHandoffTarget(sftpTarget, setOf("nmap"), mapOf("sftp" to "SFTP Client"))
                is HandoffResolution.NotInstalled
        )
        assertTrue(
            VisualExplorerUiPolicy.resolveHandoffTarget(nucleiTarget, setOf("nuclei")) is HandoffResolution.OpenTool
        )
        assertTrue(
            VisualExplorerUiPolicy.resolveHandoffTarget(nucleiTarget, setOf("nmap"), mapOf("nuclei" to "Nuclei"))
                is HandoffResolution.NotInstalled
        )
    }

    @Test
    fun terminateAndExitLifecyclePreservesFormStateAndUnlocksControls() {
        val sampleValuesByTool = mapOf(
            "sftp" to mapOf("host" to "10.10.10.10", "user" to "ctf", "port" to "2222"),
            "smbclient" to mapOf("list_host" to "10.10.10.20", "no_pass" to true),
            "mariadb" to mapOf("host" to "10.10.10.30", "user" to "root", "port" to "3306"),
            "psql" to mapOf("host" to "10.10.10.40", "user" to "postgres", "port" to "5432"),
            "sqlite3" to mapOf("db_file" to "/work/app.db"),
            "ssh" to mapOf("target" to "10.10.10.50", "user" to "alice", "port" to "22"),
            "penelope" to mapOf("port" to "4444"),
        )

        for ((toolId, inputValues) in sampleValuesByTool) {
            val manifest = repository.loadManifest(toolId)
            val initial = reducer.initialState(manifest, ExecutionMode.PROOT, isLowRamDevice = false)
            val populated = reducer.restoreValues(
                manifest = manifest,
                savedValues = inputValues,
                executionMode = ExecutionMode.PROOT,
                isLowRamDevice = false,
            )
            assertTrue(
                "Expected $toolId preview ready before launching interactive session (was ${populated.preview})",
                populated.preview is CommandPreview.Ready,
            )
            assertEquals(initial.executionMode, populated.executionMode)

            // Save into in-memory retained state and rotation-safe codec.
            val retained = ToolDetailRetainedState(toolId).apply {
                formState = populated
                lastRunWasInteractive = true
            }
            val encoded = ToolFormValuesCodec.encode(populated.values)
            val decoded = ToolFormValuesCodec.decode(encoded)
            val restoredFromRotation = reducer.restoreValues(
                manifest = manifest,
                savedValues = decoded,
                executionMode = ExecutionMode.PROOT,
                isLowRamDevice = false,
            )

            // While interactive session is Running/READY: Run and Explorer actions stay locked.
            val runningSession = InteractiveSessionUiState(
                toolId = toolId,
                isRunning = true,
                readiness = TerminalReadiness.READY,
            )
            assertTrue(
                InteractiveSessionUiPolicy.isAnyExecutionActive(
                    isInteractiveRunning = runningSession.isRunning,
                    isStandardJobActive = false,
                )
            )
            assertFalse(
                InteractiveSessionUiPolicy.canRunTool(
                    isInstalled = true,
                    isRunFormEnabled = retained.formState?.preview is CommandPreview.Ready,
                    isAnyRunActive = runningSession.isRunning,
                )
            )
            assertFalse(
                VisualExplorerUiPolicy.canTriggerFileExplorerAction(
                    isRunning = runningSession.isRunning,
                    isInstalled = true,
                )
            )
            assertFalse(
                VisualExplorerUiPolicy.canTriggerDbExplorerStep(
                    isRunning = runningSession.isRunning,
                    step = MariaDbExplorerStep.LIST_DATABASES,
                    isInstalled = true,
                )
            )
            assertFalse(
                VisualExplorerUiPolicy.canTriggerPostgresExplorerStep(
                    isRunning = runningSession.isRunning,
                    step = PostgresExplorerStep.LIST_DATABASES,
                    isInstalled = true,
                )
            )
            assertFalse(
                VisualExplorerUiPolicy.canTriggerSqliteExplorerStep(
                    isRunning = runningSession.isRunning,
                    step = SqliteExplorerStep.LIST_DATABASES,
                    isInstalled = true,
                )
            )

            // After Terminate & Exit -> Exited (1): both in-memory retained and rotation-restored
            // states keep required inputs valid and unlock Run & Explorer actions immediately.
            val exitedSession = InteractiveSessionUiState(
                toolId = toolId,
                isRunning = false,
                readiness = TerminalReadiness.ENDED,
                exitCode = 1,
            )
            val anyActiveAfterExit = InteractiveSessionUiPolicy.isAnyExecutionActive(
                isInteractiveRunning = exitedSession.isRunning,
                isStandardJobActive = false,
            )
            assertFalse(anyActiveAfterExit)
            assertTrue(
                "Expected retained form for $toolId to stay Ready after exit",
                retained.formState?.preview is CommandPreview.Ready,
            )
            assertTrue(
                "Expected rotation-restored form for $toolId to stay Ready after exit",
                restoredFromRotation.preview is CommandPreview.Ready,
            )
            assertTrue(
                InteractiveSessionUiPolicy.canRunTool(
                    isInstalled = true,
                    isRunFormEnabled = retained.formState?.preview is CommandPreview.Ready,
                    isAnyRunActive = anyActiveAfterExit,
                )
            )
            assertTrue(
                VisualExplorerUiPolicy.canTriggerFileExplorerAction(
                    isRunning = anyActiveAfterExit,
                    isInstalled = true,
                )
            )
            assertTrue(
                VisualExplorerUiPolicy.canTriggerDbExplorerStep(
                    isRunning = anyActiveAfterExit,
                    step = MariaDbExplorerStep.LIST_DATABASES,
                    isInstalled = true,
                )
            )
            assertTrue(
                VisualExplorerUiPolicy.canTriggerPostgresExplorerStep(
                    isRunning = anyActiveAfterExit,
                    step = PostgresExplorerStep.LIST_DATABASES,
                    isInstalled = true,
                )
            )
            assertTrue(
                VisualExplorerUiPolicy.canTriggerSqliteExplorerStep(
                    isRunning = anyActiveAfterExit,
                    step = SqliteExplorerStep.LIST_DATABASES,
                    isInstalled = true,
                )
            )
            // Verify required inputs are actually preserved in decoded values.
            for ((key, expected) in inputValues) {
                assertEquals("Expected $toolId.$key preserved", expected, restoredFromRotation.values[key])
            }
        }
    }

    @Test
    fun formValuesCodecExcludesSecretsAndRestoreValuesEnforcesRootLocks() {
        val mixedValues: Map<String, Any> = linkedMapOf(
            "host" to "10.10.10.10",
            "no_pass" to true,
            "password" to "super-secret",
            "passwd" to "also-secret",
            "api_key" to "key-123",
            "token" to "tok-456",
            "secret_note" to "hidden",
            "passphrase" to "phrase-789",
            "credential" to "cred-000",
        )
        val encoded = ToolFormValuesCodec.encode(mixedValues)
        val decoded = ToolFormValuesCodec.decode(encoded)

        assertEquals("10.10.10.10", decoded["host"])
        assertEquals(true, decoded["no_pass"])
        assertFalse("password" in decoded)
        assertFalse("passwd" in decoded)
        assertFalse("api_key" in decoded)
        assertFalse("token" in decoded)
        assertFalse("secret_note" in decoded)
        assertFalse("passphrase" in decoded)
        assertFalse("credential" in decoded)

        // Restore root-only nmap parameters in PROOT mode: root-only values must be ignored.
        val nmap = repository.loadManifest("nmap")
        val rootParam = nmap.parameters.firstOrNull { it.requiresRoot }
        if (rootParam != null) {
            val restoredProot = reducer.restoreValues(
                manifest = nmap,
                savedValues = mapOf("target" to "10.0.0.1", rootParam.id to true),
                executionMode = ExecutionMode.PROOT,
                isLowRamDevice = false,
            )
            assertEquals("10.0.0.1", restoredProot.values["target"])
            assertFalse(restoredProot.values[rootParam.id] == true)
        }
    }

    @Test
    fun fileExplorerUploadAndDeletePoliciesEnforceGuardsAndSafeNames() {
        // Upload locks: running standard job, active interactive session, uninstalled, !canConnect, SMB root
        assertFalse(
            VisualExplorerUiPolicy.canTriggerFileExplorerUpload(
                isRunning = true,
                isInstalled = true,
                canConnect = true,
                skipShares = true,
            )
        )
        assertFalse(
            VisualExplorerUiPolicy.canTriggerFileExplorerUpload(
                isRunning = false,
                isInstalled = true,
                canConnect = true,
                skipShares = true,
                isInteractiveSessionRunning = true,
            )
        )
        assertFalse(
            VisualExplorerUiPolicy.canTriggerFileExplorerUpload(
                isRunning = false,
                isInstalled = false,
                canConnect = true,
                skipShares = true,
            )
        )
        assertFalse(
            VisualExplorerUiPolicy.canTriggerFileExplorerUpload(
                isRunning = false,
                isInstalled = true,
                canConnect = false,
                skipShares = true,
            )
        )
        assertFalse(
            VisualExplorerUiPolicy.canTriggerFileExplorerUpload(
                isRunning = false,
                isInstalled = true,
                canConnect = true,
                skipShares = false,
                selectedShare = null,
            )
        )
        // Upload allowed for SFTP and inside an SMB share when idle
        assertTrue(
            VisualExplorerUiPolicy.canTriggerFileExplorerUpload(
                isRunning = false,
                isInstalled = true,
                canConnect = true,
                skipShares = true,
            )
        )
        assertTrue(
            VisualExplorerUiPolicy.canTriggerFileExplorerUpload(
                isRunning = false,
                isInstalled = true,
                canConnect = true,
                skipShares = false,
                selectedShare = "public",
            )
        )

        val safeFile = RemoteFileEntry("report.txt", isDirectory = false, sizeBytes = 128L, isSafeName = true)
        val safeDir = RemoteFileEntry("empty_dir", isDirectory = true, sizeBytes = 0L, isSafeName = true)
        val safeSymlink = RemoteFileEntry(
            name = "latest.txt",
            isDirectory = false,
            sizeBytes = 64L,
            isSafeName = false,
            unsafeReason = "Symbolic links are not downloaded.",
            isSymlink = true,
        )
        val unsafeSymlink = RemoteFileEntry(
            name = "../escape.txt",
            isDirectory = false,
            sizeBytes = 64L,
            isSafeName = false,
            unsafeReason = "Unsafe path.",
            isSymlink = true,
        )
        val dotEntry = RemoteFileEntry(".", isDirectory = true, sizeBytes = 0L, isSafeName = true)
        val dotDotEntry = RemoteFileEntry("..", isDirectory = true, sizeBytes = 0L, isSafeName = true)

        // Delete locked during running, interactive, uninstalled, !canConnect, SMB root, dots, unsafe names
        assertFalse(VisualExplorerUiPolicy.canTriggerFileExplorerDelete(true, true, true, true, null, safeFile))
        assertFalse(
            VisualExplorerUiPolicy.canTriggerFileExplorerDelete(
                isRunning = false,
                isInstalled = true,
                canConnect = true,
                skipShares = true,
                selectedShare = null,
                entry = safeFile,
                isInteractiveSessionRunning = true,
            )
        )
        assertFalse(VisualExplorerUiPolicy.canTriggerFileExplorerDelete(false, false, true, true, null, safeFile))
        assertFalse(VisualExplorerUiPolicy.canTriggerFileExplorerDelete(false, true, false, true, null, safeFile))
        assertFalse(VisualExplorerUiPolicy.canTriggerFileExplorerDelete(false, true, true, false, null, safeFile))
        assertFalse(VisualExplorerUiPolicy.canTriggerFileExplorerDelete(false, true, true, true, null, dotEntry))
        assertFalse(VisualExplorerUiPolicy.canTriggerFileExplorerDelete(false, true, true, true, null, dotDotEntry))
        assertFalse(VisualExplorerUiPolicy.canTriggerFileExplorerDelete(false, true, true, true, null, unsafeSymlink))
        assertFalse(VisualExplorerUiPolicy.canTriggerFileExplorerDelete(false, true, true, false, "public", unsafeSymlink))

        // Delete allowed for safe files, directories, and safe-named SFTP symlinks when idle
        assertTrue(VisualExplorerUiPolicy.canTriggerFileExplorerDelete(false, true, true, true, null, safeFile))
        assertTrue(VisualExplorerUiPolicy.canTriggerFileExplorerDelete(false, true, true, true, null, safeDir))
        assertTrue(VisualExplorerUiPolicy.canTriggerFileExplorerDelete(false, true, true, true, null, safeSymlink))
        assertTrue(VisualExplorerUiPolicy.canTriggerFileExplorerDelete(false, true, true, false, "public", safeFile))
        assertTrue(VisualExplorerUiPolicy.canTriggerFileExplorerDelete(false, true, true, false, "public", safeDir))

        // Path formatting & pending confirmation model
        assertEquals(
            "report.txt",
            VisualExplorerUiPolicy.formatRemoteDeletePath(true, null, emptyList(), "report.txt"),
        )
        assertEquals(
            "loot/notes/report.txt",
            VisualExplorerUiPolicy.formatRemoteDeletePath(true, null, listOf("loot", "notes"), "report.txt"),
        )
        assertEquals(
            "public/report.txt",
            VisualExplorerUiPolicy.formatRemoteDeletePath(false, "public", emptyList(), "report.txt"),
        )
        assertEquals(
            "public/sub/empty_dir",
            VisualExplorerUiPolicy.formatRemoteDeletePath(false, "public", listOf("sub"), "empty_dir"),
        )

        var pending: PendingFileDeleteRequest? = PendingFileDeleteRequest(
            entry = safeFile,
            remoteDisplayPath = VisualExplorerUiPolicy.formatRemoteDeletePath(false, "public", listOf("sub"), safeFile.name),
            share = "public",
            pathSegments = listOf("sub"),
        )
        assertEquals("public/sub/report.txt", pending?.remoteDisplayPath)
        // Cancel clears pending request without running delete
        pending = null
        assertEquals(null, pending)
    }

    @Test
    fun fileExplorerCreateDirectoryPoliciesValidateGuardsAndNames() {
        // Trigger locks: running standard job, active interactive session, uninstalled, !canConnect, SMB root
        assertFalse(
            VisualExplorerUiPolicy.canTriggerFileExplorerCreateDirectory(
                isRunning = true,
                isInstalled = true,
                canConnect = true,
                skipShares = true,
            )
        )
        assertFalse(
            VisualExplorerUiPolicy.canTriggerFileExplorerCreateDirectory(
                isRunning = false,
                isInstalled = true,
                canConnect = true,
                skipShares = true,
                isInteractiveSessionRunning = true,
            )
        )
        assertFalse(
            VisualExplorerUiPolicy.canTriggerFileExplorerCreateDirectory(
                isRunning = false,
                isInstalled = false,
                canConnect = true,
                skipShares = true,
            )
        )
        assertFalse(
            VisualExplorerUiPolicy.canTriggerFileExplorerCreateDirectory(
                isRunning = false,
                isInstalled = true,
                canConnect = false,
                skipShares = true,
            )
        )
        assertFalse(
            VisualExplorerUiPolicy.canTriggerFileExplorerCreateDirectory(
                isRunning = false,
                isInstalled = true,
                canConnect = true,
                skipShares = false,
                selectedShare = null,
            )
        )
        // Allowed for SFTP and inside an SMB share when idle
        assertTrue(
            VisualExplorerUiPolicy.canTriggerFileExplorerCreateDirectory(
                isRunning = false,
                isInstalled = true,
                canConnect = true,
                skipShares = true,
            )
        )
        assertTrue(
            VisualExplorerUiPolicy.canTriggerFileExplorerCreateDirectory(
                isRunning = false,
                isInstalled = true,
                canConnect = true,
                skipShares = false,
                selectedShare = "public",
            )
        )

        // Valid directory names pass validation and confirmation when idle
        for (validName in listOf("loot", "notes_2027", "sub-dir.1", "My Reports")) {
            assertEquals(null, VisualExplorerUiPolicy.validateNewDirectoryName(validName))
            assertTrue(
                VisualExplorerUiPolicy.canConfirmCreateDirectory(
                    isRunning = false,
                    isInstalled = true,
                    canConnect = true,
                    skipShares = true,
                    selectedShare = null,
                    dirName = validName,
                )
            )
        }

        // Invalid names blocked before confirmation
        val invalidNames = listOf(
            "",
            "   ",
            ".",
            "..",
            "a/b",
            "a\\b",
            "a;id",
            "dir*",
            "dir[0]",
            "-flag",
            "bad\nname",
            "bad\u0000name",
            "a".repeat(256),
        )
        for (badName in invalidNames) {
            assertTrue(
                "Expected validation error for '$badName'",
                VisualExplorerUiPolicy.validateNewDirectoryName(badName) != null,
            )
            assertFalse(
                "Expected confirm blocked for '$badName'",
                VisualExplorerUiPolicy.canConfirmCreateDirectory(
                    isRunning = false,
                    isInstalled = true,
                    canConnect = true,
                    skipShares = true,
                    selectedShare = null,
                    dirName = badName,
                ),
            )
        }

        // Even with valid name, confirmation stays locked while running / interactive / SMB root
        assertFalse(
            VisualExplorerUiPolicy.canConfirmCreateDirectory(
                isRunning = true,
                isInstalled = true,
                canConnect = true,
                skipShares = true,
                dirName = "loot",
            )
        )
        assertFalse(
            VisualExplorerUiPolicy.canConfirmCreateDirectory(
                isRunning = false,
                isInstalled = true,
                canConnect = true,
                skipShares = true,
                dirName = "loot",
                isInteractiveSessionRunning = true,
            )
        )
        assertFalse(
            VisualExplorerUiPolicy.canConfirmCreateDirectory(
                isRunning = false,
                isInstalled = true,
                canConnect = true,
                skipShares = false,
                selectedShare = null,
                dirName = "loot",
            )
        )

        // Display path formatting & pending context model
        assertEquals("~", VisualExplorerUiPolicy.formatRemoteCurrentDirectoryPath(true, null, emptyList()))
        assertEquals(
            "loot/notes",
            VisualExplorerUiPolicy.formatRemoteCurrentDirectoryPath(true, null, listOf("loot", "notes")),
        )
        assertEquals("public", VisualExplorerUiPolicy.formatRemoteCurrentDirectoryPath(false, "public", emptyList()))
        assertEquals(
            "public/sub/nested",
            VisualExplorerUiPolicy.formatRemoteCurrentDirectoryPath(false, "public", listOf("sub", "nested")),
        )
        var pending: PendingCreateDirectoryContext? = PendingCreateDirectoryContext(
            targetDisplayPath = VisualExplorerUiPolicy.formatRemoteCurrentDirectoryPath(
                skipShares = false,
                selectedShare = "public",
                currentPath = listOf("sub"),
            ),
            share = "public",
            pathSegments = listOf("sub"),
        )
        assertEquals("public/sub", pending?.targetDisplayPath)
        pending = null
        assertEquals(null, pending)
    }

    private fun resolveAssetsDir(): File {
        val candidates = listOf(
            File("src/main/assets"),
            File("app/src/main/assets"),
        )
        return candidates.firstOrNull(File::isDirectory)
            ?: error("Could not locate app/src/main/assets from ${File(".").absolutePath}")
    }

    private class FileAssetReader(private val root: File) : AssetReader {
        override fun readText(assetPath: String): String =
            File(root, assetPath).readText(Charsets.UTF_8)
    }
}

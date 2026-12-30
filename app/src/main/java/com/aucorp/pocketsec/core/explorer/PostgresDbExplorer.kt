package com.aucorp.pocketsec.core.explorer

import com.aucorp.pocketsec.core.ExecutionMode
import com.aucorp.pocketsec.core.execution.LogLine
import com.aucorp.pocketsec.core.execution.StreamType
import com.aucorp.pocketsec.core.execution.ToolExecutionGuard
import com.aucorp.pocketsec.domain.SafeCommandBuilder
import com.aucorp.pocketsec.domain.model.ToolManifest
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * Strict SQL identifier validator and double-quote escaper for PostgreSQL explorer queries.
 */
object PostgresIdentifierValidator {

    const val MAX_IDENTIFIER_LENGTH: Int = 128

    private val SINGLE_SEGMENT_REGEX = Regex("^[A-Za-z0-9_\$@#][A-Za-z0-9_\$@#-]{0,127}$")
    private val DATABASE_NAME_REGEX = Regex("^[A-Za-z0-9_.\$@#][A-Za-z0-9_.\$@#-]{0,127}$")

    fun isValidIdentifier(name: String): Boolean {
        if (name.isEmpty() || name.length > MAX_IDENTIFIER_LENGTH) return false
        if (name.startsWith("-")) return false
        if (name.any { it == '\u0000' || it == '\r' || it == '\n' || it.isISOControl() || it.isWhitespace() }) {
            return false
        }
        return SINGLE_SEGMENT_REGEX.matches(name)
    }

    fun isValidDatabaseName(name: String): Boolean {
        if (name.isEmpty() || name.length > MAX_IDENTIFIER_LENGTH) return false
        if (name.startsWith("-")) return false
        if (name.any { it == '\u0000' || it == '\r' || it == '\n' || it.isISOControl() || it.isWhitespace() }) {
            return false
        }
        return DATABASE_NAME_REGEX.matches(name)
    }

    fun requireValidIdentifier(name: String?, kind: String = "identifier"): String {
        return name?.takeIf { isValidIdentifier(it) }
            ?: throw IllegalArgumentException(
                "Invalid PostgreSQL $kind '${name.orEmpty()}': must be 1..$MAX_IDENTIFIER_LENGTH safe characters without leading '-', whitespace, '.', or control chars."
            )
    }

    fun requireValidDatabaseName(name: String?): String {
        return name?.takeIf { isValidDatabaseName(it) }
            ?: throw IllegalArgumentException(
                "Invalid PostgreSQL database '${name.orEmpty()}': must be 1..$MAX_IDENTIFIER_LENGTH safe characters without leading '-', whitespace, or control chars."
            )
    }

    fun quoteIdentifier(name: String): String {
        val valid = requireValidIdentifier(name)
        val escaped = valid.replace("\"", "\"\"")
        return "\"$escaped\""
    }

    fun escapeSqlLiteral(validatedIdentifier: String): String {
        val valid = requireValidIdentifier(validatedIdentifier)
        return valid.replace("'", "''")
    }

    /**
     * Parses a qualified PostgreSQL table name (`"schema.table"`) or unqualified `"table"`
     * (defaulting schema to `"public"`), strictly validating both segments.
     */
    fun parseQualifiedTable(qualified: String?): Pair<String, String> {
        val raw = qualified?.trim().orEmpty()
        require(raw.isNotEmpty()) { "PostgreSQL table name must not be blank." }
        val dotIndex = raw.indexOf('.')
        return if (dotIndex < 0) {
            "public" to requireValidIdentifier(raw, "table")
        } else {
            val schemaPart = raw.substring(0, dotIndex)
            val tablePart = raw.substring(dotIndex + 1)
            require('.' !in tablePart) {
                "Invalid PostgreSQL qualified table '$raw': expected 'schema.table'."
            }
            requireValidIdentifier(schemaPart, "schema") to requireValidIdentifier(tablePart, "table")
        }
    }

    fun isValidQualifiedTable(qualified: String): Boolean =
        runCatching { parseQualifiedTable(qualified) }.isSuccess
}

/**
 * Read-only exploration steps supported by [PostgresActionBuilder].
 */
enum class PostgresExplorerStep {
    LIST_DATABASES,
    LIST_TABLES,
    LIST_COLUMNS,
    PREVIEW_TABLE,
}

/**
 * Complete invocation bundle for a read-only PostgreSQL Explorer step, separating secret-bearing
 * environment variables (`PGPASSFILE`, `PGOPTIONS`) from argv and display preview strings.
 */
data class PostgresExplorerInvocation(
    val argv: List<String>,
    val extraEnvironment: Map<String, String>,
    val displayCommand: String,
)

/**
 * Builds injection-safe, non-hanging, transaction-read-only `psql` commands with `PGOPTIONS` and
 * optional `0600` [PgPassFileSidecar] environment propagation.
 */
object PostgresActionBuilder {

    const val READ_ONLY_PGOPTIONS: String = "-c default_transaction_read_only=on"

    private val NON_HANGING_TSV_FLAGS: List<String> = listOf(
        "-w",
        "-X",
        "-v",
        "ON_ERROR_STOP=1",
        "-A",
        "-F",
        "\t",
        "-P",
        "null=NULL",
        "-P",
        "footer=off",
    )

    fun buildInvocation(
        manifest: ToolManifest,
        baseValues: Map<String, Any?>,
        executionMode: ExecutionMode,
        step: PostgresExplorerStep,
        database: String? = null,
        table: String? = null,
        pgPassSidecar: PgPassFileSidecar? = null,
        hasPassword: Boolean = pgPassSidecar != null,
        isInstalled: (String) -> Boolean = { true },
    ): PostgresExplorerInvocation {
        ToolExecutionGuard.requireInstalled(manifest, isInstalled)
        require(manifest.id == "psql") {
            "PostgresActionBuilder only supports the 'psql' manifest (got '${manifest.id}')."
        }

        val filteredValues = LinkedHashMap<String, Any?>(baseValues.size + 1)
        for ((key, value) in baseValues) {
            if (key == "command") continue
            if (key == "database" && (step == PostgresExplorerStep.LIST_DATABASES || !database.isNullOrBlank())) {
                continue
            }
            filteredValues[key] = value
        }

        if (!database.isNullOrBlank()) {
            filteredValues["database"] = PostgresIdentifierValidator.requireValidDatabaseName(database.trim())
        }

        val baseArgv = SafeCommandBuilder.build(
            manifest = manifest,
            values = filteredValues,
            executionMode = executionMode,
        )

        val sql = buildReadOnlySql(step = step, table = table)
        val fullArgv = buildList(baseArgv.size + NON_HANGING_TSV_FLAGS.size + 3) {
            addAll(baseArgv)
            addAll(NON_HANGING_TSV_FLAGS)
            if (step != PostgresExplorerStep.PREVIEW_TABLE) {
                add("-t")
            }
            add("-c")
            add(sql)
        }

        val extraEnv = linkedMapOf("PGOPTIONS" to READ_ONLY_PGOPTIONS)
        if (pgPassSidecar != null) {
            extraEnv["PGPASSFILE"] = pgPassSidecar.guestFilePath
        }

        val readableCmd = fullArgv.joinToString(" ") { token ->
            if (token == "\t") "\\t" else token
        }
        val displayCmd = if (hasPassword) {
            PgPassFileSidecar.formatPreview(readableCmd)
        } else {
            readableCmd
        }

        return PostgresExplorerInvocation(
            argv = fullArgv,
            extraEnvironment = extraEnv.toMap(),
            displayCommand = displayCmd,
        )
    }

    private fun buildReadOnlySql(
        step: PostgresExplorerStep,
        table: String?,
    ): String = when (step) {
        PostgresExplorerStep.LIST_DATABASES ->
            "SELECT datname FROM pg_database WHERE datistemplate = false ORDER BY datname;"

        PostgresExplorerStep.LIST_TABLES ->
            "SELECT table_schema || '.' || table_name FROM information_schema.tables " +
                "WHERE table_schema NOT IN ('pg_catalog', 'information_schema') " +
                "ORDER BY table_schema, table_name;"

        PostgresExplorerStep.LIST_COLUMNS -> {
            val (schema, tbl) = PostgresIdentifierValidator.parseQualifiedTable(table)
            val escapedSchema = PostgresIdentifierValidator.escapeSqlLiteral(schema)
            val escapedTable = PostgresIdentifierValidator.escapeSqlLiteral(tbl)
            "SELECT column_name, data_type, is_nullable FROM information_schema.columns " +
                "WHERE table_schema = '$escapedSchema' AND table_name = '$escapedTable' " +
                "ORDER BY ordinal_position;"
        }

        PostgresExplorerStep.PREVIEW_TABLE -> {
            val (schema, tbl) = PostgresIdentifierValidator.parseQualifiedTable(table)
            val quotedSchema = PostgresIdentifierValidator.quoteIdentifier(schema)
            val quotedTable = PostgresIdentifierValidator.quoteIdentifier(tbl)
            "SELECT * FROM $quotedSchema.$quotedTable LIMIT ${DbExplorerCaps.MAX_ROWS};"
        }
    }
}

/**
 * Parses `psql -A -F \t -P footer=off` output into bounded, tool-agnostic [DbColumnInfo] /
 * [DbTablePreview] models on [Dispatchers.Default].
 */
object PostgresDelimitedParser {

    fun parseDatabases(lines: List<String>): List<String> {
        val result = LinkedHashSet<String>()
        for (rawLine in lines) {
            if (result.size >= DbExplorerCaps.MAX_DATABASES) break
            val cell = rawLine.trim()
            if (cell.isEmpty() || cell.equals("datname", ignoreCase = true)) continue
            if (PostgresIdentifierValidator.isValidDatabaseName(cell)) {
                result.add(cell)
            }
        }
        return result.toList()
    }

    suspend fun parseDatabasesAsync(
        lines: List<String>,
        dispatcher: CoroutineDispatcher = Dispatchers.Default,
    ): List<String> = withContext(dispatcher) {
        parseDatabases(lines)
    }

    suspend fun parseDatabasesFromLogLinesAsync(
        lines: List<LogLine>,
        dispatcher: CoroutineDispatcher = Dispatchers.Default,
    ): List<String> = withContext(dispatcher) {
        parseDatabases(stdoutLines(lines))
    }

    fun parseTables(lines: List<String>): List<String> {
        val result = LinkedHashSet<String>()
        for (rawLine in lines) {
            if (result.size >= DbExplorerCaps.MAX_TABLES) break
            val cell = rawLine.trim()
            if (cell.isEmpty() || cell.equals("?column?", ignoreCase = true)) continue
            if (PostgresIdentifierValidator.isValidQualifiedTable(cell)) {
                result.add(cell)
            }
        }
        return result.toList()
    }

    suspend fun parseTablesAsync(
        lines: List<String>,
        dispatcher: CoroutineDispatcher = Dispatchers.Default,
    ): List<String> = withContext(dispatcher) {
        parseTables(lines)
    }

    suspend fun parseTablesFromLogLinesAsync(
        lines: List<LogLine>,
        dispatcher: CoroutineDispatcher = Dispatchers.Default,
    ): List<String> = withContext(dispatcher) {
        parseTables(stdoutLines(lines))
    }

    fun parseColumns(lines: List<String>): List<DbColumnInfo> {
        val columns = ArrayList<DbColumnInfo>()
        for (rawLine in lines) {
            if (columns.size >= DbExplorerCaps.MAX_COLUMNS) break
            if (rawLine.isBlank()) continue
            val parts = rawLine.split('\t', limit = 4)
            if (parts.size < 2) continue
            val rawName = parts[0].trim()
            if (rawName.isEmpty()) continue
            if (rawName.equals("column_name", ignoreCase = true) &&
                parts[1].trim().equals("data_type", ignoreCase = true)
            ) {
                continue
            }
            val (name, _) = boundCell(rawName)
            val (type, _) = boundCell(parts[1].trim())
            val nullable = parts.getOrNull(2)?.trim()?.let { flag ->
                when {
                    flag.equals("YES", ignoreCase = true) -> true
                    flag.equals("NO", ignoreCase = true) -> false
                    else -> null
                }
            }
            columns.add(
                DbColumnInfo(
                    name = name,
                    type = type,
                    nullable = nullable,
                    key = "",
                )
            )
        }
        return columns.toList()
    }

    suspend fun parseColumnsAsync(
        lines: List<String>,
        dispatcher: CoroutineDispatcher = Dispatchers.Default,
    ): List<DbColumnInfo> = withContext(dispatcher) {
        parseColumns(lines)
    }

    suspend fun parseColumnsFromLogLinesAsync(
        lines: List<LogLine>,
        dispatcher: CoroutineDispatcher = Dispatchers.Default,
    ): List<DbColumnInfo> = withContext(dispatcher) {
        parseColumns(stdoutLines(lines))
    }

    fun parseTablePreview(
        lines: List<String>,
        database: String?,
        table: String,
    ): DbTablePreview {
        val nonBlank = lines.filter { it.isNotBlank() }
        if (nonBlank.isEmpty()) {
            return DbTablePreview(
                database = database,
                table = table,
                headers = emptyList(),
                rows = emptyList(),
                truncated = false,
            )
        }

        var truncated = false
        val rawHeaders = nonBlank.first().split('\t', limit = DbExplorerCaps.MAX_COLUMNS + 1)
        if (rawHeaders.size > DbExplorerCaps.MAX_COLUMNS) {
            truncated = true
        }
        val headerLimit = minOf(rawHeaders.size, DbExplorerCaps.MAX_COLUMNS)
        val headers = ArrayList<String>(headerLimit)
        for (c in 0 until headerLimit) {
            val (bounded, cut) = boundCell(rawHeaders[c])
            if (cut) truncated = true
            headers.add(bounded)
        }

        val rows = ArrayList<List<String>>()
        for (idx in 1 until nonBlank.size) {
            if (rows.size >= DbExplorerCaps.MAX_ROWS) {
                truncated = true
                break
            }
            val rawCells = nonBlank[idx].split('\t', limit = DbExplorerCaps.MAX_COLUMNS + 1)
            if (rawCells.size > DbExplorerCaps.MAX_COLUMNS) {
                truncated = true
            }
            val colLimit = minOf(rawCells.size, DbExplorerCaps.MAX_COLUMNS)
            val row = ArrayList<String>(colLimit)
            for (c in 0 until colLimit) {
                val (bounded, cut) = boundCell(rawCells[c])
                if (cut) truncated = true
                row.add(bounded)
            }
            rows.add(row.toList())
        }

        return DbTablePreview(
            database = database,
            table = table,
            headers = headers.toList(),
            rows = rows.toList(),
            truncated = truncated,
        )
    }

    suspend fun parseTablePreviewAsync(
        lines: List<String>,
        database: String?,
        table: String,
        dispatcher: CoroutineDispatcher = Dispatchers.Default,
    ): DbTablePreview = withContext(dispatcher) {
        parseTablePreview(lines = lines, database = database, table = table)
    }

    suspend fun parseTablePreviewFromLogLinesAsync(
        lines: List<LogLine>,
        database: String?,
        table: String,
        dispatcher: CoroutineDispatcher = Dispatchers.Default,
    ): DbTablePreview = withContext(dispatcher) {
        parseTablePreview(lines = stdoutLines(lines), database = database, table = table)
    }

    private fun stdoutLines(lines: List<LogLine>): List<String> =
        lines.asSequence().filter { it.stream == StreamType.STDOUT }.map { it.text }.toList()

    private fun boundCell(value: String): Pair<String, Boolean> {
        return if (value.length > DbExplorerCaps.MAX_CELL_CHARS) {
            (value.take(DbExplorerCaps.MAX_CELL_CHARS - 1) + "…") to true
        } else {
            value to false
        }
    }
}

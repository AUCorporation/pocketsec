package com.aucorp.pocketsec.core.explorer

import com.aucorp.pocketsec.core.ExecutionMode
import com.aucorp.pocketsec.core.execution.LogLine
import com.aucorp.pocketsec.core.execution.StreamType
import com.aucorp.pocketsec.domain.SafeCommandBuilder
import com.aucorp.pocketsec.domain.model.ToolManifest
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * Strict SQL identifier validator and backtick quoter for MariaDB/MySQL explorer queries.
 */
object MariaDbIdentifierValidator {

    const val MAX_IDENTIFIER_LENGTH: Int = 128

    private val IDENTIFIER_REGEX = Regex("^[A-Za-z0-9_.\$@][A-Za-z0-9_.\$@-]{0,127}$")

    fun isValidIdentifier(name: String): Boolean {
        if (name.isEmpty() || name.length > MAX_IDENTIFIER_LENGTH) return false
        if (name.startsWith("-")) return false
        if (name.any { it == '\u0000' || it == '\r' || it == '\n' || it.isISOControl() || it.isWhitespace() }) {
            return false
        }
        return IDENTIFIER_REGEX.matches(name)
    }

    fun requireValidIdentifier(name: String?, kind: String = "identifier"): String {
        return name?.takeIf { isValidIdentifier(it) }
            ?: throw IllegalArgumentException(
                "Invalid MariaDB $kind '${name.orEmpty()}': must be 1..$MAX_IDENTIFIER_LENGTH safe characters without leading '-', whitespace, or control chars."
            )
    }

    fun quoteIdentifier(name: String): String {
        val valid = requireValidIdentifier(name)
        val escaped = valid.replace("`", "``")
        return "`$escaped`"
    }
}

/**
 * Read-only exploration steps supported by [MariaDbActionBuilder].
 */
enum class MariaDbExplorerStep {
    LIST_DATABASES,
    LIST_TABLES,
    LIST_COLUMNS,
    PREVIEW_TABLE,
}

/**
 * Builds injection-safe, read-only `mariadb --batch -e ...` argv vectors using [SafeCommandBuilder]
 * and optional `0600` [MariaDbCredentialSidecar] injection.
 */
object MariaDbActionBuilder {

    private val STRIPPED_EXPLORER_PARAM_IDS: Set<String> = setOf("query", "database")

    fun buildCommand(
        manifest: ToolManifest,
        baseValues: Map<String, Any?>,
        executionMode: ExecutionMode,
        step: MariaDbExplorerStep,
        database: String? = null,
        table: String? = null,
        credentialSidecar: MariaDbCredentialSidecar? = null,
    ): List<String> {
        require(manifest.id == "mariadb") {
            "MariaDbActionBuilder only supports the 'mariadb' manifest (got '${manifest.id}')."
        }

        val filteredValues = LinkedHashMap<String, Any?>(baseValues.size)
        for ((key, value) in baseValues) {
            if (key !in STRIPPED_EXPLORER_PARAM_IDS) {
                filteredValues[key] = value
            }
        }

        val baseArgv = SafeCommandBuilder.build(
            manifest = manifest,
            values = filteredValues,
            executionMode = executionMode,
        )

        val withCreds = credentialSidecar?.injectIntoArgv(baseArgv) ?: baseArgv
        val sql = buildReadOnlySql(step, database, table)
        return withCreds + listOf("--batch", "-e", sql)
    }

    /**
     * Formats a safe display preview command with `[redacted credential file]` when [hasPassword] is true.
     */
    fun buildDisplayCommand(
        manifest: ToolManifest,
        baseValues: Map<String, Any?>,
        executionMode: ExecutionMode,
        step: MariaDbExplorerStep,
        database: String? = null,
        table: String? = null,
        hasPassword: Boolean = false,
    ): String {
        val rawArgv = buildCommand(
            manifest = manifest,
            baseValues = baseValues,
            executionMode = executionMode,
            step = step,
            database = database,
            table = table,
            credentialSidecar = null,
        )
        val previewArgv = if (hasPassword) {
            MariaDbCredentialSidecar.formatPreviewArgv(rawArgv)
        } else {
            rawArgv
        }
        return previewArgv.joinToString(" ")
    }

    private fun buildReadOnlySql(
        step: MariaDbExplorerStep,
        database: String?,
        table: String?,
    ): String = when (step) {
        MariaDbExplorerStep.LIST_DATABASES -> "SHOW DATABASES;"

        MariaDbExplorerStep.LIST_TABLES -> {
            val quotedDb = MariaDbIdentifierValidator.quoteIdentifier(
                MariaDbIdentifierValidator.requireValidIdentifier(database, "database")
            )
            "SHOW TABLES FROM $quotedDb;"
        }

        MariaDbExplorerStep.LIST_COLUMNS -> {
            val quotedDb = MariaDbIdentifierValidator.quoteIdentifier(
                MariaDbIdentifierValidator.requireValidIdentifier(database, "database")
            )
            val quotedTable = MariaDbIdentifierValidator.quoteIdentifier(
                MariaDbIdentifierValidator.requireValidIdentifier(table, "table")
            )
            "SHOW COLUMNS FROM $quotedDb.$quotedTable;"
        }

        MariaDbExplorerStep.PREVIEW_TABLE -> {
            val quotedDb = MariaDbIdentifierValidator.quoteIdentifier(
                MariaDbIdentifierValidator.requireValidIdentifier(database, "database")
            )
            val quotedTable = MariaDbIdentifierValidator.quoteIdentifier(
                MariaDbIdentifierValidator.requireValidIdentifier(table, "table")
            )
            "SELECT * FROM $quotedDb.$quotedTable LIMIT ${DbExplorerCaps.MAX_ROWS};"
        }
    }
}

/**
 * Parses MariaDB `--batch` TSV output (`\t`-delimited rows with backslash cell escapes) into
 * bounded, tool-agnostic [DbExplorerModels][DbColumnInfo] results.
 */
object MariaDbBatchParser {

    fun parseDatabasesFromLogLines(lines: List<LogLine>): List<String> =
        parseDatabases(lines.asSequence().filter { it.stream == StreamType.STDOUT }.map { it.text }.toList())

    suspend fun parseDatabasesFromLogLinesAsync(
        lines: List<LogLine>,
        dispatcher: CoroutineDispatcher = Dispatchers.Default,
    ): List<String> = withContext(dispatcher) {
        parseDatabasesFromLogLines(lines)
    }

    fun parseTablesFromLogLines(lines: List<LogLine>): List<String> =
        parseTables(lines.asSequence().filter { it.stream == StreamType.STDOUT }.map { it.text }.toList())

    suspend fun parseTablesFromLogLinesAsync(
        lines: List<LogLine>,
        dispatcher: CoroutineDispatcher = Dispatchers.Default,
    ): List<String> = withContext(dispatcher) {
        parseTablesFromLogLines(lines)
    }

    fun parseColumnsFromLogLines(lines: List<LogLine>): List<DbColumnInfo> =
        parseColumns(lines.asSequence().filter { it.stream == StreamType.STDOUT }.map { it.text }.toList())

    suspend fun parseColumnsFromLogLinesAsync(
        lines: List<LogLine>,
        dispatcher: CoroutineDispatcher = Dispatchers.Default,
    ): List<DbColumnInfo> = withContext(dispatcher) {
        parseColumnsFromLogLines(lines)
    }

    fun parsePreviewFromLogLines(
        lines: List<LogLine>,
        database: String?,
        table: String,
    ): DbTablePreview = parsePreview(
        lines = lines.asSequence().filter { it.stream == StreamType.STDOUT }.map { it.text }.toList(),
        database = database,
        table = table,
    )

    suspend fun parsePreviewFromLogLinesAsync(
        lines: List<LogLine>,
        database: String?,
        table: String,
        dispatcher: CoroutineDispatcher = Dispatchers.Default,
    ): DbTablePreview = withContext(dispatcher) {
        parsePreviewFromLogLines(lines = lines, database = database, table = table)
    }

    fun parseDatabases(lines: List<String>): List<String> {
        val nonBlank = lines.filter { it.isNotBlank() }
        if (nonBlank.isEmpty()) return emptyList()

        val startIndex = if (nonBlank.first().trim().equals("Database", ignoreCase = true)) 1 else 0
        val result = LinkedHashSet<String>()
        for (idx in startIndex until nonBlank.size) {
            if (result.size >= DbExplorerCaps.MAX_DATABASES) break
            val cell = splitAndUnescapeRow(nonBlank[idx], maxCols = 1).firstOrNull()?.trim().orEmpty()
            if (MariaDbIdentifierValidator.isValidIdentifier(cell)) {
                result.add(cell)
            }
        }
        return result.toList()
    }

    fun parseTables(lines: List<String>): List<String> {
        val nonBlank = lines.filter { it.isNotBlank() }
        if (nonBlank.isEmpty()) return emptyList()

        val firstTrimmed = nonBlank.first().trim()
        val startIndex = if (
            firstTrimmed.startsWith("Tables_in_", ignoreCase = true) ||
            firstTrimmed.equals("Table", ignoreCase = true) ||
            firstTrimmed.equals("Tables", ignoreCase = true)
        ) {
            1
        } else {
            0
        }

        val result = LinkedHashSet<String>()
        for (idx in startIndex until nonBlank.size) {
            if (result.size >= DbExplorerCaps.MAX_TABLES) break
            val cell = splitAndUnescapeRow(nonBlank[idx], maxCols = 1).firstOrNull()?.trim().orEmpty()
            if (MariaDbIdentifierValidator.isValidIdentifier(cell)) {
                result.add(cell)
            }
        }
        return result.toList()
    }

    fun parseColumns(lines: List<String>): List<DbColumnInfo> {
        val nonBlank = lines.filter { it.isNotBlank() }
        if (nonBlank.isEmpty()) return emptyList()

        val firstCols = splitAndUnescapeRow(nonBlank.first(), maxCols = 6)
        val hasHeader = firstCols.size >= 2 &&
            firstCols[0].trim().equals("Field", ignoreCase = true) &&
            firstCols[1].trim().equals("Type", ignoreCase = true)
        val startIndex = if (hasHeader) 1 else 0

        val result = ArrayList<DbColumnInfo>()
        for (idx in startIndex until nonBlank.size) {
            if (result.size >= DbExplorerCaps.MAX_COLUMNS) break
            val cells = splitAndUnescapeRow(nonBlank[idx], maxCols = 6)
            if (cells.size < 2) continue
            val (name, _) = boundCell(cells[0].trim())
            if (name.isEmpty()) continue
            val (type, _) = boundCell(cells[1].trim())
            val nullable = cells.getOrNull(2)?.trim()?.let { rawNull ->
                when {
                    rawNull.equals("YES", ignoreCase = true) -> true
                    rawNull.equals("NO", ignoreCase = true) -> false
                    else -> null
                }
            }
            val (key, _) = boundCell(cells.getOrNull(3)?.trim().orEmpty())
            result.add(
                DbColumnInfo(
                    name = name,
                    type = type,
                    nullable = nullable,
                    key = key,
                )
            )
        }
        return result.toList()
    }

    fun parsePreview(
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
        val rawHeaders = splitAndUnescapeRow(nonBlank.first(), maxCols = DbExplorerCaps.MAX_COLUMNS + 1)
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
            val rawCells = splitAndUnescapeRow(nonBlank[idx], maxCols = DbExplorerCaps.MAX_COLUMNS + 1)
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

    internal fun unescapeBatchCell(rawCell: String): String {
        if ('\\' !in rawCell) return rawCell
        val sb = StringBuilder(rawCell.length)
        var i = 0
        while (i < rawCell.length) {
            val ch = rawCell[i]
            if (ch == '\\' && i + 1 < rawCell.length) {
                when (val next = rawCell[i + 1]) {
                    't' -> sb.append('\t')
                    'n' -> sb.append('\n')
                    'r' -> sb.append('\r')
                    '\\' -> sb.append('\\')
                    '0' -> Unit
                    else -> {
                        sb.append('\\')
                        sb.append(next)
                    }
                }
                i += 2
            } else {
                sb.append(ch)
                i += 1
            }
        }
        return sb.toString()
    }

    private fun splitAndUnescapeRow(rawLine: String, maxCols: Int): List<String> {
        val parts = rawLine.split('\t', limit = maxCols + 1)
        val count = minOf(parts.size, maxCols)
        val cells = ArrayList<String>(count)
        for (i in 0 until count) {
            cells.add(unescapeBatchCell(parts[i]))
        }
        return cells
    }

    private fun boundCell(value: String): Pair<String, Boolean> {
        return if (value.length > DbExplorerCaps.MAX_CELL_CHARS) {
            (value.take(DbExplorerCaps.MAX_CELL_CHARS - 1) + "…") to true
        } else {
            value to false
        }
    }
}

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
 * Strict validator for SQL database and table identifiers passed to sqlmap (`-D` / `-T`),
 * preventing option injection (`-...`), whitespace splitting, shell metacharacters, and oversized args.
 */
object SqlmapGuidedValidator {

    const val MAX_IDENTIFIER_LENGTH: Int = 128

    private val IDENTIFIER_REGEX = Regex("^[A-Za-z0-9_.\$@#][A-Za-z0-9_.\$@#-]{0,127}$")

    fun isValidIdentifier(name: String): Boolean {
        if (name.isEmpty() || name.length > MAX_IDENTIFIER_LENGTH) return false
        if (name.startsWith("-")) return false
        if (name.any { it == '\u0000' || it == '\r' || it == '\n' || it.isISOControl() || it.isWhitespace() }) {
            return false
        }
        return IDENTIFIER_REGEX.matches(name)
    }

    fun requireValidIdentifier(name: String?, kind: String = "identifier"): String {
        val candidate = name?.takeIf { isValidIdentifier(it) }
            ?: throw IllegalArgumentException(
                "Invalid sqlmap $kind '${name.orEmpty()}': must match safe identifier rules without leading '-', whitespace, or control chars."
            )
        return candidate
    }
}

/**
 * Guided enumeration action steps supported by [SqlmapGuidedActionBuilder].
 */
enum class SqlmapGuidedStep {
    LIST_DATABASES,
    LIST_TABLES,
    LIST_COLUMNS,
    DUMP_PREVIEW,
}

/**
 * Column metadata parsed from `sqlmap -D <db> -T <table> --columns`.
 */
data class SqlmapColumn(
    val name: String,
    val type: String,
)

/**
 * Bounded preview rows parsed from `sqlmap -D <db> -T <table> --dump --start 1 --stop 20`.
 */
data class SqlmapDumpTable(
    val database: String?,
    val table: String?,
    val headers: List<String>,
    val rows: List<List<String>>,
    val truncated: Boolean,
)

/**
 * Structured sqlmap enumeration result parsed from stdout lines.
 */
data class SqlmapGuidedParseResult(
    val databases: List<String>,
    val tablesByDb: Map<String, List<String>>,
    val columnsByTable: Map<String, List<SqlmapColumn>>,
    val dumpTable: SqlmapDumpTable?,
)

/**
 * Parses real `sqlmap` stdout output for `--dbs`, `--tables`, `--columns`, and bounded `--dump`
 * into safe, bounded models while filtering invalid database/table identifiers.
 */
object SqlmapGuidedExplorerParser {

    const val MAX_DATABASES: Int = 200
    const val MAX_TABLES: Int = 500
    const val MAX_COLUMNS: Int = 200
    const val MAX_DUMP_ROWS: Int = 20
    const val MAX_DUMP_COLUMNS: Int = 50
    const val MAX_CELL_CHARS: Int = 256

    /**
     * Builds a collision-free map key for [SqlmapGuidedParseResult.columnsByTable].
     * Uses `:` (disallowed by [SqlmapGuidedValidator]) so identifiers containing `.` never collide.
     */
    fun tableKey(database: String?, table: String): String =
        if (database.isNullOrBlank()) table else "$database:$table"

    private val AVAILABLE_DBS_REGEX = Regex("""^available databases\s*\[\d+\]:$""", RegexOption.IGNORE_CASE)
    private val BULLET_ENTRY_REGEX = Regex("""^\[\*\]\s+(.+)$""")
    private val DATABASE_HEADER_REGEX = Regex("""^Database:\s+(.+)$""")
    private val TABLE_HEADER_REGEX = Regex("""^Table:\s+(.+)$""")
    private val COLUMNS_HINT_REGEX = Regex("""^\[\d+\s+columns?\]$""", RegexOption.IGNORE_CASE)
    private val ENTRIES_HINT_REGEX = Regex("""^\[(\d+)\s+entr(?:y|ies)\]$""", RegexOption.IGNORE_CASE)
    private val TABLES_HINT_REGEX = Regex("""^\[\d+\s+tables?\]$""", RegexOption.IGNORE_CASE)
    private val ASCII_BORDER_REGEX = Regex("""^\+(?:-+\+)+$""")

    fun parseText(rawOutput: String): SqlmapGuidedParseResult {
        if (rawOutput.isBlank()) {
            return SqlmapGuidedParseResult(
                databases = emptyList(),
                tablesByDb = emptyMap(),
                columnsByTable = emptyMap(),
                dumpTable = null,
            )
        }
        return parse(rawOutput.lineSequence().toList())
    }

    fun parseLogLines(lines: List<LogLine>): SqlmapGuidedParseResult {
        val stdoutTexts = lines
            .asSequence()
            .filter { it.stream == StreamType.STDOUT }
            .map { it.text }
            .toList()
        return parse(stdoutTexts)
    }

    suspend fun parseLogLinesAsync(
        lines: List<LogLine>,
        dispatcher: CoroutineDispatcher = Dispatchers.Default,
    ): SqlmapGuidedParseResult = withContext(dispatcher) {
        parseLogLines(lines)
    }

    fun parse(lines: List<String>): SqlmapGuidedParseResult {
        if (lines.isEmpty()) {
            return SqlmapGuidedParseResult(
                databases = emptyList(),
                tablesByDb = emptyMap(),
                columnsByTable = emptyMap(),
                dumpTable = null,
            )
        }

        val databases = LinkedHashSet<String>()
        val tablesByDb = LinkedHashMap<String, LinkedHashSet<String>>()
        val columnsByTable = LinkedHashMap<String, ArrayList<SqlmapColumn>>()
        var latestDumpTable: SqlmapDumpTable? = null

        var inDatabasesBlock = false
        var currentDb: String? = null
        var currentTable: String? = null
        var sawColumnsHint = false
        var sawTablesHint = false
        var reportedEntriesCount: Int? = null

        var idx = 0
        while (idx < lines.size) {
            val trimmed = lines[idx].trim()

            if (trimmed.isEmpty()) {
                inDatabasesBlock = false
                idx += 1
                continue
            }

            if (AVAILABLE_DBS_REGEX.matches(trimmed)) {
                inDatabasesBlock = true
                idx += 1
                continue
            }

            if (inDatabasesBlock) {
                val bulletMatch = BULLET_ENTRY_REGEX.matchEntire(trimmed)
                if (bulletMatch != null) {
                    val db = bulletMatch.groupValues[1].trim()
                    if (databases.size < MAX_DATABASES && SqlmapGuidedValidator.isValidIdentifier(db)) {
                        databases.add(db)
                    }
                    idx += 1
                    continue
                } else {
                    inDatabasesBlock = false
                }
            }

            val dbHeaderMatch = DATABASE_HEADER_REGEX.matchEntire(trimmed)
            if (dbHeaderMatch != null) {
                val candidateDb = dbHeaderMatch.groupValues[1].trim()
                currentDb = candidateDb.takeIf { SqlmapGuidedValidator.isValidIdentifier(it) }
                currentTable = null
                sawColumnsHint = false
                sawTablesHint = false
                reportedEntriesCount = null
                idx += 1
                continue
            }

            val tableHeaderMatch = TABLE_HEADER_REGEX.matchEntire(trimmed)
            if (tableHeaderMatch != null) {
                val candidateTable = tableHeaderMatch.groupValues[1].trim()
                currentTable = candidateTable.takeIf { SqlmapGuidedValidator.isValidIdentifier(it) }
                sawColumnsHint = false
                sawTablesHint = false
                reportedEntriesCount = null
                idx += 1
                continue
            }

            if (COLUMNS_HINT_REGEX.matches(trimmed)) {
                sawColumnsHint = true
                sawTablesHint = false
                reportedEntriesCount = null
                idx += 1
                continue
            }

            if (TABLES_HINT_REGEX.matches(trimmed)) {
                sawTablesHint = true
                sawColumnsHint = false
                reportedEntriesCount = null
                idx += 1
                continue
            }

            val entriesHintMatch = ENTRIES_HINT_REGEX.matchEntire(trimmed)
            if (entriesHintMatch != null) {
                reportedEntriesCount = entriesHintMatch.groupValues[1].toIntOrNull()
                sawColumnsHint = false
                sawTablesHint = false
                idx += 1
                continue
            }

            if (ASCII_BORDER_REGEX.matches(trimmed)) {
                val parsedBox = consumeAsciiTableBox(lines, idx)
                idx = parsedBox.nextIndex

                val activeDb = currentDb
                val activeTable = currentTable

                if (activeDb != null && activeTable == null && (sawTablesHint || parsedBox.sections.size == 1)) {
                    // Step 2: Single-column tables listing box under `Database: <db>`.
                    val bucket = tablesByDb.getOrPut(activeDb) { LinkedHashSet() }
                    val candidateRows = if (parsedBox.sections.size >= 2) {
                        parsedBox.sections.drop(1).flatten()
                    } else {
                        parsedBox.sections.firstOrNull().orEmpty()
                    }
                    for (row in candidateRows) {
                        if (row.size != 1) continue
                        val tableName = row[0].trim()
                        if (bucket.size < MAX_TABLES && SqlmapGuidedValidator.isValidIdentifier(tableName)) {
                            bucket.add(tableName)
                        }
                    }
                    sawTablesHint = false
                } else if (activeTable != null && parsedBox.sections.isNotEmpty()) {
                    val headerRow = parsedBox.sections.first().firstOrNull().orEmpty()
                    val dataRows = if (parsedBox.sections.size >= 2) {
                        parsedBox.sections.drop(1).flatten()
                    } else {
                        emptyList()
                    }

                    val isColumnsBox = sawColumnsHint ||
                        (reportedEntriesCount == null &&
                            headerRow.size == 2 &&
                            headerRow[0].equals("Column", ignoreCase = true) &&
                            headerRow[1].equals("Type", ignoreCase = true))

                    if (isColumnsBox) {
                        val colList = columnsByTable.getOrPut(tableKey(activeDb, activeTable)) { ArrayList() }
                        for (row in dataRows) {
                            if (row.size < 2 || colList.size >= MAX_COLUMNS) continue
                            val (colName, _) = boundCell(row[0].trim())
                            val (colType, _) = boundCell(row[1].trim())
                            if (colName.isNotEmpty()) {
                                colList.add(SqlmapColumn(name = colName, type = colType))
                            }
                        }
                    } else if (headerRow.isNotEmpty()) {
                        var truncated = false
                        val cappedHeaders = ArrayList<String>(minOf(headerRow.size, MAX_DUMP_COLUMNS))
                        if (headerRow.size > MAX_DUMP_COLUMNS) {
                            truncated = true
                        }
                        for (colIdx in 0 until minOf(headerRow.size, MAX_DUMP_COLUMNS)) {
                            val (boundedHeader, wasCut) = boundCell(headerRow[colIdx])
                            if (wasCut) truncated = true
                            cappedHeaders.add(boundedHeader)
                        }

                        val cappedRows = ArrayList<List<String>>(minOf(dataRows.size, MAX_DUMP_ROWS))
                        for (row in dataRows) {
                            if (cappedRows.size < MAX_DUMP_ROWS) {
                                if (row.size > MAX_DUMP_COLUMNS) {
                                    truncated = true
                                }
                                val colLimit = minOf(row.size, MAX_DUMP_COLUMNS)
                                val boundedRow = ArrayList<String>(colLimit)
                                for (colIdx in 0 until colLimit) {
                                    val (boundedCell, wasCut) = boundCell(row[colIdx])
                                    if (wasCut) truncated = true
                                    boundedRow.add(boundedCell)
                                }
                                cappedRows.add(boundedRow.toList())
                            } else {
                                truncated = true
                                break
                            }
                        }
                        if (reportedEntriesCount != null && reportedEntriesCount > cappedRows.size) {
                            truncated = true
                        }
                        latestDumpTable = SqlmapDumpTable(
                            database = activeDb,
                            table = activeTable,
                            headers = cappedHeaders.toList(),
                            rows = cappedRows.toList(),
                            truncated = truncated,
                        )
                    }
                    sawColumnsHint = false
                    reportedEntriesCount = null
                }
                continue
            }

            idx += 1
        }

        return SqlmapGuidedParseResult(
            databases = databases.toList(),
            tablesByDb = tablesByDb.mapValues { (_, v) -> v.toList() },
            columnsByTable = columnsByTable.mapValues { (_, v) -> v.toList() },
            dumpTable = latestDumpTable,
        )
    }

    private data class AsciiTableBox(
        val sections: List<List<List<String>>>,
        val nextIndex: Int,
    )

    private fun consumeAsciiTableBox(lines: List<String>, startIndex: Int): AsciiTableBox {
        val sections = ArrayList<MutableList<List<String>>>()
        var currentSection: MutableList<List<String>>? = null
        var idx = startIndex

        while (idx < lines.size) {
            val trimmed = lines[idx].trim()
            if (ASCII_BORDER_REGEX.matches(trimmed)) {
                if (currentSection != null && currentSection.isNotEmpty()) {
                    sections.add(currentSection)
                }
                currentSection = ArrayList()
                idx += 1
                continue
            }
            if (trimmed.startsWith("|") && trimmed.endsWith("|") && trimmed.length >= 2) {
                val cells = parsePipeRow(trimmed)
                if (currentSection == null) {
                    currentSection = ArrayList()
                }
                currentSection.add(cells)
                idx += 1
                continue
            }
            break
        }

        if (currentSection != null && currentSection.isNotEmpty()) {
            sections.add(currentSection)
        }

        return AsciiTableBox(
            sections = sections,
            nextIndex = maxOf(idx, startIndex + 1),
        )
    }

    private fun parsePipeRow(trimmedLine: String): List<String> {
        val inner = trimmedLine.substring(1, trimmedLine.length - 1)
        return inner.split('|', limit = MAX_DUMP_COLUMNS + 2).map { it.trim() }
    }

    private fun boundCell(value: String): Pair<String, Boolean> {
        return if (value.length > MAX_CELL_CHARS) {
            (value.take(MAX_CELL_CHARS - 1) + "…") to true
        } else {
            value to false
        }
    }
}

/**
 * Builds injection-safe, strictly validated `sqlmap` argv arrays for guided database exploration
 * (`--dbs`, `-D <db> --tables`, `-D <db> -T <table> --columns`, `-D <db> -T <table> --dump --start 1 --stop 20`).
 */
object SqlmapGuidedActionBuilder {

    const val DUMP_START_ROW: Int = 1
    const val DUMP_STOP_ROW: Int = 20

    private val CONFLICTING_ENUM_PARAM_IDS: Set<String> = setOf(
        "dbs",
        "tables",
        "current_db",
        "dump_all",
    )

    fun buildCommand(
        manifest: ToolManifest,
        baseValues: Map<String, Any?>,
        executionMode: ExecutionMode,
        step: SqlmapGuidedStep,
        database: String? = null,
        table: String? = null,
    ): List<String> {
        require(manifest.id == "sqlmap") {
            "SqlmapGuidedActionBuilder only supports the 'sqlmap' manifest (got '${manifest.id}')."
        }

        val sanitizedValues = LinkedHashMap<String, Any?>(baseValues.size + 1)
        for ((key, value) in baseValues) {
            if (key !in CONFLICTING_ENUM_PARAM_IDS) {
                sanitizedValues[key] = value
            }
        }
        sanitizedValues["batch"] = true

        val baseArgv = SafeCommandBuilder.build(
            manifest = manifest,
            values = sanitizedValues,
            executionMode = executionMode,
        )

        val stepArgs = when (step) {
            SqlmapGuidedStep.LIST_DATABASES -> listOf("--dbs")

            SqlmapGuidedStep.LIST_TABLES -> {
                val validDb = SqlmapGuidedValidator.requireValidIdentifier(database, "database")
                listOf("-D", validDb, "--tables")
            }

            SqlmapGuidedStep.LIST_COLUMNS -> {
                val validDb = SqlmapGuidedValidator.requireValidIdentifier(database, "database")
                val validTable = SqlmapGuidedValidator.requireValidIdentifier(table, "table")
                listOf("-D", validDb, "-T", validTable, "--columns")
            }

            SqlmapGuidedStep.DUMP_PREVIEW -> {
                val validDb = SqlmapGuidedValidator.requireValidIdentifier(database, "database")
                val validTable = SqlmapGuidedValidator.requireValidIdentifier(table, "table")
                listOf(
                    "-D",
                    validDb,
                    "-T",
                    validTable,
                    "--dump",
                    "--start",
                    DUMP_START_ROW.toString(),
                    "--stop",
                    DUMP_STOP_ROW.toString(),
                )
            }
        }

        return baseArgv + stepArgs
    }
}

package com.aucorp.pocketsec.core.explorer

import com.aucorp.pocketsec.core.execution.LogLine
import com.aucorp.pocketsec.core.execution.StreamType
import com.aucorp.pocketsec.core.execution.ToolExecutionGuard
import com.aucorp.pocketsec.domain.model.InputFormat
import com.aucorp.pocketsec.domain.model.ToolManifest
import com.aucorp.pocketsec.domain.validator.InputValidator
import com.aucorp.pocketsec.domain.validator.ValidationResult
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull

/**
 * Strict SQL identifier validator and double-quote escaper for SQLite explorer queries.
 */
object SqliteIdentifierValidator {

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
        return name?.takeIf { isValidIdentifier(it) }
            ?: throw IllegalArgumentException(
                "Invalid SQLite $kind '${name.orEmpty()}': must be 1..$MAX_IDENTIFIER_LENGTH safe characters without leading '-', whitespace, or control chars."
            )
    }

    fun quoteIdentifier(name: String): String {
        val valid = requireValidIdentifier(name)
        val escaped = valid.replace("\"", "\"\"")
        return "\"$escaped\""
    }
}

/**
 * Read-only exploration steps supported by [SqliteActionBuilder].
 */
enum class SqliteExplorerStep {
    LIST_DATABASES,
    LIST_TABLES,
    LIST_COLUMNS,
    PREVIEW_TABLE,
}

/**
 * Builds injection-safe, strictly read-only `sqlite3 -readonly -json <db_file> <sql>` argv arrays.
 */
object SqliteActionBuilder {

    fun buildCommand(
        manifest: ToolManifest,
        formValues: Map<String, Any?>,
        step: SqliteExplorerStep,
        database: String? = null,
        table: String? = null,
        isInstalled: (String) -> Boolean = { true },
    ): List<String> {
        ToolExecutionGuard.requireInstalled(manifest, isInstalled)
        require(manifest.id == "sqlite3") {
            "SqliteActionBuilder only supports the 'sqlite3' manifest (got '${manifest.id}')."
        }

        val rawPath = extractStringValue(formValues["db_file"])?.trim().orEmpty()
        require(rawPath.isNotEmpty()) {
            "SQLite database file path is required before opening Database Explorer."
        }
        val validatedDbFile = when (
            val result = InputValidator.validate(rawPath, InputFormat.FILE_PATH, allowLeadingDash = false)
        ) {
            is ValidationResult.Valid -> result.value
            is ValidationResult.Invalid -> throw IllegalArgumentException(
                "Invalid SQLite database file path: ${result.reason}"
            )
        }

        val sql = buildReadOnlySql(step = step, database = database, table = table)
        return listOf("sqlite3", "-readonly", "-json", validatedDbFile, sql)
    }

    private fun buildReadOnlySql(
        step: SqliteExplorerStep,
        database: String?,
        table: String?,
    ): String {
        val dbQualifier = database
            ?.trim()
            ?.takeIf { it.isNotEmpty() && !it.equals("main", ignoreCase = true) }
            ?.let { SqliteIdentifierValidator.quoteIdentifier(SqliteIdentifierValidator.requireValidIdentifier(it, "database")) }

        return when (step) {
            SqliteExplorerStep.LIST_DATABASES -> "PRAGMA database_list;"

            SqliteExplorerStep.LIST_TABLES -> {
                val master = if (dbQualifier != null) "$dbQualifier.sqlite_master" else "sqlite_master"
                "SELECT name FROM $master WHERE type IN ('table','view') AND name NOT LIKE 'sqlite_%' ORDER BY name;"
            }

            SqliteExplorerStep.LIST_COLUMNS -> {
                val quotedTable = SqliteIdentifierValidator.quoteIdentifier(
                    SqliteIdentifierValidator.requireValidIdentifier(table, "table")
                )
                if (dbQualifier != null) {
                    "PRAGMA $dbQualifier.table_info($quotedTable);"
                } else {
                    "PRAGMA table_info($quotedTable);"
                }
            }

            SqliteExplorerStep.PREVIEW_TABLE -> {
                val quotedTable = SqliteIdentifierValidator.quoteIdentifier(
                    SqliteIdentifierValidator.requireValidIdentifier(table, "table")
                )
                val qualifiedTarget = if (dbQualifier != null) "$dbQualifier.$quotedTable" else quotedTable
                "SELECT * FROM $qualifiedTarget LIMIT ${DbExplorerCaps.MAX_ROWS};"
            }
        }
    }

    private fun extractStringValue(raw: Any?): String? = when (raw) {
        is String -> raw
        is JsonPrimitive -> raw.contentOrNull
        else -> null
    }
}

/**
 * Memory-bounded `kotlinx.serialization.json` parser for `sqlite3 -readonly -json` output,
 * returning tool-agnostic [DbColumnInfo] / [DbTablePreview] models on [Dispatchers.Default].
 */
object SqliteJsonParser {

    const val MAX_JSON_BYTES: Int = 4 * 1024 * 1024

    private val json = Json {
        ignoreUnknownKeys = true
        isLenient = false
    }

    fun parseDatabases(rawOutput: String): List<String> {
        val array = parseJsonArraySafely(rawOutput) ?: return emptyList()
        val result = LinkedHashSet<String>()
        for (element in array) {
            if (result.size >= DbExplorerCaps.MAX_DATABASES) break
            val obj = element as? JsonObject ?: continue
            val name = (obj["name"] as? JsonPrimitive)?.contentOrNull?.trim().orEmpty()
            if (SqliteIdentifierValidator.isValidIdentifier(name)) {
                result.add(name)
            }
        }
        return result.toList()
    }

    suspend fun parseDatabasesAsync(
        rawOutput: String,
        dispatcher: CoroutineDispatcher = Dispatchers.Default,
    ): List<String> = withContext(dispatcher) {
        parseDatabases(rawOutput)
    }

    suspend fun parseDatabasesFromLogLinesAsync(
        lines: List<LogLine>,
        dispatcher: CoroutineDispatcher = Dispatchers.Default,
    ): List<String> = withContext(dispatcher) {
        parseDatabases(joinStdout(lines))
    }

    fun parseTables(rawOutput: String): List<String> {
        val array = parseJsonArraySafely(rawOutput) ?: return emptyList()
        val result = LinkedHashSet<String>()
        for (element in array) {
            if (result.size >= DbExplorerCaps.MAX_TABLES) break
            val obj = element as? JsonObject ?: continue
            val name = (obj["name"] as? JsonPrimitive)?.contentOrNull?.trim().orEmpty()
            if (SqliteIdentifierValidator.isValidIdentifier(name)) {
                result.add(name)
            }
        }
        return result.toList()
    }

    suspend fun parseTablesAsync(
        rawOutput: String,
        dispatcher: CoroutineDispatcher = Dispatchers.Default,
    ): List<String> = withContext(dispatcher) {
        parseTables(rawOutput)
    }

    suspend fun parseTablesFromLogLinesAsync(
        lines: List<LogLine>,
        dispatcher: CoroutineDispatcher = Dispatchers.Default,
    ): List<String> = withContext(dispatcher) {
        parseTables(joinStdout(lines))
    }

    fun parseColumns(rawOutput: String): List<DbColumnInfo> {
        val array = parseJsonArraySafely(rawOutput) ?: return emptyList()
        val columns = ArrayList<DbColumnInfo>(minOf(array.size, DbExplorerCaps.MAX_COLUMNS))
        for (element in array) {
            if (columns.size >= DbExplorerCaps.MAX_COLUMNS) break
            val obj = element as? JsonObject ?: continue
            val rawName = (obj["name"] as? JsonPrimitive)?.contentOrNull?.trim().orEmpty()
            if (rawName.isEmpty()) continue
            val (name, _) = boundCell(rawName)
            val (type, _) = boundCell((obj["type"] as? JsonPrimitive)?.contentOrNull?.trim().orEmpty())
            val notNullFlag = (obj["notnull"] as? JsonPrimitive)?.intOrNull
            val nullable = when (notNullFlag) {
                0 -> true
                1 -> false
                else -> null
            }
            val pkFlag = (obj["pk"] as? JsonPrimitive)?.intOrNull ?: 0
            val key = if (pkFlag > 0) "PRI" else ""
            columns.add(
                DbColumnInfo(
                    name = name,
                    type = type,
                    nullable = nullable,
                    key = key,
                )
            )
        }
        return columns.toList()
    }

    suspend fun parseColumnsAsync(
        rawOutput: String,
        dispatcher: CoroutineDispatcher = Dispatchers.Default,
    ): List<DbColumnInfo> = withContext(dispatcher) {
        parseColumns(rawOutput)
    }

    suspend fun parseColumnsFromLogLinesAsync(
        lines: List<LogLine>,
        dispatcher: CoroutineDispatcher = Dispatchers.Default,
    ): List<DbColumnInfo> = withContext(dispatcher) {
        parseColumns(joinStdout(lines))
    }

    fun parseTablePreview(
        rawOutput: String,
        database: String?,
        table: String,
    ): DbTablePreview {
        val array = parseJsonArraySafely(rawOutput)
            ?: return DbTablePreview(
                database = database,
                table = table,
                headers = emptyList(),
                rows = emptyList(),
                truncated = false,
            )

        var truncated = false
        val orderedKeys = LinkedHashSet<String>()
        val objects = ArrayList<JsonObject>(minOf(array.size, DbExplorerCaps.MAX_ROWS))

        for (element in array) {
            val obj = element as? JsonObject ?: continue
            if (objects.size >= DbExplorerCaps.MAX_ROWS) {
                truncated = true
                break
            }
            objects.add(obj)
            for (key in obj.keys) {
                if (orderedKeys.size < DbExplorerCaps.MAX_COLUMNS) {
                    orderedKeys.add(key)
                } else if (key !in orderedKeys) {
                    truncated = true
                }
            }
        }

        if (orderedKeys.isEmpty()) {
            return DbTablePreview(
                database = database,
                table = table,
                headers = emptyList(),
                rows = emptyList(),
                truncated = truncated,
            )
        }

        val keyList = orderedKeys.toList()
        val headers = ArrayList<String>(keyList.size)
        for (k in keyList) {
            val (bounded, cut) = boundCell(k)
            if (cut) truncated = true
            headers.add(bounded)
        }

        val rows = ArrayList<List<String>>(objects.size)
        for (obj in objects) {
            val row = ArrayList<String>(keyList.size)
            for (k in keyList) {
                val rawCell = formatJsonValue(obj[k])
                val (bounded, cut) = boundCell(rawCell)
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
        rawOutput: String,
        database: String?,
        table: String,
        dispatcher: CoroutineDispatcher = Dispatchers.Default,
    ): DbTablePreview = withContext(dispatcher) {
        parseTablePreview(rawOutput = rawOutput, database = database, table = table)
    }

    suspend fun parseTablePreviewFromLogLinesAsync(
        lines: List<LogLine>,
        database: String?,
        table: String,
        dispatcher: CoroutineDispatcher = Dispatchers.Default,
    ): DbTablePreview = withContext(dispatcher) {
        parseTablePreview(rawOutput = joinStdout(lines), database = database, table = table)
    }

    private fun joinStdout(lines: List<LogLine>): String =
        lines.asSequence().filter { it.stream == StreamType.STDOUT }.joinToString("\n") { it.text }

    private fun parseJsonArraySafely(rawOutput: String): JsonArray? {
        val trimmed = rawOutput.trim()
        if (trimmed.isEmpty()) return null
        if (trimmed.length > MAX_JSON_BYTES || trimmed.toByteArray(Charsets.UTF_8).size > MAX_JSON_BYTES) {
            return null
        }
        return runCatching { json.parseToJsonElement(trimmed) as? JsonArray }.getOrNull()
    }

    private fun formatJsonValue(element: JsonElement?): String = when (element) {
        null, is JsonNull -> "NULL"
        is JsonPrimitive -> element.contentOrNull ?: "NULL"
        else -> element.toString()
    }

    private fun boundCell(value: String): Pair<String, Boolean> {
        return if (value.length > DbExplorerCaps.MAX_CELL_CHARS) {
            (value.take(DbExplorerCaps.MAX_CELL_CHARS - 1) + "…") to true
        } else {
            value to false
        }
    }
}

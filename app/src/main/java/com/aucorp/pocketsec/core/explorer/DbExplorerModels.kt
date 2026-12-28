package com.aucorp.pocketsec.core.explorer

/**
 * Tool-agnostic column descriptor shared across SQL database explorers (`mariadb`, future `sqlite3`/`psql`).
 */
data class DbColumnInfo(
    val name: String,
    val type: String,
    val nullable: Boolean? = null,
    val key: String = "",
)

/**
 * Bounded preview snapshot of a database table shared across SQL database explorers.
 */
data class DbTablePreview(
    val database: String?,
    val table: String,
    val headers: List<String>,
    val rows: List<List<String>>,
    val truncated: Boolean = false,
)

/**
 * Immutable UI state model for reusable database explorers.
 */
data class DbExplorerState(
    val databases: List<String> = emptyList(),
    val selectedDatabase: String? = null,
    val tablesByDb: Map<String, List<String>> = emptyMap(),
    val selectedTable: String? = null,
    val columnsByTable: Map<String, List<DbColumnInfo>> = emptyMap(),
    val preview: DbTablePreview? = null,
    val activeOperation: String? = null,
    val lastError: String? = null,
)

/**
 * Memory bounds and composite key helpers shared across all database explorers.
 */
object DbExplorerCaps {
    const val MAX_DATABASES: Int = 200
    const val MAX_TABLES: Int = 500
    const val MAX_COLUMNS: Int = 50
    const val MAX_ROWS: Int = 50
    const val MAX_CELL_CHARS: Int = 256

    /**
     * Builds a collision-free map key for [DbExplorerState.columnsByTable].
     * Uses `:` (disallowed by SQL identifier validators) so identifiers containing `.` never collide.
     */
    fun tableKey(database: String?, table: String): String =
        if (database.isNullOrBlank()) table else "$database:$table"
}

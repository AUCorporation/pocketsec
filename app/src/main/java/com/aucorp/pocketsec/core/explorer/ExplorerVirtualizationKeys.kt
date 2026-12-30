package com.aucorp.pocketsec.core.explorer

/**
 * Pure Kotlin/JVM deterministic, index-qualified, collision-proof key helpers for `LazyColumn`
 * / `LazyRow` virtualization across all 6 PocketSec visual explorers (`SearchSploit`, `Nmap`,
 * `Sqlmap`, `MariaDB`/DB Explorer, `SmbClient`/Remote File Explorer, and `Radare2`).
 *
 * Every key includes a fixed item-type prefix, explicit item index, and length-prefixed dynamic
 * identifiers where multi-segment names exist so duplicate entries or names containing `:` can
 * never trigger Compose's `IllegalArgumentException: Key was already used`.
 */
object ExplorerVirtualizationKeys {

    fun searchSploitCardKey(index: Int, entry: SearchSploitEntry): String =
        "edb:$index:${entry.id.length}:${entry.id}:${entry.relativePath}"

    fun nmapHostKey(index: Int, host: NmapHostResult): String =
        "nmap_host:$index:${host.address}"

    fun nmapPortKey(hostIndex: Int, portIndex: Int, port: NmapPortResult): String =
        "nmap_port:$hostIndex:$portIndex:${port.protocol}:${port.port}:${port.state}"

    fun sqlmapDatabaseKey(index: Int, database: String): String =
        "sqlmap_db:$index:$database"

    fun sqlmapTableKey(index: Int, database: String, table: String): String =
        "sqlmap_tbl:$index:${database.length}:$database:$table"

    fun sqlmapColumnKey(index: Int, database: String, table: String, column: SqlmapColumn): String =
        "sqlmap_col:$index:${database.length}:$database:${table.length}:$table:${column.name}"

    fun dbExplorerDatabaseKey(index: Int, database: String): String =
        "db_exp_db:$index:$database"

    fun dbExplorerTableKey(index: Int, database: String, table: String): String =
        "db_exp_tbl:$index:${database.length}:$database:$table"

    fun dbExplorerColumnKey(index: Int, database: String, table: String, column: DbColumnInfo): String =
        "db_exp_col:$index:${database.length}:$database:${table.length}:$table:${column.name}"

    fun remoteShareKey(index: Int, share: RemoteShareEntry): String =
        "smb_share:$index:${share.name.length}:${share.name}:${share.type}"

    fun remoteFileEntryKey(index: Int, entry: RemoteFileEntry): String =
        "smb_file:$index:${if (entry.isDirectory) 'd' else 'f'}:${entry.name}"

    fun radare2SectionKey(index: Int, entry: Radare2SectionEntry): String =
        "r2_sec:$index:${entry.vaddr}:${entry.name}"

    fun radare2StringKey(index: Int, entry: Radare2StringEntry): String =
        "r2_str:$index:${entry.vaddr}:${entry.section.length}:${entry.section}"

    fun radare2FunctionKey(index: Int, entry: Radare2FunctionEntry): String =
        "r2_fcn:$index:${entry.offset}:${entry.name}"

    fun radare2DisassemblyLineKey(offsetHex: String, index: Int): String =
        "r2_disasm:${offsetHex.length}:$offsetHex:$index"

    fun nucleiFindingKey(index: Int, finding: NucleiFinding): String =
        "nuclei:$index:${finding.templateId.length}:${finding.templateId}:${finding.matchedAt}"
}

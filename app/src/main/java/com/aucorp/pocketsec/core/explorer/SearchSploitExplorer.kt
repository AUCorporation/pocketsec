package com.aucorp.pocketsec.core.explorer

import com.aucorp.pocketsec.core.execution.LogLine
import com.aucorp.pocketsec.core.execution.StreamType
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * Structured Exploit-DB entry parsed from `pocketsec-searchsploit` output.
 */
data class SearchSploitEntry(
    val id: String,
    val title: String,
    val type: String,
    val platform: String,
    val datePublished: String,
    val relativePath: String,
    val exploitDbUrl: String?,
    val verified: Boolean = false,
    val codes: String = "",
)

/**
 * Bounded structured result set produced by [SearchSploitExplorerParser].
 */
data class SearchSploitExplorerResult(
    val entries: List<SearchSploitEntry>,
    val totalReported: Int?,
    val truncated: Boolean,
)

/**
 * Parses raw text lines emitted by `pocketsec-searchsploit` into structured [SearchSploitEntry]
 * cards without altering the raw terminal output or saved logs.
 */
object SearchSploitExplorerParser {

    const val MAX_ENTRIES: Int = 300
    private const val EXPLOIT_DB_BASE_URL: String = "https://www.exploit-db.com/exploits/"

    private val DIGITS_ONLY_REGEX = Regex("^[0-9]+$")
    private val HEADER_COUNT_REGEX = Regex(
        """^Found\s+(\d+)\s+matching\s+exploit\(s\)\s+\(showing\s+(\d+)\):$""",
        RegexOption.IGNORE_CASE,
    )
    private val ENTRY_HEADER_REGEX = Regex("""^\[EDB-([^\]]+)\]\s*(.*)$""")
    private val OMITTED_FOOTER_REGEX = Regex("""^\.{3}\s+(\d+)\s+more\s+result\(s\)\s+omitted\b""", RegexOption.IGNORE_CASE)

    fun buildExploitDbUrl(id: String): String? {
        val trimmed = id.trim()
        return if (DIGITS_ONLY_REGEX.matches(trimmed)) {
            "$EXPLOIT_DB_BASE_URL$trimmed"
        } else {
            null
        }
    }

    fun parseText(rawOutput: String): SearchSploitExplorerResult {
        if (rawOutput.isBlank()) {
            return SearchSploitExplorerResult(
                entries = emptyList(),
                totalReported = null,
                truncated = false,
            )
        }
        return parse(rawOutput.lineSequence().toList())
    }

    fun parseLogLines(lines: List<LogLine>): SearchSploitExplorerResult {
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
    ): SearchSploitExplorerResult = withContext(dispatcher) {
        parseLogLines(lines)
    }

    fun parse(lines: List<String>): SearchSploitExplorerResult {
        if (lines.isEmpty()) {
            return SearchSploitExplorerResult(
                entries = emptyList(),
                totalReported = null,
                truncated = false,
            )
        }

        var totalReported: Int? = null
        var truncated = false
        val entries = ArrayList<SearchSploitEntry>()

        var currentId: String? = null
        var currentTitle = ""
        var currentPlatform = ""
        var currentType = ""
        var currentDate = ""
        var currentPath = ""
        var currentCodes = ""
        var currentVerified = false

        fun flushCurrent() {
            val id = currentId ?: return
            if (entries.size < MAX_ENTRIES) {
                entries.add(
                    SearchSploitEntry(
                        id = id,
                        title = currentTitle,
                        type = currentType,
                        platform = currentPlatform,
                        datePublished = currentDate,
                        relativePath = currentPath,
                        exploitDbUrl = buildExploitDbUrl(id),
                        verified = currentVerified,
                        codes = currentCodes,
                    )
                )
            } else {
                truncated = true
            }
            currentId = null
            currentTitle = ""
            currentPlatform = ""
            currentType = ""
            currentDate = ""
            currentPath = ""
            currentCodes = ""
            currentVerified = false
        }

        for (rawLine in lines) {
            val trimmed = rawLine.trim()
            if (trimmed.isEmpty()) continue

            if (trimmed.equals("No matching exploits found.", ignoreCase = true)) {
                totalReported = 0
                continue
            }

            val headerMatch = HEADER_COUNT_REGEX.matchEntire(trimmed)
            if (headerMatch != null) {
                totalReported = headerMatch.groupValues[1].toIntOrNull()
                continue
            }

            if (OMITTED_FOOTER_REGEX.containsMatchIn(trimmed)) {
                truncated = true
                continue
            }

            val entryMatch = ENTRY_HEADER_REGEX.matchEntire(trimmed)
            if (entryMatch != null) {
                flushCurrent()
                if (entries.size >= MAX_ENTRIES) {
                    truncated = true
                    continue
                }
                currentId = entryMatch.groupValues[1].trim()
                currentTitle = entryMatch.groupValues[2].trim()
                continue
            }

            if (currentId == null) continue

            when {
                trimmed.startsWith("Platform:", ignoreCase = true) -> {
                    for (segment in trimmed.split('|')) {
                        val part = segment.trim()
                        val colon = part.indexOf(':')
                        if (colon <= 0) continue
                        val key = part.substring(0, colon).trim().lowercase()
                        val value = part.substring(colon + 1).trim()
                        when (key) {
                            "platform" -> currentPlatform = if (value == "-") "" else value
                            "type" -> currentType = if (value == "-") "" else value
                            "verified" -> currentVerified = value.equals("true", ignoreCase = true) ||
                                value == "1" ||
                                value.equals("yes", ignoreCase = true)
                            "date", "date published" -> currentDate = if (value == "-") "" else value
                        }
                    }
                }

                trimmed.startsWith("Date:", ignoreCase = true) -> {
                    val value = trimmed.substringAfter(':').trim()
                    currentDate = if (value == "-") "" else value
                }

                trimmed.startsWith("Codes:", ignoreCase = true) -> {
                    currentCodes = trimmed.substringAfter(':').trim()
                }

                trimmed.startsWith("Path:", ignoreCase = true) -> {
                    currentPath = trimmed.substringAfter(':').trim()
                }

                trimmed.startsWith("URL:", ignoreCase = true) -> {
                    // URL is intentionally derived strictly from digit-only ID via buildExploitDbUrl().
                }
            }
        }

        flushCurrent()

        if (totalReported != null && totalReported > entries.size) {
            truncated = true
        }

        return SearchSploitExplorerResult(
            entries = entries.toList(),
            totalReported = totalReported,
            truncated = truncated,
        )
    }
}

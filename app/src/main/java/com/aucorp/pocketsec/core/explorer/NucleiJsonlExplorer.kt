package com.aucorp.pocketsec.core.explorer

import com.aucorp.pocketsec.core.execution.AnsiSanitizer
import com.aucorp.pocketsec.core.execution.LogLine
import com.aucorp.pocketsec.core.execution.StreamType
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import java.util.Locale

/**
 * Normalized Nuclei finding severity ordered from highest (`CRITICAL`) to lowest (`UNKNOWN`).
 */
enum class NucleiSeverity(val rank: Int) {
    CRITICAL(0),
    HIGH(1),
    MEDIUM(2),
    LOW(3),
    INFO(4),
    UNKNOWN(5),
    ;

    companion object {
        fun fromRaw(raw: String?): NucleiSeverity = when (raw?.trim()?.lowercase(Locale.ROOT)) {
            "critical" -> CRITICAL
            "high" -> HIGH
            "medium" -> MEDIUM
            "low" -> LOW
            "info" -> INFO
            else -> UNKNOWN
        }
    }
}

/**
 * Immutable, memory-bounded representation of a single Nuclei `-jsonl` finding.
 */
data class NucleiFinding(
    val templateId: String,
    val name: String,
    val severity: NucleiSeverity,
    val matchedAt: String,
    val host: String,
    val type: String,
    val matcherName: String = "",
    val tags: List<String> = emptyList(),
    val references: List<String> = emptyList(),
    val extractedResults: List<String> = emptyList(),
    val curlCommand: String = "",
)

/**
 * Bounded parse outcome produced by [NucleiJsonlParser].
 */
data class NucleiParseSummary(
    val findings: List<NucleiFinding> = emptyList(),
    val totalLinesScanned: Int = 0,
    val invalidLinesSkipped: Int = 0,
    val truncated: Boolean = false,
)

/**
 * Pure Kotlin/JVM, memory-bounded `kotlinx.serialization.json` parser for `nuclei -jsonl` output.
 *
 * Gracefully skips non-JSON banners, warnings, and malformed lines without throwing, sanitizes
 * control characters across all string fields, enforces strict OOM caps, and sorts findings by
 * severity rank (`CRITICAL` -> `INFO` -> `UNKNOWN`) preserving discovery order within equal severity.
 */
object NucleiJsonlParser {

    const val MAX_FINDINGS: Int = 500
    const val MAX_LINE_CHARS: Int = 65_536
    const val MAX_FIELD_CHARS: Int = 512
    const val MAX_EXTRACTED_RESULTS: Int = 20
    const val MAX_REFERENCES: Int = 10
    const val MAX_TAGS: Int = 20

    private val json = Json {
        ignoreUnknownKeys = true
        isLenient = false
    }

    fun parseLines(lines: List<String>): NucleiParseSummary {
        if (lines.isEmpty()) {
            return NucleiParseSummary()
        }

        val collected = ArrayList<IndexedFinding>(minOf(lines.size, 64))
        var totalScanned = 0
        var invalidSkipped = 0
        var truncated = false

        for (rawLine in lines) {
            totalScanned += 1
            val trimmed = AnsiSanitizer.strip(rawLine).trim()
            if (trimmed.isEmpty() || !trimmed.startsWith("{")) {
                if (trimmed.isNotEmpty()) {
                    invalidSkipped += 1
                }
                continue
            }
            if (trimmed.length > MAX_LINE_CHARS) {
                invalidSkipped += 1
                truncated = true
                continue
            }

            val obj = runCatching { json.parseToJsonElement(trimmed) as? JsonObject }.getOrNull()
            if (obj == null) {
                invalidSkipped += 1
                continue
            }

            val templateIdRaw = obj.stringField("template-id")
                ?: obj.stringField("templateID")
                ?: obj.stringField("template")
            if (templateIdRaw.isNullOrBlank()) {
                invalidSkipped += 1
                continue
            }

            if (collected.size >= MAX_FINDINGS) {
                truncated = true
                continue
            }

            val infoObj = obj["info"] as? JsonObject
            val (templateId, tidCut) = sanitizeAndCap(templateIdRaw, MAX_FIELD_CHARS)
            val (name, nameCut) = sanitizeAndCap(
                infoObj?.stringField("name").orEmpty().ifBlank { templateId },
                MAX_FIELD_CHARS,
            )
            val severity = NucleiSeverity.fromRaw(infoObj?.stringField("severity") ?: obj.stringField("severity"))
            val (matchedAt, matchedCut) = sanitizeAndCap(
                obj.stringField("matched-at") ?: obj.stringField("matched") ?: obj.stringField("host").orEmpty(),
                MAX_FIELD_CHARS,
            )
            val (host, hostCut) = sanitizeAndCap(obj.stringField("host").orEmpty(), MAX_FIELD_CHARS)
            val (type, typeCut) = sanitizeAndCap(obj.stringField("type").orEmpty(), 64)
            val (matcherName, matcherCut) = sanitizeAndCap(obj.stringField("matcher-name").orEmpty(), MAX_FIELD_CHARS)
            val (curlCommand, curlCut) = sanitizeAndCap(obj.stringField("curl-command").orEmpty(), MAX_FIELD_CHARS)

            val (tags, tagsCut) = extractStringList(infoObj?.get("tags") ?: obj["tags"], MAX_TAGS)
            val (references, refsCut) = extractStringList(infoObj?.get("reference"), MAX_REFERENCES)
            val (extracted, extCut) = extractStringList(obj["extracted-results"], MAX_EXTRACTED_RESULTS)

            if (tidCut || nameCut || matchedCut || hostCut || typeCut || matcherCut || curlCut ||
                tagsCut || refsCut || extCut
            ) {
                truncated = true
            }

            collected.add(
                IndexedFinding(
                    discoveryIndex = collected.size,
                    finding = NucleiFinding(
                        templateId = templateId,
                        name = name,
                        severity = severity,
                        matchedAt = matchedAt,
                        host = host,
                        type = type,
                        matcherName = matcherName,
                        tags = tags,
                        references = references,
                        extractedResults = extracted,
                        curlCommand = curlCommand,
                    ),
                )
            )
        }

        val sorted = collected
            .sortedWith(compareBy<IndexedFinding>({ it.finding.severity.rank }, { it.discoveryIndex }))
            .map { it.finding }

        return NucleiParseSummary(
            findings = sorted.toList(),
            totalLinesScanned = totalScanned,
            invalidLinesSkipped = invalidSkipped,
            truncated = truncated,
        )
    }

    fun parseLogLines(lines: List<LogLine>): NucleiParseSummary {
        val stdoutLines = lines
            .asSequence()
            .filter { it.stream == StreamType.STDOUT }
            .map { it.text }
            .toList()
        return parseLines(stdoutLines)
    }

    suspend fun parseLogLinesAsync(
        lines: List<LogLine>,
        dispatcher: CoroutineDispatcher = Dispatchers.Default,
    ): NucleiParseSummary = withContext(dispatcher) {
        parseLogLines(lines)
    }

    private data class IndexedFinding(
        val discoveryIndex: Int,
        val finding: NucleiFinding,
    )

    private fun extractStringList(element: JsonElement?, maxItems: Int): Pair<List<String>, Boolean> {
        if (element == null) return emptyList<String>() to false
        var truncated = false
        val rawItems: List<String> = when (element) {
            is JsonArray -> element.mapNotNull { (it as? JsonPrimitive)?.contentOrNull?.trim()?.takeIf(String::isNotEmpty) }
            is JsonPrimitive -> element.contentOrNull
                ?.split(',')
                ?.map { it.trim() }
                ?.filter { it.isNotEmpty() }
                .orEmpty()
            else -> emptyList()
        }
        if (rawItems.size > maxItems) {
            truncated = true
        }
        val limit = minOf(rawItems.size, maxItems)
        val result = ArrayList<String>(limit)
        for (i in 0 until limit) {
            val (clean, cut) = sanitizeAndCap(rawItems[i], MAX_FIELD_CHARS)
            if (cut) truncated = true
            if (clean.isNotEmpty()) {
                result.add(clean)
            }
        }
        return result.toList() to truncated
    }

    private fun sanitizeAndCap(raw: String, maxChars: Int): Pair<String, Boolean> {
        val stripped = AnsiSanitizer.strip(raw)
        val sb = StringBuilder(minOf(stripped.length, maxChars))
        var truncated = false
        for (ch in stripped) {
            val replacement: String = when {
                ch == '\t' -> " "
                ch == '\n' || ch == '\r' -> " "
                ch.isISOControl() -> ""
                else -> ch.toString()
            }
            if (sb.length + replacement.length > maxChars) {
                truncated = true
                break
            }
            sb.append(replacement)
        }
        if (truncated && maxChars > 1) {
            if (sb.length >= maxChars) {
                sb.setLength(maxChars - 1)
            }
            sb.append('…')
        }
        return sb.toString().trim() to truncated
    }

    private fun JsonObject.stringField(key: String): String? =
        (this[key] as? JsonPrimitive)?.contentOrNull
}

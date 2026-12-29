package com.aucorp.pocketsec.core.explorer

import com.aucorp.pocketsec.core.execution.AnsiSanitizer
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
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.doubleOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.longOrNull
import java.util.Locale

/**
 * Memory bounds enforced by [Radare2JsonParser] for low-RAM Android devices.
 */
object Radare2ExplorerCaps {
    const val MAX_SECTIONS: Int = 200
    const val MAX_STRINGS: Int = 500
    const val MAX_STRING_CHARS: Int = 256
    const val MAX_FUNCTIONS: Int = 500
    const val MAX_NAME_CHARS: Int = 200
    const val MAX_DISASM_LINES: Int = 400
    const val MAX_DISASM_LINE_CHARS: Int = 256
    const val MAX_JSON_BYTES: Int = 4 * 1024 * 1024
    const val FALLBACK_DISASM_INSTRUCTIONS: Int = 120
}

/**
 * Tabs inside the `radare2` (`binary_json`) Visual Binary Explorer.
 */
enum class Radare2ExplorerTab {
    SECTIONS,
    STRINGS,
    FUNCTIONS,
}

/**
 * Parsed entry from `r2 -q -e scr.color=0 -c iSj <binary>`.
 */
data class Radare2SectionEntry(
    val name: String,
    val vaddr: Long,
    val size: Long,
    val perm: String,
) {
    val vaddrHex: String
        get() = Radare2ExplorerCommandBuilder.formatAddressDisplay(vaddr)
}

data class Radare2SectionsResult(
    val entries: List<Radare2SectionEntry> = emptyList(),
    val truncated: Boolean = false,
    val parseError: String? = null,
)

/**
 * Parsed entry from `r2 -q -e scr.color=0 -c izj <binary>`.
 */
data class Radare2StringEntry(
    val vaddr: Long,
    val section: String,
    val type: String,
    val value: String,
) {
    val vaddrHex: String
        get() = Radare2ExplorerCommandBuilder.formatAddressDisplay(vaddr)
}

data class Radare2StringsResult(
    val entries: List<Radare2StringEntry> = emptyList(),
    val truncated: Boolean = false,
    val parseError: String? = null,
)

/**
 * Parsed entry from `r2 -q -e scr.color=0 ... -c aflj <binary>`.
 */
data class Radare2FunctionEntry(
    val name: String,
    val offset: Long,
    val size: Long,
    val cc: Int,
    val nbbs: Int,
) {
    val offsetHex: String
        get() = Radare2ExplorerCommandBuilder.formatAddressDisplay(offset)
}

data class Radare2FunctionsResult(
    val entries: List<Radare2FunctionEntry> = emptyList(),
    val truncated: Boolean = false,
    val parseError: String? = null,
)

/**
 * Bounded disassembly listing for a selected function or address.
 */
data class Radare2DisassemblyResult(
    val functionName: String,
    val offsetHex: String,
    val lines: List<String> = emptyList(),
    val truncated: Boolean = false,
)

/**
 * Immutable UI state model for the `radare2` Visual Binary Explorer.
 */
data class Radare2ExplorerState(
    val targetBinaryPath: String? = null,
    val activeTab: Radare2ExplorerTab = Radare2ExplorerTab.SECTIONS,
    val sections: Radare2SectionsResult? = null,
    val strings: Radare2StringsResult? = null,
    val functions: Radare2FunctionsResult? = null,
    val selectedFunction: Radare2FunctionEntry? = null,
    val disassembly: Radare2DisassemblyResult? = null,
    val isBusy: Boolean = false,
    val activeOperation: String? = null,
    val errorMessage: String? = null,
)

/**
 * Builds injection-safe, read-only `r2` argv arrays for the Visual Binary Explorer.
 *
 * Security invariants:
 * - Enforces [ToolExecutionGuard.requireInstalled] before building any command.
 * - Validates the binary target strictly against [InputFormat.FILE_PATH] (inside `/work/`, no `..`).
 * - NEVER emits `-w` (write mode), even if enabled in form state.
 * - NEVER interpolates untrusted function names into `-c`; disassembly strictly seeks via validated
 *   hexadecimal address (`^0x[0-9a-f]+$`).
 */
object Radare2ExplorerCommandBuilder {

    private val VALID_HEX_ADDRESS_REGEX = Regex("^0x[0-9a-f]+$")

    /**
     * Validates [offset] (`>= 0L`) and formats it as a lowercase hexadecimal address (`^0x[0-9a-f]+$`).
     */
    fun formatValidatedHexAddress(offset: Long): String {
        require(offset >= 0L) {
            "radare2 address offset must be non-negative (got $offset)."
        }
        val hex = "0x" + java.lang.Long.toHexString(offset).lowercase(Locale.ROOT)
        require(VALID_HEX_ADDRESS_REGEX.matches(hex)) {
            "Invalid radare2 hex address '$hex'."
        }
        return hex
    }

    internal fun formatAddressDisplay(addr: Long): String {
        return if (addr >= 0L) {
            "0x" + java.lang.Long.toHexString(addr).lowercase(Locale.ROOT)
        } else {
            addr.toString()
        }
    }

    fun buildSectionsCommand(
        manifest: ToolManifest,
        formValues: Map<String, Any?>,
        isInstalled: (String) -> Boolean,
    ): List<String> {
        val binaryPath = resolveValidatedTargetPath(manifest, formValues, isInstalled)
        return listOf("r2", "-q", "-e", "scr.color=0", "-c", "iSj", binaryPath)
    }

    fun buildStringsCommand(
        manifest: ToolManifest,
        formValues: Map<String, Any?>,
        isInstalled: (String) -> Boolean,
    ): List<String> {
        val binaryPath = resolveValidatedTargetPath(manifest, formValues, isInstalled)
        return listOf("r2", "-q", "-e", "scr.color=0", "-c", "izj", binaryPath)
    }

    fun buildFunctionsCommand(
        manifest: ToolManifest,
        formValues: Map<String, Any?>,
        isInstalled: (String) -> Boolean,
    ): List<String> {
        val binaryPath = resolveValidatedTargetPath(manifest, formValues, isInstalled)
        return if (isAutoAnalyzeEnabled(formValues)) {
            listOf("r2", "-q", "-e", "scr.color=0", "-A", "-c", "aflj", binaryPath)
        } else {
            listOf("r2", "-q", "-e", "scr.color=0", "-c", "aa", "-c", "aflj", binaryPath)
        }
    }

    fun buildDisassemblyCommand(
        manifest: ToolManifest,
        formValues: Map<String, Any?>,
        offset: Long,
        isInstalled: (String) -> Boolean,
        linearFallback: Boolean = false,
    ): List<String> {
        val binaryPath = resolveValidatedTargetPath(manifest, formValues, isInstalled)
        val hexAddr = formatValidatedHexAddress(offset)
        return when {
            linearFallback -> listOf(
                "r2",
                "-q",
                "-e",
                "scr.color=0",
                "-c",
                "s $hexAddr",
                "-c",
                "pd ${Radare2ExplorerCaps.FALLBACK_DISASM_INSTRUCTIONS}",
                binaryPath,
            )

            isAutoAnalyzeEnabled(formValues) -> listOf(
                "r2",
                "-q",
                "-e",
                "scr.color=0",
                "-A",
                "-c",
                "s $hexAddr",
                "-c",
                "pdf",
                binaryPath,
            )

            else -> listOf(
                "r2",
                "-q",
                "-e",
                "scr.color=0",
                "-c",
                "aa",
                "-c",
                "s $hexAddr",
                "-c",
                "pdf",
                binaryPath,
            )
        }
    }

    private fun resolveValidatedTargetPath(
        manifest: ToolManifest,
        formValues: Map<String, Any?>,
        isInstalled: (String) -> Boolean,
    ): String {
        ToolExecutionGuard.requireInstalled(manifest, isInstalled)
        require(manifest.id == "radare2") {
            "Radare2ExplorerCommandBuilder only supports the 'radare2' manifest (got '${manifest.id}')."
        }
        val rawPath = extractStringValue(formValues["file_path"])?.trim().orEmpty()
        require(rawPath.isNotEmpty()) {
            "Binary file path is required before opening Binary Explorer."
        }
        return when (val result = InputValidator.validate(rawPath, InputFormat.FILE_PATH, allowLeadingDash = false)) {
            is ValidationResult.Valid -> result.value
            is ValidationResult.Invalid -> throw IllegalArgumentException(
                "Invalid binary file path: ${result.reason}"
            )
        }
    }

    private fun isAutoAnalyzeEnabled(formValues: Map<String, Any?>): Boolean = when (val raw = formValues["auto_analyze"]) {
        is Boolean -> raw
        is JsonPrimitive -> raw.booleanOrNull == true
        is String -> raw.equals("true", ignoreCase = true)
        else -> false
    }

    private fun extractStringValue(raw: Any?): String? = when (raw) {
        is String -> raw
        is JsonPrimitive -> raw.contentOrNull
        else -> null
    }
}

/**
 * Resilient, memory-bounded `kotlinx.serialization.json` parser for radare2 JSON outputs
 * (`iSj`, `izj`, `aflj`) and plain-text disassembly (`pdf` / `pd 120`).
 */
object Radare2JsonParser {

    private const val MAX_CANDIDATE_ATTEMPTS: Int = 64

    private val json = Json {
        ignoreUnknownKeys = true
        isLenient = false
    }

    fun parseSectionsFromLogLines(lines: List<LogLine>): Radare2SectionsResult =
        parseSections(lines.asSequence().filter { it.stream == StreamType.STDOUT }.joinToString("\n") { it.text })

    suspend fun parseSectionsFromLogLinesAsync(
        lines: List<LogLine>,
        dispatcher: CoroutineDispatcher = Dispatchers.Default,
    ): Radare2SectionsResult = withContext(dispatcher) {
        parseSectionsFromLogLines(lines)
    }

    fun parseStringsFromLogLines(lines: List<LogLine>): Radare2StringsResult =
        parseStrings(lines.asSequence().filter { it.stream == StreamType.STDOUT }.joinToString("\n") { it.text })

    suspend fun parseStringsFromLogLinesAsync(
        lines: List<LogLine>,
        dispatcher: CoroutineDispatcher = Dispatchers.Default,
    ): Radare2StringsResult = withContext(dispatcher) {
        parseStringsFromLogLines(lines)
    }

    fun parseFunctionsFromLogLines(lines: List<LogLine>): Radare2FunctionsResult =
        parseFunctions(lines.asSequence().filter { it.stream == StreamType.STDOUT }.joinToString("\n") { it.text })

    suspend fun parseFunctionsFromLogLinesAsync(
        lines: List<LogLine>,
        dispatcher: CoroutineDispatcher = Dispatchers.Default,
    ): Radare2FunctionsResult = withContext(dispatcher) {
        parseFunctionsFromLogLines(lines)
    }

    fun parseDisassemblyFromLogLines(
        lines: List<LogLine>,
        functionName: String,
        offsetHex: String,
    ): Radare2DisassemblyResult = parseDisassemblyOutput(
        rawOutput = lines.asSequence().filter { it.stream == StreamType.STDOUT }.joinToString("\n") { it.text },
        functionName = functionName,
        offsetHex = offsetHex,
    )

    suspend fun parseDisassemblyFromLogLinesAsync(
        lines: List<LogLine>,
        functionName: String,
        offsetHex: String,
        dispatcher: CoroutineDispatcher = Dispatchers.Default,
    ): Radare2DisassemblyResult = withContext(dispatcher) {
        parseDisassemblyFromLogLines(
            lines = lines,
            functionName = functionName,
            offsetHex = offsetHex,
        )
    }

    fun parseSections(rawOutput: String): Radare2SectionsResult {
        val (array, error) = parseBoundedJsonArray(rawOutput)
        if (error != null) {
            return Radare2SectionsResult(entries = emptyList(), truncated = false, parseError = error)
        }
        val elements = array ?: return Radare2SectionsResult()
        var truncated = elements.size > Radare2ExplorerCaps.MAX_SECTIONS
        val limit = minOf(elements.size, Radare2ExplorerCaps.MAX_SECTIONS)
        val entries = ArrayList<Radare2SectionEntry>(limit)

        for (i in 0 until limit) {
            val obj = elements[i] as? JsonObject ?: continue
            val (name, nameCut) = sanitizeAndCap(
                raw = obj.stringField("name").orEmpty(),
                maxChars = Radare2ExplorerCaps.MAX_NAME_CHARS,
            )
            if (nameCut) truncated = true
            val vaddr = obj.longField("vaddr") ?: obj.longField("paddr") ?: 0L
            val size = obj.longField("size") ?: obj.longField("vsize") ?: 0L
            val (perm, _) = sanitizeAndCap(
                raw = obj.stringField("perm").orEmpty(),
                maxChars = 16,
            )
            entries.add(
                Radare2SectionEntry(
                    name = name.ifBlank { "(unnamed)" },
                    vaddr = vaddr,
                    size = size.coerceAtLeast(0L),
                    perm = perm,
                )
            )
        }

        return Radare2SectionsResult(
            entries = entries.toList(),
            truncated = truncated,
            parseError = null,
        )
    }

    fun parseStrings(rawOutput: String): Radare2StringsResult {
        val (array, error) = parseBoundedJsonArray(rawOutput)
        if (error != null) {
            return Radare2StringsResult(entries = emptyList(), truncated = false, parseError = error)
        }
        val elements = array ?: return Radare2StringsResult()
        var truncated = elements.size > Radare2ExplorerCaps.MAX_STRINGS
        val limit = minOf(elements.size, Radare2ExplorerCaps.MAX_STRINGS)
        val entries = ArrayList<Radare2StringEntry>(limit)

        for (i in 0 until limit) {
            val obj = elements[i] as? JsonObject ?: continue
            val vaddr = obj.longField("vaddr") ?: obj.longField("paddr") ?: 0L
            val (section, _) = sanitizeAndCap(
                raw = obj.stringField("section").orEmpty(),
                maxChars = Radare2ExplorerCaps.MAX_NAME_CHARS,
            )
            val (type, _) = sanitizeAndCap(
                raw = obj.stringField("type").orEmpty(),
                maxChars = 32,
            )
            val rawValue = obj.stringField("string") ?: obj.stringField("value").orEmpty()
            val (cleanValue, valueCut) = sanitizeAndCap(
                raw = rawValue,
                maxChars = Radare2ExplorerCaps.MAX_STRING_CHARS,
            )
            if (valueCut) truncated = true
            entries.add(
                Radare2StringEntry(
                    vaddr = vaddr,
                    section = section,
                    type = type,
                    value = cleanValue,
                )
            )
        }

        return Radare2StringsResult(
            entries = entries.toList(),
            truncated = truncated,
            parseError = null,
        )
    }

    fun parseFunctions(rawOutput: String): Radare2FunctionsResult {
        val (array, error) = parseBoundedJsonArray(rawOutput)
        if (error != null) {
            return Radare2FunctionsResult(entries = emptyList(), truncated = false, parseError = error)
        }
        val elements = array ?: return Radare2FunctionsResult()
        var truncated = elements.size > Radare2ExplorerCaps.MAX_FUNCTIONS
        val limit = minOf(elements.size, Radare2ExplorerCaps.MAX_FUNCTIONS)
        val entries = ArrayList<Radare2FunctionEntry>(limit)

        for (i in 0 until limit) {
            val obj = elements[i] as? JsonObject ?: continue
            val (name, nameCut) = sanitizeAndCap(
                raw = obj.stringField("name").orEmpty(),
                maxChars = Radare2ExplorerCaps.MAX_NAME_CHARS,
            )
            if (nameCut) truncated = true
            val offset = obj.longField("offset") ?: obj.longField("addr") ?: continue
            val size = obj.longField("size") ?: obj.longField("realsz") ?: 0L
            val cc = obj.intField("cc") ?: 0
            val nbbs = obj.intField("nbbs") ?: 0
            entries.add(
                Radare2FunctionEntry(
                    name = name.ifBlank { Radare2ExplorerCommandBuilder.formatAddressDisplay(offset) },
                    offset = offset,
                    size = size.coerceAtLeast(0L),
                    cc = cc.coerceAtLeast(0),
                    nbbs = nbbs.coerceAtLeast(0),
                )
            )
        }

        return Radare2FunctionsResult(
            entries = entries.toList(),
            truncated = truncated,
            parseError = null,
        )
    }

    fun parseDisassemblyOutput(
        rawOutput: String,
        functionName: String,
        offsetHex: String,
    ): Radare2DisassemblyResult {
        val (safeFuncName, _) = sanitizeAndCap(functionName, Radare2ExplorerCaps.MAX_NAME_CHARS)
        val safeOffsetHex = AnsiSanitizer.strip(offsetHex).trim().take(32)
        if (rawOutput.isBlank()) {
            return Radare2DisassemblyResult(
                functionName = safeFuncName,
                offsetHex = safeOffsetHex,
                lines = emptyList(),
                truncated = false,
            )
        }

        var truncated = false
        val boundedInput = if (rawOutput.length > Radare2ExplorerCaps.MAX_JSON_BYTES) {
            truncated = true
            rawOutput.substring(0, Radare2ExplorerCaps.MAX_JSON_BYTES)
        } else {
            rawOutput
        }

        val collected = ArrayList<String>()
        for (rawLine in boundedInput.lineSequence()) {
            if (collected.size >= Radare2ExplorerCaps.MAX_DISASM_LINES) {
                truncated = true
                break
            }
            val stripped = AnsiSanitizer.strip(rawLine)
            val cleaned = sanitizeDisasmLine(stripped)
            if (cleaned.length > Radare2ExplorerCaps.MAX_DISASM_LINE_CHARS) {
                truncated = true
                collected.add(cleaned.take(Radare2ExplorerCaps.MAX_DISASM_LINE_CHARS - 1) + "…")
            } else {
                collected.add(cleaned)
            }
        }

        while (collected.isNotEmpty() && collected.last().isBlank()) {
            collected.removeAt(collected.lastIndex)
        }

        return Radare2DisassemblyResult(
            functionName = safeFuncName,
            offsetHex = safeOffsetHex,
            lines = collected.toList(),
            truncated = truncated,
        )
    }

    /**
     * Extracts the first valid non-empty top-level JSON array (`[...]`) from noisy `r2` stdout
     * (falling back to an empty `[]` only if no non-empty JSON array follows), while accurately
     * tracking JSON string quotes and backslash escapes so brackets inside string values or log
     * prefixes like `[x] Analyze...` / `WARN: relocs []` never corrupt extraction.
     *
     * Caps candidate scan attempts to [MAX_CANDIDATE_ATTEMPTS] and aborts immediately when no
     * closing `]` remains, preventing worst-case `O(n^2)` scans on hostile unclosed `[{` input.
     */
    internal fun extractTopLevelJsonArray(rawOutput: String): JsonArray? {
        val cleaned = AnsiSanitizer.strip(rawOutput)
        val lastClosingBracket = cleaned.lastIndexOf(']')
        if (lastClosingBracket < 0) return null

        var searchIdx = 0
        var emptyFallback: JsonArray? = null
        var candidateAttempts = 0

        while (searchIdx < lastClosingBracket && candidateAttempts < MAX_CANDIDATE_ATTEMPTS) {
            val start = cleaned.indexOf('[', searchIdx)
            if (start < 0 || start >= lastClosingBracket) break

            var nextNonWs = start + 1
            while (nextNonWs <= lastClosingBracket && cleaned[nextNonWs].isWhitespace()) {
                nextNonWs += 1
            }
            if (nextNonWs > lastClosingBracket) break

            val firstInner = cleaned[nextNonWs]
            // radare2 JSON commands emit either empty `[]` or array of objects `[{...}]`.
            if (firstInner == ']') {
                if (emptyFallback == null) {
                    emptyFallback = JsonArray(emptyList())
                }
                searchIdx = nextNonWs + 1
                continue
            }
            if (firstInner != '{') {
                searchIdx = start + 1
                continue
            }

            candidateAttempts += 1
            val end = findMatchingArrayEnd(cleaned, start, lastClosingBracket)
            if (end < 0) {
                searchIdx = start + 1
                continue
            }

            val slice = cleaned.substring(start, end + 1)
            val parsed = runCatching { json.parseToJsonElement(slice) as? JsonArray }.getOrNull()
            if (parsed != null) {
                if (parsed.isNotEmpty()) {
                    return parsed
                }
                if (emptyFallback == null) {
                    emptyFallback = parsed
                }
                searchIdx = end + 1
                continue
            }
            searchIdx = start + 1
        }
        return emptyFallback
    }

    private fun parseBoundedJsonArray(rawOutput: String): Pair<JsonArray?, String?> {
        if (rawOutput.length > Radare2ExplorerCaps.MAX_JSON_BYTES) {
            return null to "radare2 JSON output exceeds maximum safe size (${Radare2ExplorerCaps.MAX_JSON_BYTES / (1024 * 1024)} MiB)."
        }
        if (rawOutput.isBlank()) {
            return null to "radare2 returned empty output."
        }
        val utf8Bytes = rawOutput.toByteArray(Charsets.UTF_8)
        if (utf8Bytes.size > Radare2ExplorerCaps.MAX_JSON_BYTES) {
            return null to "radare2 JSON output exceeds maximum safe size (${Radare2ExplorerCaps.MAX_JSON_BYTES / (1024 * 1024)} MiB)."
        }
        val array = extractTopLevelJsonArray(rawOutput)
            ?: return null to "No valid JSON array found in radare2 output."
        return array to null
    }

    private fun findMatchingArrayEnd(text: String, start: Int, lastClosingBracket: Int): Int {
        var depth = 0
        var inString = false
        var escaped = false

        for (i in start..lastClosingBracket) {
            val ch = text[i]
            if (inString) {
                if (escaped) {
                    escaped = false
                } else if (ch == '\\') {
                    escaped = true
                } else if (ch == '"') {
                    inString = false
                }
                continue
            }
            when (ch) {
                '"' -> inString = true
                '[' -> depth += 1
                ']' -> {
                    depth -= 1
                    if (depth == 0) return i
                }
            }
        }
        return -1
    }

    private fun sanitizeAndCap(raw: String, maxChars: Int): Pair<String, Boolean> {
        val stripped = AnsiSanitizer.strip(raw)
        val sb = StringBuilder(minOf(stripped.length, maxChars))
        var truncated = false
        for (ch in stripped) {
            val replacement: String = when {
                ch == '\t' -> " "
                ch == '\n' -> "\\n"
                ch == '\r' -> "\\r"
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
        return sb.toString() to truncated
    }

    private fun sanitizeDisasmLine(raw: String): String {
        val sb = StringBuilder(raw.length)
        for (ch in raw) {
            when {
                ch == '\t' -> sb.append("    ")
                ch.isISOControl() -> Unit
                else -> sb.append(ch)
            }
        }
        return sb.toString().trimEnd()
    }

    private fun JsonObject.stringField(key: String): String? {
        val prim = this[key] as? JsonPrimitive ?: return null
        return prim.contentOrNull
    }

    private fun JsonObject.longField(key: String): Long? {
        val element: JsonElement = this[key] ?: return null
        val prim = element as? JsonPrimitive ?: return null
        prim.longOrNull?.let { return it }
        prim.doubleOrNull?.let { return it.toLong() }
        val text = prim.contentOrNull?.trim() ?: return null
        return if (text.startsWith("0x", ignoreCase = true)) {
            text.substring(2).toLongOrNull(16)
        } else {
            text.toLongOrNull()
        }
    }

    private fun JsonObject.intField(key: String): Int? {
        val prim = this[key] as? JsonPrimitive ?: return null
        prim.intOrNull?.let { return it }
        return prim.longOrNull?.toInt()
    }
}

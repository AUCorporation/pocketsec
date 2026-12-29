package com.aucorp.pocketsec.core.execution

import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.io.FileNotFoundException
import java.io.IOException
import java.io.InputStreamReader
import java.nio.file.Files
import java.nio.file.LinkOption

/**
 * Supported export formats for archived scan logs.
 */
enum class LogArchiveFormat(val extension: String) {
    TXT("txt"),
    XML("xml"),
}

/**
 * Metadata summary for an archived scan/terminal log stored in app-private `logs/`.
 */
data class SavedLogInfo(
    val fileName: String,
    val toolName: String,
    val lastModifiedMs: Long,
    val sizeBytes: Long,
    val extension: String,
)

/**
 * OOM-safe bounded preview of an archived log file.
 */
data class LogPreviewResult(
    val fileName: String,
    val content: String,
    val lineCount: Int,
    val byteSize: Long,
    val truncated: Boolean,
    val lines: List<String> = emptyList(),
)

/**
 * Exports, lists, previews, shares, and deletes scan output logs safely inside app-private [logsDir].
 */
class OutputArchiver(
    private val logsDir: File,
) {

    fun archiveLines(
        baseName: String,
        lines: List<LogLine>,
        format: LogArchiveFormat = LogArchiveFormat.TXT,
    ): File {
        val target = resolveSafeArchiveFile(baseName, format)
        val payload = when (format) {
            LogArchiveFormat.TXT -> buildPlainText(lines)
            LogArchiveFormat.XML -> buildXml(lines)
        }
        target.writeText(payload, Charsets.UTF_8)
        return target
    }

    fun exportTxt(
        toolId: String,
        lines: List<LogLine>,
        timestampMs: Long = System.currentTimeMillis(),
    ): File {
        val safeToolId = validateToolId(toolId)
        return archiveLines("${safeToolId}_$timestampMs", lines, LogArchiveFormat.TXT)
    }

    suspend fun exportTxtAsync(
        toolId: String,
        lines: List<LogLine>,
        timestampMs: Long = System.currentTimeMillis(),
        ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
    ): File = withContext(ioDispatcher) {
        exportTxt(toolId = toolId, lines = lines, timestampMs = timestampMs)
    }

    fun exportXml(
        toolId: String,
        lines: List<LogLine>,
        timestampMs: Long = System.currentTimeMillis(),
    ): File {
        val safeToolId = validateToolId(toolId)
        return archiveLines("${safeToolId}_$timestampMs", lines, LogArchiveFormat.XML)
    }

    suspend fun exportXmlAsync(
        toolId: String,
        lines: List<LogLine>,
        timestampMs: Long = System.currentTimeMillis(),
        ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
    ): File = withContext(ioDispatcher) {
        exportXml(toolId = toolId, lines = lines, timestampMs = timestampMs)
    }

    fun archiveRawText(
        baseName: String,
        content: String,
        format: LogArchiveFormat = LogArchiveFormat.TXT,
    ): File {
        val target = resolveSafeArchiveFile(baseName, format)
        val payload = when (format) {
            LogArchiveFormat.TXT -> content
            LogArchiveFormat.XML -> buildRawXml(content)
        }
        target.writeText(payload, Charsets.UTF_8)
        return target
    }

    fun listArchivedLogs(): List<File> {
        if (!logsDir.isDirectory) return emptyList()
        val entries = logsDir.listFiles() ?: return emptyList()
        return entries
            .filter { file ->
                val path = file.toPath()
                !Files.isSymbolicLink(path) && Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)
            }
            .sortedByDescending { it.lastModified() }
    }

    /**
     * Lists metadata for regular `.txt` and `.xml` log archives inside [logsDir], newest-first,
     * strictly skipping symbolic links and unexpected file extensions.
     */
    fun listArchiveDetails(): List<SavedLogInfo> {
        if (!logsDir.isDirectory) return emptyList()
        val canonicalLogsDir = logsDir.canonicalFile
        val entries = canonicalLogsDir.listFiles() ?: return emptyList()

        return entries
            .mapNotNull { file ->
                val path = file.toPath()
                if (Files.isSymbolicLink(path) || !Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)) {
                    return@mapNotNull null
                }
                val ext = file.extension.lowercase()
                if (ext !in ALLOWED_EXTENSIONS) {
                    return@mapNotNull null
                }
                val canonical = runCatching { file.canonicalFile }.getOrNull() ?: return@mapNotNull null
                if (!isConfined(canonicalLogsDir, canonical)) {
                    return@mapNotNull null
                }
                val stem = file.nameWithoutExtension
                val toolName = stem.substringBefore('_').ifBlank { stem }
                val sizeBytes = runCatching { Files.size(path) }.getOrDefault(0L)
                SavedLogInfo(
                    fileName = file.name,
                    toolName = toolName,
                    lastModifiedMs = file.lastModified(),
                    sizeBytes = sizeBytes,
                    extension = ext,
                )
            }
            .sortedByDescending { it.lastModifiedMs }
    }

    suspend fun listArchivesAsync(
        ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
    ): List<SavedLogInfo> = withContext(ioDispatcher) {
        listArchiveDetails()
    }

    /**
     * Streams a bounded preview of [fileName] enforcing both [maxBytes] and [maxLines] so huge
     * scan archives cannot cause OOM on low-RAM Android devices.
     */
    fun readArchivePreview(
        fileName: String,
        maxBytes: Int = DEFAULT_PREVIEW_MAX_BYTES,
        maxLines: Int = DEFAULT_PREVIEW_MAX_LINES,
    ): LogPreviewResult {
        require(maxBytes > 0) { "maxBytes must be positive." }
        require(maxLines > 0) { "maxLines must be positive." }

        val target = resolveShareableFile(fileName)
        val totalByteSize = Files.size(target.toPath())
        val initialCapacity = minOf(totalByteSize, maxBytes.toLong()).toInt().coerceAtLeast(0)
        val contentBuilder = StringBuilder(initialCapacity)
        val previewLines = ArrayList<String>(minOf(maxLines, 256))
        val lineBuilder = StringBuilder(128)
        var lineCount = 0
        var accumulatedBytes = 0
        var truncated = false

        fun flushLineBuilder() {
            val end = if (lineBuilder.isNotEmpty() && lineBuilder[lineBuilder.length - 1] == '\r') {
                lineBuilder.length - 1
            } else {
                lineBuilder.length
            }
            previewLines.add(lineBuilder.substring(0, end))
            lineBuilder.setLength(0)
        }

        InputStreamReader(target.inputStream(), Charsets.UTF_8).use { reader ->
            val chunk = CharArray(PREVIEW_READ_CHUNK_SIZE)
            var currentLineHasChars = false

            outer@ while (true) {
                val read = reader.read(chunk)
                if (read == -1) break

                for (i in 0 until read) {
                    val ch = chunk[i]
                    val charBytes = utf8ByteLength(ch)
                    if (accumulatedBytes + charBytes > maxBytes) {
                        truncated = true
                        break@outer
                    }
                    if (ch == '\n') {
                        lineCount += 1
                        currentLineHasChars = false
                        contentBuilder.append(ch)
                        accumulatedBytes += charBytes
                        flushLineBuilder()
                        if (lineCount >= maxLines) {
                            // Check whether more content exists beyond maxLines.
                            val hasRemainingInChunk = i + 1 < read
                            val hasMoreInStream = hasRemainingInChunk || reader.read() != -1
                            if (hasMoreInStream) {
                                truncated = true
                            }
                            break@outer
                        }
                    } else {
                        currentLineHasChars = true
                        contentBuilder.append(ch)
                        lineBuilder.append(ch)
                        accumulatedBytes += charBytes
                    }
                }
            }

            if (currentLineHasChars && lineCount < maxLines) {
                lineCount += 1
                flushLineBuilder()
            }
        }

        return LogPreviewResult(
            fileName = target.name,
            content = contentBuilder.toString(),
            lineCount = lineCount,
            byteSize = totalByteSize,
            truncated = truncated,
            lines = previewLines.toList(),
        )
    }

    suspend fun readArchivePreviewAsync(
        fileName: String,
        maxBytes: Int = DEFAULT_PREVIEW_MAX_BYTES,
        maxLines: Int = DEFAULT_PREVIEW_MAX_LINES,
        ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
    ): LogPreviewResult = withContext(ioDispatcher) {
        readArchivePreview(
            fileName = fileName,
            maxBytes = maxBytes,
            maxLines = maxLines,
        )
    }

    /**
     * Resolves an existing regular `.txt`/`.xml` log file strictly confined inside [logsDir]
     * for safe reading or `FileProvider` sharing.
     */
    fun resolveShareableFile(fileName: String): File {
        val validatedName = validateFileName(fileName)
        val ext = validatedName.substringAfterLast('.', "").lowercase()
        require(ext in ALLOWED_EXTENSIONS) {
            "Unsupported archive extension for '$validatedName': only .txt and .xml are permitted."
        }
        if (!logsDir.isDirectory) {
            throw FileNotFoundException("Logs directory does not exist.")
        }
        val canonicalLogsDir = logsDir.canonicalFile
        val rawTarget = File(canonicalLogsDir, validatedName)
        val rawPath = rawTarget.toPath()
        if (Files.isSymbolicLink(rawPath)) {
            throw SecurityException("Refusing to access symbolic link in logs directory: ${rawTarget.name}")
        }
        val target = rawTarget.canonicalFile
        ensureConfined(canonicalLogsDir, target)

        val targetPath = target.toPath()
        if (!Files.exists(targetPath, LinkOption.NOFOLLOW_LINKS) ||
            !Files.isRegularFile(targetPath, LinkOption.NOFOLLOW_LINKS)
        ) {
            throw FileNotFoundException("Archived log not found: $validatedName")
        }
        return target
    }

    fun deleteArchive(fileName: String): Boolean {
        val validatedName = validateFileName(fileName)
        if (!logsDir.isDirectory) return false
        val canonicalLogsDir = logsDir.canonicalFile
        val rawTarget = File(canonicalLogsDir, validatedName)
        val rawPath = rawTarget.toPath()
        if (Files.isSymbolicLink(rawPath)) {
            return false
        }
        val target = rawTarget.canonicalFile
        ensureConfined(canonicalLogsDir, target)

        val targetPath = target.toPath()
        if (!Files.isRegularFile(targetPath, LinkOption.NOFOLLOW_LINKS)) {
            return false
        }
        return Files.deleteIfExists(targetPath)
    }

    suspend fun deleteArchiveAsync(
        fileName: String,
        ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
    ): Boolean = withContext(ioDispatcher) {
        deleteArchive(fileName)
    }

    /**
     * Safely deletes all regular `.txt` and `.xml` archives inside [logsDir], skipping symlinks.
     */
    fun clearAllArchives(): Int {
        if (!logsDir.isDirectory) return 0
        val canonicalLogsDir = logsDir.canonicalFile
        val entries = canonicalLogsDir.listFiles() ?: return 0
        var deleted = 0
        for (file in entries) {
            val path = file.toPath()
            if (Files.isSymbolicLink(path) || !Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)) {
                continue
            }
            val ext = file.extension.lowercase()
            if (ext !in ALLOWED_EXTENSIONS) continue
            val canonical = runCatching { file.canonicalFile }.getOrNull() ?: continue
            if (!isConfined(canonicalLogsDir, canonical)) continue
            if (runCatching { Files.deleteIfExists(canonical.toPath()) }.getOrDefault(false)) {
                deleted += 1
            }
        }
        return deleted
    }

    suspend fun clearAllArchivesAsync(
        ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
    ): Int = withContext(ioDispatcher) {
        clearAllArchives()
    }

    private fun resolveSafeArchiveFile(baseName: String, format: LogArchiveFormat): File {
        val validated = validateFileName(baseName)
        val suffix = ".${format.extension}"
        val finalName = if (validated.endsWith(suffix, ignoreCase = true)) {
            validated
        } else {
            "$validated$suffix"
        }

        if (!logsDir.exists() && !logsDir.mkdirs()) {
            throw IOException("Failed to create logs directory: ${logsDir.path}")
        }
        val canonicalLogsDir = logsDir.canonicalFile
        val rawTarget = File(canonicalLogsDir, finalName)
        if (Files.isSymbolicLink(rawTarget.toPath())) {
            throw SecurityException("Refusing to overwrite symbolic link in logs directory: ${rawTarget.name}")
        }
        val target = rawTarget.canonicalFile
        ensureConfined(canonicalLogsDir, target)
        return target
    }

    private fun validateFileName(name: String): String {
        require(
            name.isNotBlank() &&
                FILE_NAME_REGEX.matches(name) &&
                name != "." &&
                name != ".." &&
                !name.contains("..") &&
                !name.contains('\u0000')
        ) {
            "Invalid archive filename '$name': must match ^[a-zA-Z0-9._-]+$ without '..'."
        }
        return name
    }

    private fun validateToolId(toolId: String): String {
        require(TOOL_ID_REGEX.matches(toolId)) {
            "Invalid toolId '$toolId': must match ^[a-zA-Z0-9_-]+$."
        }
        return toolId
    }

    private fun isConfined(canonicalLogsDir: File, target: File): Boolean {
        val prefix = canonicalLogsDir.path + File.separator
        return target.path.startsWith(prefix)
    }

    private fun ensureConfined(canonicalLogsDir: File, target: File) {
        if (!isConfined(canonicalLogsDir, target)) {
            throw SecurityException("Archive path '${target.path}' escapes logs directory.")
        }
    }

    private fun utf8ByteLength(ch: Char): Int {
        val code = ch.code
        return when {
            code <= 0x7F -> 1
            code <= 0x7FF -> 2
            else -> 3
        }
    }

    private fun buildPlainText(lines: List<LogLine>): String = buildString {
        for (line in lines) {
            append('[')
            append(line.timestampMs)
            append("] [")
            append(line.stream.name)
            append("] ")
            append(line.text)
            append('\n')
        }
    }

    private fun buildXml(lines: List<LogLine>): String = buildString {
        append("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n")
        append("<pocketsec-log>\n")
        for (line in lines) {
            append("  <entry timestamp=\"")
            append(line.timestampMs)
            append("\" stream=\"")
            append(escapeXml(line.stream.name))
            append("\">")
            append(escapeXml(line.text))
            append("</entry>\n")
        }
        append("</pocketsec-log>\n")
    }

    private fun buildRawXml(content: String): String = buildString {
        append("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n")
        append("<pocketsec-log>\n")
        append("  <raw>")
        append(escapeXml(content))
        append("</raw>\n")
        append("</pocketsec-log>\n")
    }

    companion object {
        const val DEFAULT_PREVIEW_MAX_BYTES: Int = 128 * 1024
        const val DEFAULT_PREVIEW_MAX_LINES: Int = 1_500
        private const val PREVIEW_READ_CHUNK_SIZE: Int = 4_096
        private val FILE_NAME_REGEX = Regex("^[a-zA-Z0-9._-]+$")
        private val TOOL_ID_REGEX = Regex("^[a-zA-Z0-9_-]+$")
        private val ALLOWED_EXTENSIONS = setOf("txt", "xml")

        /**
         * Escapes XML 1.0 special characters (`&`, `<`, `>`, `"`, `'`) and strips invalid XML
         * control characters so archived XML is always well-formed.
         */
        fun escapeXml(input: String): String = buildString(input.length) {
            for (ch in input) {
                when (ch) {
                    '&' -> append("&amp;")
                    '<' -> append("&lt;")
                    '>' -> append("&gt;")
                    '"' -> append("&quot;")
                    '\'' -> append("&apos;")
                    '\t', '\n', '\r' -> append(ch)
                    else -> {
                        val code = ch.code
                        if (code >= 0x20 && code != 0xFFFE && code != 0xFFFF) {
                            append(ch)
                        }
                    }
                }
            }
        }
    }
}

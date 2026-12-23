package com.aucorp.pocketsec.core.execution

import java.io.File
import java.io.IOException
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
 * Exports, lists, and deletes scan output logs safely inside app-private [logsDir].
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

    private fun ensureConfined(canonicalLogsDir: File, target: File) {
        val prefix = canonicalLogsDir.path + File.separator
        if (!target.path.startsWith(prefix)) {
            throw SecurityException("Archive path '${target.path}' escapes logs directory.")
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
        private val FILE_NAME_REGEX = Regex("^[a-zA-Z0-9._-]+$")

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

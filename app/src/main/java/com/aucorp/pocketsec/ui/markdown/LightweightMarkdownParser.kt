package com.aucorp.pocketsec.ui.markdown

/**
 * Structured block elements emitted by [LightweightMarkdownParser].
 */
sealed interface MarkdownBlock {
    data class Heading(
        val level: Int,
        val text: String,
    ) : MarkdownBlock

    data class Paragraph(
        val text: String,
    ) : MarkdownBlock

    data class BulletList(
        val items: List<String>,
    ) : MarkdownBlock

    data class CodeBlock(
        val language: String?,
        val code: String,
    ) : MarkdownBlock

    data class Table(
        val headers: List<String>,
        val rows: List<List<String>>,
    ) : MarkdownBlock
}

/**
 * Dependency-free, WebView-free Markdown parser tailored for PocketSec offline guides.
 *
 * Gracefully handles malformed input, unclosed code fences, and uneven table columns.
 */
object LightweightMarkdownParser {

    private val HEADING_REGEX = Regex("^(#{1,3})\\s+(.+)$")
    private val BULLET_ITEM_REGEX = Regex("^[-*]\\s+(.+)$")
    private val NUMBERED_ITEM_REGEX = Regex("^\\d+\\.\\s+(.+)$")
    private val TABLE_SEPARATOR_REGEX =
        Regex("^\\|?\\s*:?-{3,}:?\\s*(\\|\\s*:?-{3,}:?\\s*)*\\|?\\s*$")

    fun parse(markdown: String): List<MarkdownBlock> {
        if (markdown.isBlank()) return emptyList()

        val lines = markdown
            .replace("\r\n", "\n")
            .replace("\r", "\n")
            .split('\n')

        val blocks = mutableListOf<MarkdownBlock>()
        var index = 0

        while (index < lines.size) {
            val rawLine = lines[index]
            val trimmed = rawLine.trim()

            if (trimmed.isEmpty()) {
                index++
                continue
            }

            // Fenced code block (```lang ... ```)
            if (trimmed.startsWith("```")) {
                val language = trimmed.removePrefix("```").trim().ifEmpty { null }
                val codeLines = mutableListOf<String>()
                index++
                while (index < lines.size && !lines[index].trim().startsWith("```")) {
                    codeLines.add(lines[index])
                    index++
                }
                if (index < lines.size && lines[index].trim().startsWith("```")) {
                    index++
                }
                blocks.add(
                    MarkdownBlock.CodeBlock(
                        language = language,
                        code = codeLines.joinToString("\n"),
                    )
                )
                continue
            }

            // Heading (#, ##, ###)
            val headingMatch = HEADING_REGEX.matchEntire(trimmed)
            if (headingMatch != null) {
                blocks.add(
                    MarkdownBlock.Heading(
                        level = headingMatch.groupValues[1].length,
                        text = headingMatch.groupValues[2].trim(),
                    )
                )
                index++
                continue
            }

            // GFM pipe table
            if (isTableHeader(lines, index)) {
                val headers = splitTableRow(rawLine)
                val rows = mutableListOf<List<String>>()
                index += 2 // Skip header and separator line
                while (index < lines.size) {
                    val rowLine = lines[index]
                    if (rowLine.trim().isEmpty() || !rowLine.contains('|')) {
                        break
                    }
                    rows.add(normalizeRowColumns(splitTableRow(rowLine), headers.size))
                    index++
                }
                blocks.add(MarkdownBlock.Table(headers = headers, rows = rows))
                continue
            }

            // Bullet or numbered list
            val listItemText = extractListItem(trimmed)
            if (listItemText != null) {
                val items = mutableListOf(listItemText)
                index++
                while (index < lines.size) {
                    val nextTrimmed = lines[index].trim()
                    val nextItem = extractListItem(nextTrimmed) ?: break
                    items.add(nextItem)
                    index++
                }
                blocks.add(MarkdownBlock.BulletList(items = items))
                continue
            }

            // Paragraph
            val paragraphLines = mutableListOf(trimmed)
            index++
            while (index < lines.size) {
                val nextLine = lines[index]
                val nextTrimmed = nextLine.trim()
                if (nextTrimmed.isEmpty() ||
                    nextTrimmed.startsWith("```") ||
                    HEADING_REGEX.matches(nextTrimmed) ||
                    extractListItem(nextTrimmed) != null ||
                    isTableHeader(lines, index)
                ) {
                    break
                }
                paragraphLines.add(nextTrimmed)
                index++
            }
            blocks.add(MarkdownBlock.Paragraph(text = paragraphLines.joinToString(" ")))
        }

        return blocks
    }

    private fun extractListItem(trimmedLine: String): String? {
        BULLET_ITEM_REGEX.matchEntire(trimmedLine)?.let { return it.groupValues[1].trim() }
        NUMBERED_ITEM_REGEX.matchEntire(trimmedLine)?.let { return it.groupValues[1].trim() }
        return null
    }

    private fun isTableHeader(lines: List<String>, index: Int): Boolean {
        if (index + 1 >= lines.size) return false
        val headerLine = lines[index].trim()
        val separatorLine = lines[index + 1].trim()
        return headerLine.contains('|') && TABLE_SEPARATOR_REGEX.matches(separatorLine)
    }

    private fun splitTableRow(line: String): List<String> {
        var cleaned = line.trim()
        if (cleaned.startsWith('|')) cleaned = cleaned.drop(1)
        if (cleaned.endsWith('|')) cleaned = cleaned.dropLast(1)
        return cleaned.split('|').map { it.trim() }
    }

    private fun normalizeRowColumns(row: List<String>, expectedSize: Int): List<String> {
        if (row.size == expectedSize) return row
        if (row.size > expectedSize) return row.take(expectedSize)
        return row + List(expectedSize - row.size) { "" }
    }
}

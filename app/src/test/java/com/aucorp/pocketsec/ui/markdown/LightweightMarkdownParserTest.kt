package com.aucorp.pocketsec.ui.markdown

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class LightweightMarkdownParserTest {

    @Test
    fun parsesHeadingsParagraphsListsAndCodeBlocks() {
        val markdown = """
            # Title
            Intro line one
            intro line two.

            ## Flags
            - `-sT`: TCP connect
            * `-sV`: Version detection

            ### Steps
            1. Pick a target
            2. Run the scan

            ```sh
            nmap -sT -sV 10.10.10.10
            ```
        """.trimIndent()

        val blocks = LightweightMarkdownParser.parse(markdown)

        assertEquals(7, blocks.size)
        assertEquals(MarkdownBlock.Heading(1, "Title"), blocks[0])
        assertEquals(MarkdownBlock.Paragraph("Intro line one intro line two."), blocks[1])
        assertEquals(MarkdownBlock.Heading(2, "Flags"), blocks[2])
        assertEquals(
            MarkdownBlock.BulletList(listOf("`-sT`: TCP connect", "`-sV`: Version detection")),
            blocks[3],
        )
        assertEquals(MarkdownBlock.Heading(3, "Steps"), blocks[4])
        assertEquals(
            MarkdownBlock.BulletList(listOf("Pick a target", "Run the scan")),
            blocks[5],
        )
        assertEquals(
            MarkdownBlock.CodeBlock("sh", "nmap -sT -sV 10.10.10.10"),
            blocks[6],
        )
    }

    @Test
    fun parsesPipeTablesAndNormalizesUnevenColumns() {
        val markdown = """
            | Flag | Root | Notes |
            | --- | :---: | ---: |
            | -sT | No | Safe default |
            | -sS | Yes |
            | -O | Yes | OS guess | extra |
        """.trimIndent()

        val blocks = LightweightMarkdownParser.parse(markdown)
        assertEquals(1, blocks.size)

        val table = blocks[0] as MarkdownBlock.Table
        assertEquals(listOf("Flag", "Root", "Notes"), table.headers)
        assertEquals(
            listOf(
                listOf("-sT", "No", "Safe default"),
                listOf("-sS", "Yes", ""),
                listOf("-O", "Yes", "OS guess"),
            ),
            table.rows,
        )
    }

    @Test
    fun handlesUnclosedCodeFenceAndBlankInputGracefully() {
        assertTrue(LightweightMarkdownParser.parse("   \n\n ").isEmpty())

        val unclosed = """
            ```bash
            echo hello
            nmap 127.0.0.1
        """.trimIndent()

        val blocks = LightweightMarkdownParser.parse(unclosed)
        assertEquals(1, blocks.size)
        assertEquals(
            MarkdownBlock.CodeBlock("bash", "echo hello\nnmap 127.0.0.1"),
            blocks[0],
        )
    }

    @Test
    fun parsesRealNmapGuideMarkdown() {
        val guideFile = resolveGuideFile("nmap.md")
        val blocks = LightweightMarkdownParser.parse(guideFile.readText(Charsets.UTF_8))

        assertTrue(blocks.isNotEmpty())
        assertTrue(blocks.any { it is MarkdownBlock.Heading && it.level == 1 && it.text == "Nmap" })
        assertTrue(blocks.any { it is MarkdownBlock.BulletList })
        assertTrue(blocks.any { it is MarkdownBlock.CodeBlock && it.language == "sh" })
    }

    private fun resolveGuideFile(name: String): File {
        val candidates = listOf(
            File("src/main/assets/guides/$name"),
            File("app/src/main/assets/guides/$name"),
        )
        return candidates.firstOrNull(File::isFile)
            ?: error("Could not locate guides/$name from ${File(".").absolutePath}")
    }
}

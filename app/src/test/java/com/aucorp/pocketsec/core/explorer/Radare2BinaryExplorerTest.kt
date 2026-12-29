package com.aucorp.pocketsec.core.explorer

import com.aucorp.pocketsec.core.execution.LogLine
import com.aucorp.pocketsec.core.execution.ModuleNotInstalledException
import com.aucorp.pocketsec.core.execution.StreamType
import com.aucorp.pocketsec.data.AssetReader
import com.aucorp.pocketsec.data.CatalogRepository
import com.aucorp.pocketsec.domain.model.ToolManifest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class Radare2BinaryExplorerTest {

    private val radare2Manifest: ToolManifest by lazy {
        val assetsDir = resolveAssetsDir()
        CatalogRepository(
            assetReader = object : AssetReader {
                override fun readText(assetPath: String): String = File(assetsDir, assetPath).readText(Charsets.UTF_8)
            },
        ).loadManifest("radare2")
    }

    @Test
    fun parseSectionsHandlesNoisyPrefixSuffixAndEmbeddedBrackets(): Unit {
        val raw = """
            WARN: Relocs has not been applied. Please use `-e bin.relocs.apply=true` or `-e bin.cache=true` next time
            INFO: Loading ELF headers [64-bit]
            [{"name":".text","size":4096,"vsize":4096,"perm":"-r-x","paddr":4096,"vaddr":4198400},{"name":".rodata[meta] \"quoted\"","size":512,"vsize":512,"perm":"-r--","paddr":8192,"vaddr":4202496}]
            INFO: Done [ok]
        """.trimIndent()

        val result = Radare2JsonParser.parseSections(raw)
        assertNull(result.parseError)
        assertFalse(result.truncated)
        assertEquals(2, result.entries.size)

        val first = result.entries[0]
        assertEquals(".text", first.name)
        assertEquals(4198400L, first.vaddr)
        assertEquals("0x401000", first.vaddrHex)
        assertEquals(4096L, first.size)
        assertEquals("-r-x", first.perm)

        val second = result.entries[1]
        assertEquals(".rodata[meta] \"quoted\"", second.name)
        assertEquals(4202496L, second.vaddr)
        assertEquals("0x402000", second.vaddrHex)
        assertEquals(512L, second.size)
        assertEquals("-r--", second.perm)
    }

    @Test
    fun parseStringsHandlesNoisyOutputEmbeddedBracketsAndControlChars(): Unit {
        val rawStdout = """
            WARN: bin.strings scanning .rodata
            [{"vaddr":4202512,"paddr":8208,"section":".rodata","type":"ascii","string":"Usage: demo [host] [port]\n\u001b[31msecret\u0007\u0000flag"},{"vaddr":4202560,"section":".data","type":"utf8","string":"{\"k\":[1,2]}"}]
            INFO: Finished
        """.trimIndent()

        val logLines = listOf(
            LogLine(1L, StreamType.STDERR, "[WARN] stderr noise [{\"string\":\"ignored\"}]"),
            LogLine(2L, StreamType.STDOUT, rawStdout),
        )

        val result = Radare2JsonParser.parseStringsFromLogLines(logLines)
        assertNull(result.parseError)
        assertFalse(result.truncated)
        assertEquals(2, result.entries.size)

        val first = result.entries[0]
        assertEquals(4202512L, first.vaddr)
        assertEquals("0x402010", first.vaddrHex)
        assertEquals(".rodata", first.section)
        assertEquals("ascii", first.type)
        assertEquals("Usage: demo [host] [port]\\nsecretflag", first.value)
        assertFalse(first.value.any { it.isISOControl() })

        val second = result.entries[1]
        assertEquals("{\"k\":[1,2]}", second.value)
        assertEquals(".data", second.section)
        assertEquals("utf8", second.type)
    }

    @Test
    fun parseFunctionsHandlesNoisyAnalysisOutputAndRealisticAflj(): Unit {
        val raw = """
            [x] Analyze all flags starting with sym. and entry0 (aa)
            WARN: Some warning [non-json]
            [{"offset":4198464,"name":"sym.main","size":128,"is-pure":"false","realsz":128,"cc":3,"nbbs":4},{"offset":4198600,"name":"sym.helper[0]","size":48,"cc":1,"nbbs":1}]
            INFO: Done
        """.trimIndent()

        val result = Radare2JsonParser.parseFunctions(raw)
        assertNull(result.parseError)
        assertFalse(result.truncated)
        assertEquals(2, result.entries.size)

        assertEquals("sym.main", result.entries[0].name)
        assertEquals(4198464L, result.entries[0].offset)
        assertEquals("0x401040", result.entries[0].offsetHex)
        assertEquals(128L, result.entries[0].size)
        assertEquals(3, result.entries[0].cc)
        assertEquals(4, result.entries[0].nbbs)

        assertEquals("sym.helper[0]", result.entries[1].name)
        assertEquals(4198600L, result.entries[1].offset)
    }

    @Test
    fun parseEnforcesOomCapsForSectionsStringsFunctionsAndCharLimits(): Unit {
        val manySections = (0 until Radare2ExplorerCaps.MAX_SECTIONS + 15).joinToString(
            prefix = "[",
            postfix = "]",
        ) { idx ->
            """{"name":".sec$idx","vaddr":${4096 + idx * 16},"size":16,"perm":"-r--"}"""
        }
        val sectionsResult = Radare2JsonParser.parseSections(manySections)
        assertNull(sectionsResult.parseError)
        assertTrue(sectionsResult.truncated)
        assertEquals(Radare2ExplorerCaps.MAX_SECTIONS, sectionsResult.entries.size)

        val longText = "A".repeat(Radare2ExplorerCaps.MAX_STRING_CHARS + 120)
        val manyStrings = (0 until Radare2ExplorerCaps.MAX_STRINGS + 10).joinToString(
            prefix = "[",
            postfix = "]",
        ) { idx ->
            val value = if (idx == 0) longText else "str_$idx"
            """{"vaddr":${8192 + idx},"section":".rodata","type":"ascii","string":"$value"}"""
        }
        val stringsResult = Radare2JsonParser.parseStrings(manyStrings)
        assertNull(stringsResult.parseError)
        assertTrue(stringsResult.truncated)
        assertEquals(Radare2ExplorerCaps.MAX_STRINGS, stringsResult.entries.size)
        assertEquals(Radare2ExplorerCaps.MAX_STRING_CHARS, stringsResult.entries[0].value.length)
        assertTrue(stringsResult.entries[0].value.endsWith("…"))

        val longFuncName = "sym." + "f".repeat(Radare2ExplorerCaps.MAX_NAME_CHARS + 80)
        val manyFunctions = (0 until Radare2ExplorerCaps.MAX_FUNCTIONS + 20).joinToString(
            prefix = "[",
            postfix = "]",
        ) { idx ->
            val name = if (idx == 0) longFuncName else "fcn.$idx"
            """{"offset":${4096 + idx * 32},"name":"$name","size":32,"cc":1,"nbbs":1}"""
        }
        val functionsResult = Radare2JsonParser.parseFunctions(manyFunctions)
        assertNull(functionsResult.parseError)
        assertTrue(functionsResult.truncated)
        assertEquals(Radare2ExplorerCaps.MAX_FUNCTIONS, functionsResult.entries.size)
        assertEquals(Radare2ExplorerCaps.MAX_NAME_CHARS, functionsResult.entries[0].name.length)
        assertTrue(functionsResult.entries[0].name.endsWith("…"))
    }

    @Test
    fun parseRejectsOversizedJsonAbove4MiBWithoutCrashing(): Unit {
        val oversizedPayload = "[" + " ".repeat(Radare2ExplorerCaps.MAX_JSON_BYTES + 64) + "]"

        val sections = Radare2JsonParser.parseSections(oversizedPayload)
        assertTrue(sections.entries.isEmpty())
        assertNotNull(sections.parseError)
        assertTrue(sections.parseError!!.contains("4 MiB"))

        val strings = Radare2JsonParser.parseStrings(oversizedPayload)
        assertTrue(strings.entries.isEmpty())
        assertNotNull(strings.parseError)
        assertTrue(strings.parseError!!.contains("4 MiB"))

        val functions = Radare2JsonParser.parseFunctions(oversizedPayload)
        assertTrue(functions.entries.isEmpty())
        assertNotNull(functions.parseError)
        assertTrue(functions.parseError!!.contains("4 MiB"))
    }

    @Test
    fun parseHandlesMalformedEmptyAndEmptyArrayOutputGracefully(): Unit {
        val emptyArray = Radare2JsonParser.parseFunctions("WARN: no symbols\n[]\n")
        assertNull(emptyArray.parseError)
        assertTrue(emptyArray.entries.isEmpty())
        assertFalse(emptyArray.truncated)

        for (badInput in listOf(
            "",
            "   \n\t  ",
            "ERROR: Cannot open file",
            "[{\"name\":\"broken\"",
            "[x] Analyze all flags",
        )) {
            val sec = Radare2JsonParser.parseSections(badInput)
            assertTrue(sec.entries.isEmpty())
            assertNotNull("Expected parseError for '$badInput'", sec.parseError)

            val str = Radare2JsonParser.parseStrings(badInput)
            assertTrue(str.entries.isEmpty())
            assertNotNull("Expected parseError for '$badInput'", str.parseError)

            val fcn = Radare2JsonParser.parseFunctions(badInput)
            assertTrue(fcn.entries.isEmpty())
            assertNotNull("Expected parseError for '$badInput'", fcn.parseError)
        }
    }

    @Test
    fun parseSkipsDiagnosticEmptyBracketsBeforeRealJsonArray(): Unit {
        val raw = """
            WARN: relocs []
            INFO: extra empty [ ]
            [{"name":".text","size":4096,"vsize":4096,"perm":"-r-x","paddr":4096,"vaddr":4198400}]
        """.trimIndent()

        val result = Radare2JsonParser.parseSections(raw)
        assertNull(result.parseError)
        assertFalse(result.truncated)
        assertEquals(1, result.entries.size)
        assertEquals(".text", result.entries[0].name)
        assertEquals(4198400L, result.entries[0].vaddr)
        assertEquals("0x401000", result.entries[0].vaddrHex)
    }

    @Test
    fun parseBoundsWorstCaseUnclosedBracketBurstWithoutHanging(): Unit {
        val unclosedNoClosing = "[{".repeat(30_000)
        val resultNoClosing = Radare2JsonParser.parseSections(unclosedNoClosing)
        assertTrue(resultNoClosing.entries.isEmpty())
        assertNotNull(resultNoClosing.parseError)

        val unclosedWithTrailingClose = "[{".repeat(30_000) + "]"
        val resultTrailingClose = Radare2JsonParser.parseSections(unclosedWithTrailingClose)
        assertTrue(resultTrailingClose.entries.isEmpty())
        assertNotNull(resultTrailingClose.parseError)
    }

    @Test
    fun parseDisassemblyEnforcesLineAndCharCapsAndStripsAnsiAndControlChars(): Unit {
        val longLine = "0x00401000  " + "nop; ".repeat(80)
        val rawLines = buildList {
            add("\u001b[32m0x00401000\u001b[0m\tpush rbp\u0007\u0000")
            add(longLine)
            for (i in 0 until Radare2ExplorerCaps.MAX_DISASM_LINES + 50) {
                add("0x004010%02x  nop".format(i % 256))
            }
        }
        val logLines = listOf(
            LogLine(1L, StreamType.STDERR, "WARN: stderr ignored"),
            LogLine(2L, StreamType.STDOUT, rawLines.joinToString("\n")),
        )

        val result = Radare2JsonParser.parseDisassemblyFromLogLines(
            lines = logLines,
            functionName = "sym.main\u0007",
            offsetHex = "0x401000",
        )
        assertEquals("sym.main", result.functionName)
        assertEquals("0x401000", result.offsetHex)
        assertTrue(result.truncated)
        assertEquals(Radare2ExplorerCaps.MAX_DISASM_LINES, result.lines.size)
        assertEquals("0x00401000    push rbp", result.lines[0])
        assertEquals(Radare2ExplorerCaps.MAX_DISASM_LINE_CHARS, result.lines[1].length)
        assertTrue(result.lines[1].endsWith("…"))
        for (line in result.lines) {
            assertFalse(line.contains("\u001b["))
            assertFalse(line.any { it.isISOControl() })
        }
    }

    @Test
    fun commandBuilderBuildsReadOnlyCommandsAndNeverEmitsWriteMode(): Unit {
        val baseForm = mapOf<String, Any?>(
            "file_path" to "/work/challenge.elf",
            "write_mode" to true,
            "auto_analyze" to false,
            "command" to "wx 9090",
        )

        val sectionsCmd = Radare2ExplorerCommandBuilder.buildSectionsCommand(
            manifest = radare2Manifest,
            formValues = baseForm,
            isInstalled = { true },
        )
        assertEquals(
            listOf("r2", "-q", "-e", "scr.color=0", "-c", "iSj", "/work/challenge.elf"),
            sectionsCmd,
        )
        assertFalse("-w" in sectionsCmd)
        assertFalse("wx 9090" in sectionsCmd)

        val stringsCmd = Radare2ExplorerCommandBuilder.buildStringsCommand(
            manifest = radare2Manifest,
            formValues = baseForm,
            isInstalled = { true },
        )
        assertEquals(
            listOf("r2", "-q", "-e", "scr.color=0", "-c", "izj", "/work/challenge.elf"),
            stringsCmd,
        )
        assertFalse("-w" in stringsCmd)

        val functionsLightweightCmd = Radare2ExplorerCommandBuilder.buildFunctionsCommand(
            manifest = radare2Manifest,
            formValues = baseForm,
            isInstalled = { true },
        )
        assertEquals(
            listOf("r2", "-q", "-e", "scr.color=0", "-c", "aa", "-c", "aflj", "/work/challenge.elf"),
            functionsLightweightCmd,
        )
        assertFalse("-w" in functionsLightweightCmd)

        val autoAnalyzeForm = baseForm + ("auto_analyze" to true)
        val functionsAutoCmd = Radare2ExplorerCommandBuilder.buildFunctionsCommand(
            manifest = radare2Manifest,
            formValues = autoAnalyzeForm,
            isInstalled = { true },
        )
        assertEquals(
            listOf("r2", "-q", "-e", "scr.color=0", "-A", "-c", "aflj", "/work/challenge.elf"),
            functionsAutoCmd,
        )
        assertFalse("-w" in functionsAutoCmd)
    }

    @Test
    fun disassemblyCommandNeverInterpolatesUntrustedFunctionNameAndRejectsNegativeOffsets(): Unit {
        val maliciousAflj = """[{"offset":4198464,"name":"sym.evil;!id;rm -rf /","size":64,"cc":2,"nbbs":2}]"""
        val parsed = Radare2JsonParser.parseFunctions(maliciousAflj)
        assertEquals(1, parsed.entries.size)
        val maliciousFunc = parsed.entries[0]
        assertEquals("sym.evil;!id;rm -rf /", maliciousFunc.name)

        val form = mapOf<String, Any?>(
            "file_path" to "/work/challenge.elf",
            "write_mode" to true,
            "auto_analyze" to false,
        )

        val pdfCmd = Radare2ExplorerCommandBuilder.buildDisassemblyCommand(
            manifest = radare2Manifest,
            formValues = form,
            offset = maliciousFunc.offset,
            isInstalled = { true },
            linearFallback = false,
        )
        assertEquals(
            listOf("r2", "-q", "-e", "scr.color=0", "-c", "aa", "-c", "s 0x401040", "-c", "pdf", "/work/challenge.elf"),
            pdfCmd,
        )
        val joinedPdf = pdfCmd.joinToString(" ")
        assertFalse(joinedPdf.contains("sym.evil"))
        assertFalse(joinedPdf.contains(";"))
        assertFalse(joinedPdf.contains("!"))
        assertFalse(joinedPdf.contains("rm"))
        assertFalse("-w" in pdfCmd)

        val autoAnalyzePdfCmd = Radare2ExplorerCommandBuilder.buildDisassemblyCommand(
            manifest = radare2Manifest,
            formValues = form + ("auto_analyze" to true),
            offset = maliciousFunc.offset,
            isInstalled = { true },
            linearFallback = false,
        )
        assertEquals(
            listOf("r2", "-q", "-e", "scr.color=0", "-A", "-c", "s 0x401040", "-c", "pdf", "/work/challenge.elf"),
            autoAnalyzePdfCmd,
        )

        val fallbackCmd = Radare2ExplorerCommandBuilder.buildDisassemblyCommand(
            manifest = radare2Manifest,
            formValues = form,
            offset = maliciousFunc.offset,
            isInstalled = { true },
            linearFallback = true,
        )
        assertEquals(
            listOf("r2", "-q", "-e", "scr.color=0", "-c", "s 0x401040", "-c", "pd 120", "/work/challenge.elf"),
            fallbackCmd,
        )

        assertEquals("0x0", Radare2ExplorerCommandBuilder.formatValidatedHexAddress(0L))
        assertEquals("0x4010a0", Radare2ExplorerCommandBuilder.formatValidatedHexAddress(0x4010a0L))

        for (badOffset in listOf(-1L, -4096L, Long.MIN_VALUE)) {
            assertThrows(IllegalArgumentException::class.java) {
                Radare2ExplorerCommandBuilder.formatValidatedHexAddress(badOffset)
            }
            assertThrows(IllegalArgumentException::class.java) {
                Radare2ExplorerCommandBuilder.buildDisassemblyCommand(
                    manifest = radare2Manifest,
                    formValues = form,
                    offset = badOffset,
                    isInstalled = { true },
                )
            }
        }
    }

    @Test
    fun commandBuilderRejectsUninstalledModuleAndInvalidBinaryPaths(): Unit {
        val validForm = mapOf<String, Any?>("file_path" to "/work/challenge.elf")

        assertThrows(ModuleNotInstalledException::class.java) {
            Radare2ExplorerCommandBuilder.buildSectionsCommand(radare2Manifest, validForm) { false }
        }
        assertThrows(ModuleNotInstalledException::class.java) {
            Radare2ExplorerCommandBuilder.buildStringsCommand(radare2Manifest, validForm) { false }
        }
        assertThrows(ModuleNotInstalledException::class.java) {
            Radare2ExplorerCommandBuilder.buildFunctionsCommand(radare2Manifest, validForm) { false }
        }
        assertThrows(ModuleNotInstalledException::class.java) {
            Radare2ExplorerCommandBuilder.buildDisassemblyCommand(radare2Manifest, validForm, 0x1000L, { false })
        }

        for (invalidPath in listOf(
            "",
            "   ",
            "/etc/passwd",
            "/work/../etc/passwd",
            "-w",
            "/work/sample;id",
            "/work/sample\n.elf",
        )) {
            val badForm = mapOf<String, Any?>("file_path" to invalidPath)
            assertThrows(
                "Expected rejection for invalid binary path '$invalidPath'",
                IllegalArgumentException::class.java,
            ) {
                Radare2ExplorerCommandBuilder.buildSectionsCommand(radare2Manifest, badForm) { true }
            }
        }
    }

    private companion object {
        fun resolveAssetsDir(): File {
            val candidates = listOf(
                File("src/main/assets"),
                File("app/src/main/assets"),
            )
            return candidates.firstOrNull { it.isDirectory }
                ?: error("Unable to locate app/src/main/assets from ${File(".").absolutePath}")
        }
    }
}

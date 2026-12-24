package com.aucorp.pocketsec.core.execution

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Test
import java.io.File

class AnsiSanitizerTest {

    @Test
    fun suppressesExactRealDeviceSqlmapEscapeOnlyLines() {
        val sqlmapAltScreenSequence =
            "\u001b[?1049h\u001b[22;0;0t\u001b[1;24r\u001b(B\u001b[m\u001b[4l\u001b[?7h\u001b[24;1H\u001b[?1049l\u001b[23;0;0t"
        assertEquals("", AnsiSanitizer.strip(sqlmapAltScreenSequence))
        assertNull(AnsiSanitizer.sanitizeLine(sqlmapAltScreenSequence))

        val sqlmapKeypadResetSequence = "\u001b[?1l\u001b>"
        assertEquals("", AnsiSanitizer.strip(sqlmapKeypadResetSequence))
        assertNull(AnsiSanitizer.sanitizeLine(sqlmapKeypadResetSequence))

        // Escape sequences surrounded only by whitespace also suppress phantom blank lines.
        assertNull(AnsiSanitizer.sanitizeLine("   \u001b[?1l\u001b>  \t "))
    }

    @Test
    fun stripsMixedSqlmapControlAndSgrSequencesPreservingLogText() {
        val mixed =
            "\u001b[?1l\u001b>\u001b[32m[INFO]\u001b[0m testing connection to the target URL"
        assertEquals(
            "[INFO] testing connection to the target URL",
            AnsiSanitizer.sanitizeLine(mixed),
        )
    }

    @Test
    fun stripsOscDcsCharsetKeypadC1AndControlCharacters() {
        // OSC terminated by BEL and ST (ESC \)
        assertEquals("[INFO] done", AnsiSanitizer.strip("\u001b]0;sqlmap\u0007[INFO] done"))
        assertEquals("ok", AnsiSanitizer.strip("\u001b]0;title\u001b\\ok"))

        // DCS, SOS, PM, APC sequences terminated by ST
        assertEquals("after-dcs", AnsiSanitizer.strip("\u001bP1\$r0m\u001b\\after-dcs"))
        assertEquals("after-apc", AnsiSanitizer.strip("\u001b_Gpayload\u001b\\after-apc"))
        assertEquals("after-sos", AnsiSanitizer.strip("\u001bXignored\u001b\\after-sos"))
        assertEquals("after-pm", AnsiSanitizer.strip("\u001b^private\u001b\\after-pm"))

        // Charset shifts (ESC + intermediate + final)
        assertEquals("hello", AnsiSanitizer.strip("\u001b(B\u001b)0hello"))
        assertEquals("screen", AnsiSanitizer.strip("\u001b#8screen"))

        // Single-char ESC keypad / cursor save-restore sequences
        assertEquals("abc", AnsiSanitizer.strip("\u001b=abc\u001b>"))
        assertEquals("saved", AnsiSanitizer.strip("\u001b7saved\u001b8"))

        // C1 8-bit CSI
        assertEquals("red", AnsiSanitizer.strip("\u009b31mred\u009b0m"))

        // Stray BEL and NUL
        assertEquals("alert", AnsiSanitizer.strip("al\u0007er\u0000t"))
        assertNull(AnsiSanitizer.sanitizeLine("\u0007\u0000"))
    }

    @Test
    fun handlesTruncatedAndMalformedEscapeSequencesSafely() {
        assertEquals("tail", AnsiSanitizer.strip("tail\u001b"))
        assertEquals("tail", AnsiSanitizer.strip("tail\u001b["))
        assertEquals("tail", AnsiSanitizer.strip("tail\u001b[31;1"))
        assertEquals("tail", AnsiSanitizer.strip("tail\u001b]0;unterminated title"))
        assertEquals("tail", AnsiSanitizer.strip("tail\u001bPno-st-terminator"))
        assertEquals("tail", AnsiSanitizer.strip("tail\u001b("))
        assertEquals("tail", AnsiSanitizer.strip("tail\u009b38;5"))
        assertEquals("ok", AnsiSanitizer.strip("\u001b\u001b[32mok\u001b[0m"))
        assertNull(AnsiSanitizer.sanitizeLine("\u001b"))
    }

    @Test
    fun preservesNormalPlainTextUtf8TabsJsonUrlsAndIntentionalBlankLines() {
        val samples = listOf(
            "Starting Nmap 7.95 ( https://nmap.org )",
            "{\"status\":\"ok\",\"url\":\"https://example.com/path?a=1&b=2\"}",
            "80/tcp\topen\thttp\tnginx 1.26",
            "UTF-8 check: café ✓ 日本語",
            "   ",
        )
        for (sample in samples) {
            // Fast path must return the exact same String instance with zero allocations.
            assertSame(sample, AnsiSanitizer.strip(sample))
            assertSame(sample, AnsiSanitizer.sanitizeLine(sample))
        }

        // Intentional blank lines must be preserved.
        assertEquals("", AnsiSanitizer.sanitizeLine(""))
    }

    @Test
    fun processRunnerSanitizesAnsiOutputAndSuppressesEscapeOnlyLinesEndToEnd() = runBlocking {
        val printfBin = if (File("/usr/bin/printf").canExecute()) "/usr/bin/printf" else "printf"
        val rawPayload = buildString {
            append("\u001b[?1049h\u001b[22;0;0t\u001b[1;24r\u001b(B\u001b[m\u001b[4l\u001b[?7h\u001b[24;1H\u001b[?1049l\u001b[23;0;0t\n")
            append("\u001b[?1l\u001b>\u001b[32m[INFO]\u001b[0m testing connection to the target URL\n")
            append("\u001b[?1l\u001b>\n")
            append("\n")
            append("\u001b]0;sqlmap\u0007plain line\twith\ttabs\n")
        }

        val runner = ProcessRunner()
        val (exitCode, lines) = runner.runAndCollect(
            ProcessInvocation(command = listOf(printfBin, "%s", rawPayload))
        )

        assertEquals(0, exitCode)
        assertEquals(
            listOf(
                "[INFO] testing connection to the target URL",
                "",
                "plain line\twith\ttabs",
            ),
            lines.map { it.text },
        )
    }
}

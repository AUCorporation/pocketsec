package com.aucorp.pocketsec.core.execution

/**
 * Linear-time O(N) ANSI/VT100/ECMA-48 escape sequence sanitizer for terminal output lines.
 *
 * Designed as a defense-in-depth layer alongside `TERM=dumb` and `NO_COLOR=1` so raw terminal
 * control codes (SGR colors, alternate screen toggles, cursor movement, OSC titles, charset shifts,
 * keypad modes, BEL/NUL) never leak into plain-text logs.
 */
object AnsiSanitizer {

    private const val NUL: Char = '\u0000'
    private const val BEL: Char = '\u0007'
    private const val ESC: Char = '\u001B'
    private const val CSI_C1: Char = '\u009B'
    private const val ST_C1: Char = '\u009C'

    /**
     * Removes ANSI/VT100 escape sequences plus stray BEL/NUL control characters in O(N) time.
     *
     * Fast path returns [raw] with zero allocations when no escape or control trigger is present.
     */
    fun strip(raw: String): String {
        val len = raw.length
        var firstControlIdx = -1
        for (idx in 0 until len) {
            val ch = raw[idx]
            if (ch == ESC || ch == CSI_C1 || ch == BEL || ch == NUL) {
                firstControlIdx = idx
                break
            }
        }
        if (firstControlIdx < 0) return raw

        val out = StringBuilder(len)
        if (firstControlIdx > 0) {
            out.append(raw, 0, firstControlIdx)
        }

        var i = firstControlIdx
        while (i < len) {
            val ch = raw[i]
            when {
                ch == BEL || ch == NUL -> {
                    i++
                }

                ch == CSI_C1 -> {
                    i = skipCsiSequence(raw, i + 1)
                }

                ch == ESC -> {
                    if (i + 1 >= len) {
                        i++
                    } else {
                        val next = raw[i + 1]
                        i = when {
                            next == '[' -> skipCsiSequence(raw, i + 2)
                            next == ']' -> skipOscSequence(raw, i + 2)
                            next == 'P' || next == 'X' || next == '^' || next == '_' ->
                                skipStTerminatedSequence(raw, i + 2)
                            next.code in 0x20..0x2F -> skipIntermediateEscSequence(raw, i + 2)
                            next.code in 0x30..0x7E -> i + 2
                            else -> i + 1
                        }
                    }
                }

                else -> {
                    out.append(ch)
                    i++
                }
            }
        }
        return out.toString()
    }

    /**
     * Sanitizes a single output line.
     *
     * Intentional empty lines (`""`) are preserved. Lines that contained escape/control sequences
     * and become blank after stripping return `null` so escape-only control lines do not emit
     * phantom blank rows.
     */
    fun sanitizeLine(raw: String): String? {
        if (raw.isEmpty()) return raw
        val cleaned = strip(raw)
        if (cleaned != raw && cleaned.isBlank()) {
            return null
        }
        return cleaned
    }

    private fun skipCsiSequence(raw: String, start: Int): Int {
        val len = raw.length
        var j = start
        while (j < len && raw[j].code in 0x30..0x3F) {
            j++
        }
        while (j < len && raw[j].code in 0x20..0x2F) {
            j++
        }
        if (j < len && raw[j].code in 0x40..0x7E) {
            j++
        }
        return j
    }

    private fun skipOscSequence(raw: String, start: Int): Int {
        val len = raw.length
        var j = start
        while (j < len) {
            val ch = raw[j]
            if (ch == BEL || ch == ST_C1) {
                return j + 1
            }
            if (ch == ESC && j + 1 < len && raw[j + 1] == '\\') {
                return j + 2
            }
            j++
        }
        return len
    }

    private fun skipStTerminatedSequence(raw: String, start: Int): Int {
        val len = raw.length
        var j = start
        while (j < len) {
            val ch = raw[j]
            if (ch == ST_C1) {
                return j + 1
            }
            if (ch == ESC && j + 1 < len && raw[j + 1] == '\\') {
                return j + 2
            }
            j++
        }
        return len
    }

    private fun skipIntermediateEscSequence(raw: String, start: Int): Int {
        val len = raw.length
        var j = start
        while (j < len && raw[j].code in 0x20..0x2F) {
            j++
        }
        if (j < len && raw[j].code in 0x30..0x7E) {
            j++
        }
        return j
    }
}

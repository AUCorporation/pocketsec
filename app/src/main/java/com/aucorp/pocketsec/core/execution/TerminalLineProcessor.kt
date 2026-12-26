package com.aucorp.pocketsec.core.execution

/**
 * Shared streaming line processor for both [ProcessRunner] and [TerminalSessionManager].
 *
 * Handles:
 * - Accurate CRLF (`\r\n`) vs standalone CR (`\r`) overwrite detection across arbitrary chunk boundaries
 * - Delimiter-less `ffuf v2.3.0` pipe progress frames (`:: Progress: [...] ... :::: Progress: [...]`)
 * - Live chunk-end preview for active transient progress lines
 * - Bounded per-line length cap (`maxLineChars`)
 * - Defense-in-depth [AnsiSanitizer.sanitizeLine] stripping before emitting lines
 */
class TerminalLineProcessor(
    private val maxLineChars: Int = DEFAULT_MAX_LINE_CHARS,
    private val emitIncompleteLinesOnChunkEnd: Boolean = false,
    private val onCommitLine: suspend (String) -> Unit,
    private val onUpsertProgress: suspend (String) -> Unit,
    private val onFinalizeProgress: suspend () -> Unit,
) {
    init {
        require(maxLineChars > 0) { "maxLineChars must be positive." }
    }

    private val lineBuilder = StringBuilder(256)
    private var pendingCr = false
    private var inTransientLine = false

    suspend fun processChunk(buffer: CharArray, length: Int) {
        val count = minOf(length, buffer.size)
        for (i in 0 until count) {
            val ch = buffer[i]

            if (pendingCr) {
                if (ch == '\n') {
                    // Standard CRLF newline across or within chunks.
                    pendingCr = false
                    if (inTransientLine) {
                        if (lineBuilder.isNotEmpty()) {
                            emitProgress(clearBuilder = true)
                        }
                        inTransientLine = false
                        onFinalizeProgress()
                    } else {
                        emitCommit()
                    }
                    continue
                }

                if (ch == '\r') {
                    // Repeated CR: flush prior content as transient progress and keep pendingCr=true.
                    if (lineBuilder.isNotEmpty()) {
                        emitProgress(clearBuilder = true)
                    }
                    inTransientLine = true
                    continue
                }

                // Standalone CR followed by non-LF character: overwrite current transient line.
                pendingCr = false
                if (lineBuilder.isNotEmpty()) {
                    emitProgress(clearBuilder = true)
                }
                inTransientLine = true
            }

            when (ch) {
                '\n' -> {
                    if (inTransientLine) {
                        if (lineBuilder.isNotEmpty()) {
                            emitProgress(clearBuilder = true)
                        }
                        inTransientLine = false
                        onFinalizeProgress()
                    } else {
                        emitCommit()
                    }
                }

                '\r' -> {
                    pendingCr = true
                }

                else -> {
                    lineBuilder.append(ch)
                    if (ch == '[' &&
                        lineBuilder.length > PROGRESS_PREFIX.length &&
                        endsWith(lineBuilder, PROGRESS_PREFIX)
                    ) {
                        val priorFrame = lineBuilder.substring(0, lineBuilder.length - PROGRESS_PREFIX.length)
                        lineBuilder.setLength(0)
                        lineBuilder.append(PROGRESS_PREFIX)
                        inTransientLine = true
                        emitProgressText(priorFrame)
                    } else if (lineBuilder.length >= maxLineChars) {
                        lineBuilder.append(TRUNCATED_SUFFIX)
                        if (inTransientLine) {
                            emitProgress(clearBuilder = true)
                        } else {
                            emitCommit()
                        }
                    }
                }
            }
        }
    }

    /**
     * Emits a live preview of an in-progress transient line (or any incomplete line when
     * [emitIncompleteLinesOnChunkEnd] is enabled, such as interactive PTY prompts without `\n`)
     * at the end of a read chunk without clearing [lineBuilder].
     */
    suspend fun onChunkEnd() {
        if (!pendingCr &&
            lineBuilder.isNotEmpty() &&
            (emitIncompleteLinesOnChunkEnd || inTransientLine || startsWith(lineBuilder, PROGRESS_PREFIX))
        ) {
            inTransientLine = true
            emitProgress(clearBuilder = false)
        }
    }

    /**
     * Flushes any trailing buffered characters at EOF and finalizes active transient state.
     */
    suspend fun finish() {
        val wasTransient = pendingCr || inTransientLine
        pendingCr = false
        if (lineBuilder.isNotEmpty()) {
            if (wasTransient) {
                emitProgress(clearBuilder = true)
                inTransientLine = false
                onFinalizeProgress()
            } else {
                emitCommit()
            }
        } else if (inTransientLine) {
            inTransientLine = false
            onFinalizeProgress()
        }
    }

    private suspend fun emitCommit() {
        val rawText = lineBuilder.toString()
        lineBuilder.setLength(0)
        val cleaned = AnsiSanitizer.sanitizeLine(rawText) ?: return
        onCommitLine(cleaned)
    }

    private suspend fun emitProgress(clearBuilder: Boolean) {
        val rawText = lineBuilder.toString()
        if (clearBuilder) {
            lineBuilder.setLength(0)
        }
        emitProgressText(rawText)
    }

    private suspend fun emitProgressText(rawText: String) {
        val cleaned = AnsiSanitizer.sanitizeLine(rawText) ?: return
        onUpsertProgress(cleaned)
    }

    companion object {
        const val DEFAULT_MAX_LINE_CHARS: Int = 16_384
        const val PROGRESS_PREFIX: String = ":: Progress: ["
        const val TRUNCATED_SUFFIX: String = " [truncated]"

        private fun startsWith(sb: StringBuilder, prefix: String): Boolean {
            if (sb.length < prefix.length) return false
            for (idx in prefix.indices) {
                if (sb[idx] != prefix[idx]) return false
            }
            return true
        }

        private fun endsWith(sb: StringBuilder, suffix: String): Boolean {
            val offset = sb.length - suffix.length
            if (offset < 0) return false
            for (idx in suffix.indices) {
                if (sb[offset + idx] != suffix[idx]) return false
            }
            return true
        }
    }
}

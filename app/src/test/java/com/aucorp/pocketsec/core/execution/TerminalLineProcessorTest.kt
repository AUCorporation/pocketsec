package com.aucorp.pocketsec.core.execution

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class TerminalLineProcessorTest {

    private fun createProcessor(
        store: RingBufferLogStore,
        streamType: StreamType,
        maxLineChars: Int = TerminalLineProcessor.DEFAULT_MAX_LINE_CHARS,
    ): TerminalLineProcessor = TerminalLineProcessor(
        maxLineChars = maxLineChars,
        onCommitLine = { text ->
            store.append(
                LogLine(
                    timestampMs = System.currentTimeMillis(),
                    stream = streamType,
                    text = text,
                )
            )
        },
        onUpsertProgress = { text ->
            store.upsertTransient(
                LogLine(
                    timestampMs = System.currentTimeMillis(),
                    stream = streamType,
                    text = text,
                )
            )
        },
        onFinalizeProgress = {
            store.finalizeTransient(streamType)
        },
    )

    private suspend fun feedInChunks(
        processor: TerminalLineProcessor,
        payload: String,
        chunkSize: Int,
    ) {
        var offset = 0
        while (offset < payload.length) {
            val end = minOf(offset + chunkSize, payload.length)
            val chunk = payload.substring(offset, end).toCharArray()
            processor.processChunk(chunk, chunk.size)
            processor.onChunkEnd()
            offset = end
        }
        processor.finish()
    }

    @Test
    fun standaloneCrAndClearLineUpdatesCollapseIntoSingleTransientEntryWithoutBloat() = runBlocking {
        val store = RingBufferLogStore(maxLines = 50)
        val processor = createProcessor(store, StreamType.STDERR)

        val payload = buildString {
            for (i in 1..260) {
                append("\r\u001b[2K:: Progress: [$i/4752] :: Job [1/1] :: 120 req/sec :: Duration: [0:00:02] :: Errors: 0 ::")
            }
        }

        feedInChunks(processor, payload, chunkSize = 29)

        val snapshot = store.snapshot()
        assertEquals(1, snapshot.size)
        assertEquals(0L, store.totalDropped())
        assertEquals(
            ":: Progress: [260/4752] :: Job [1/1] :: 120 req/sec :: Duration: [0:00:02] :: Errors: 0 ::",
            snapshot.single().text,
        )
        assertFalse(snapshot.single().text.contains(":::: Progress:"))
        assertFalse(snapshot.single().text.contains("[truncated]"))

        // Also verify generic non-ffuf CR+EL2 progress (e.g., curl / john) collapses to 1 line.
        val genericStore = RingBufferLogStore(maxLines = 50)
        val genericProcessor = createProcessor(genericStore, StreamType.STDERR)
        val genericPayload = buildString {
            for (pct in 1..260) {
                append("\r\u001b[2KTransfer progress: $pct/260")
            }
        }
        feedInChunks(genericProcessor, genericPayload, chunkSize = 19)
        assertEquals(1, genericStore.size())
        assertEquals(0L, genericStore.totalDropped())
        assertEquals("Transfer progress: 260/260", genericStore.snapshot().single().text)
    }

    @Test
    fun delimiterlessFfufV230PipeProgressFramesSplitAndUpdateInPlaceAcrossSmallChunks() = runBlocking {
        val store = RingBufferLogStore(maxLines = 50)
        val processor = createProcessor(store, StreamType.STDERR)

        val payload = buildString {
            for (i in 1..260) {
                append(":: Progress: [$i/4752] :: Job [1/1] :: 150 req/sec :: Duration: [0:00:03] :: Errors: 0 ::")
            }
        }

        // Feed in prime 17-char chunks to split `:: Progress: [` across chunk boundaries.
        feedInChunks(processor, payload, chunkSize = 17)

        val snapshot = store.snapshot()
        assertEquals(1, snapshot.size)
        assertEquals(0L, store.totalDropped())
        assertEquals(
            ":: Progress: [260/4752] :: Job [1/1] :: 150 req/sec :: Duration: [0:00:03] :: Errors: 0 ::",
            snapshot.single().text,
        )
        assertFalse(snapshot.single().text.contains(":::: Progress:"))
        assertFalse(snapshot.single().text.contains("[truncated]"))
    }

    @Test
    fun interleavedStdoutFindingsAndStderrProgressNeverOverwriteOrEvictFindings() = runBlocking {
        val store = RingBufferLogStore(maxLines = 100)
        val stdoutProcessor = createProcessor(store, StreamType.STDOUT)
        val stderrProcessor = createProcessor(store, StreamType.STDERR)

        val expectedFindings = mutableListOf<String>()

        // Phase 1: Interleave STDOUT findings with CR+EL2 STDERR progress updates.
        for (i in 1..40) {
            val progressChunk =
                "\r\u001b[2K:: Progress: [$i/200] :: Job [1/1] :: 80 req/sec :: Errors: 0 ::".toCharArray()
            stderrProcessor.processChunk(progressChunk, progressChunk.size)
            stderrProcessor.onChunkEnd()

            if (i % 10 == 0) {
                val finding = "path-$i [Status: 200, Size: 1234]"
                expectedFindings.add(finding)
                val findingChunk = "$finding\n".toCharArray()
                stdoutProcessor.processChunk(findingChunk, findingChunk.size)
                stdoutProcessor.onChunkEnd()
            }
        }

        // Phase 2: Continue with delimiter-less ffuf v2.3.0 pipe frames interleaved with more findings.
        for (i in 41..120) {
            val frameChunk =
                ":: Progress: [$i/200] :: Job [1/1] :: 95 req/sec :: Errors: 0 ::".toCharArray()
            stderrProcessor.processChunk(frameChunk, frameChunk.size)
            stderrProcessor.onChunkEnd()

            if (i % 20 == 0) {
                val finding = "secret-$i [Status: 301, Size: 256]"
                expectedFindings.add(finding)
                val findingChunk = "$finding\n".toCharArray()
                stdoutProcessor.processChunk(findingChunk, findingChunk.size)
                stdoutProcessor.onChunkEnd()
            }
        }

        stdoutProcessor.finish()
        stderrProcessor.finish()

        val snapshot = store.snapshot()
        assertEquals(0L, store.totalDropped())
        val stdoutLines = snapshot.filter { it.stream == StreamType.STDOUT }.map { it.text }
        val stderrLines = snapshot.filter { it.stream == StreamType.STDERR }.map { it.text }

        assertEquals(expectedFindings, stdoutLines)
        assertEquals(
            listOf(":: Progress: [120/200] :: Job [1/1] :: 95 req/sec :: Errors: 0 ::"),
            stderrLines,
        )
    }

    @Test
    fun crlfAcrossChunkBoundaryPreservesStandardMultilineAndIntentionalBlankLines() = runBlocking {
        val store = RingBufferLogStore(maxLines = 50)
        val processor = createProcessor(store, StreamType.STDOUT)

        val chunk1 = "HTTP/1.1 200 OK\r".toCharArray()
        val chunk2 = "\nContent-Type: text/plain\r\n\r\n".toCharArray()

        processor.processChunk(chunk1, chunk1.size)
        processor.onChunkEnd()
        processor.processChunk(chunk2, chunk2.size)
        processor.onChunkEnd()
        processor.finish()

        assertEquals(
            listOf("HTTP/1.1 200 OK", "Content-Type: text/plain", ""),
            store.snapshot().map { it.text },
        )
    }

    @Test
    fun finalizeAndNewlineClosePriorProgressSlotWithoutOverwritingCompletedLines() = runBlocking {
        val store = RingBufferLogStore(maxLines = 50)
        val processor = createProcessor(store, StreamType.STDERR)

        val phase1 = "\rDownloading 25%\rDownloading 100%\nCompleted download.\n".toCharArray()
        processor.processChunk(phase1, phase1.size)
        processor.onChunkEnd()

        val phase2 = "\rExtracting 50%\rExtracting 100%".toCharArray()
        processor.processChunk(phase2, phase2.size)
        processor.onChunkEnd()
        processor.finish()

        // After finish(), a new progress update must open a fresh row.
        val phase3 = "\rVerifying 100%".toCharArray()
        processor.processChunk(phase3, phase3.size)
        processor.onChunkEnd()
        processor.finish()

        assertEquals(
            listOf(
                "Downloading 100%",
                "Completed download.",
                "Extracting 100%",
                "Verifying 100%",
            ),
            store.snapshot().map { it.text },
        )
    }

    @Test
    fun processRunnerEndToEndHandlesFfufProgressAndSqlmapAnsiEscapesCleanly() = runBlocking {
        val printfBin = if (File("/usr/bin/printf").canExecute()) "/usr/bin/printf" else "printf"
        val runner = ProcessRunner()

        // 1. Simulated ffuf CR+EL2 + delimiter-less progress stream via direct printf exec (zero sh -c).
        val ffufPayload = buildString {
            for (i in 1..25) {
                append("\r\u001b[2K:: Progress: [$i/50] :: Job [1/1] :: 100 req/sec :: Errors: 0 ::")
            }
            for (i in 26..50) {
                append(":: Progress: [$i/50] :: Job [1/1] :: 110 req/sec :: Errors: 0 ::")
            }
        }
        val (ffufExit, ffufLines) = runner.runAndCollect(
            ProcessInvocation(command = listOf(printfBin, "%s", ffufPayload))
        )
        assertEquals(0, ffufExit)
        assertEquals(1, ffufLines.size)
        assertEquals(
            ":: Progress: [50/50] :: Job [1/1] :: 110 req/sec :: Errors: 0 ::",
            ffufLines.single().text,
        )
        assertFalse(ffufLines.single().text.contains(":::: Progress:"))
        assertFalse(ffufLines.single().text.contains("[truncated]"))

        // 2. Regression check: sqlmap ANSI escape-only lines stay suppressed while mixed/blank lines survive.
        val sqlmapPayload = buildString {
            append("\u001b[?1049h\u001b[22;0;0t\u001b[1;24r\u001b(B\u001b[m\u001b[4l\u001b[?7h\u001b[24;1H\u001b[?1049l\u001b[23;0;0t\n")
            append("\u001b[?1l\u001b>\u001b[32m[INFO]\u001b[0m testing connection to the target URL\n")
            append("\u001b[?1l\u001b>\n")
            append("\n")
            append("plain result line\n")
        }
        val (sqlmapExit, sqlmapLines) = runner.runAndCollect(
            ProcessInvocation(command = listOf(printfBin, "%s", sqlmapPayload))
        )
        assertEquals(0, sqlmapExit)
        assertEquals(
            listOf(
                "[INFO] testing connection to the target URL",
                "",
                "plain result line",
            ),
            sqlmapLines.map { it.text },
        )
        assertTrue(sqlmapLines.none { it.text.contains('\u001b') })
    }

    @Test
    fun emitIncompleteLinesOnChunkEndRendersPromptsWithoutNewlineAndFinalizesOnCrlf() = runBlocking {
        // Default mode (emitIncompleteLinesOnChunkEnd = false) holds non-progress incomplete lines until newline.
        val defaultStore = RingBufferLogStore(maxLines = 50)
        val defaultProcessor = createProcessor(defaultStore, StreamType.STDOUT)
        val promptChunk = "demo@host's password: ".toCharArray()
        defaultProcessor.processChunk(promptChunk, promptChunk.size)
        defaultProcessor.onChunkEnd()
        assertTrue(defaultStore.snapshot().isEmpty())

        // Interactive PTY mode (emitIncompleteLinesOnChunkEnd = true) renders incomplete prompts immediately.
        val ptyStore = RingBufferLogStore(maxLines = 50)
        val ptyProcessor = TerminalLineProcessor(
            emitIncompleteLinesOnChunkEnd = true,
            onCommitLine = { text -> ptyStore.append(LogLine(1L, StreamType.STDOUT, text)) },
            onUpsertProgress = { text -> ptyStore.upsertTransient(LogLine(1L, StreamType.STDOUT, text)) },
            onFinalizeProgress = { ptyStore.finalizeTransient(StreamType.STDOUT) },
        )

        val part1 = "Are you sure you want to continue connecting ".toCharArray()
        ptyProcessor.processChunk(part1, part1.size)
        ptyProcessor.onChunkEnd()
        assertEquals(
            listOf("Are you sure you want to continue connecting "),
            ptyStore.snapshot().map { it.text },
        )

        val part2 = "(yes/no/[fingerprint])? ".toCharArray()
        ptyProcessor.processChunk(part2, part2.size)
        ptyProcessor.onChunkEnd()
        assertEquals(
            listOf("Are you sure you want to continue connecting (yes/no/[fingerprint])? "),
            ptyStore.snapshot().map { it.text },
        )

        // User sends "yes\r", PTY echoes "yes\r\n" followed by password prompt without newline.
        val echoAndPwd = "yes\r\ndemo@host's password: ".toCharArray()
        ptyProcessor.processChunk(echoAndPwd, echoAndPwd.size)
        ptyProcessor.onChunkEnd()
        assertEquals(
            listOf(
                "Are you sure you want to continue connecting (yes/no/[fingerprint])? yes",
                "demo@host's password: ",
            ),
            ptyStore.snapshot().map { it.text },
        )

        val afterPwd = "\r\nWelcome to lab!\r\n$ ".toCharArray()
        ptyProcessor.processChunk(afterPwd, afterPwd.size)
        ptyProcessor.onChunkEnd()
        assertEquals(
            listOf(
                "Are you sure you want to continue connecting (yes/no/[fingerprint])? yes",
                "demo@host's password: ",
                "Welcome to lab!",
                "$ ",
            ),
            ptyStore.snapshot().map { it.text },
        )
    }
}

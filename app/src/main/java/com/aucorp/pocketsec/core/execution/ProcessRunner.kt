package com.aucorp.pocketsec.core.execution

import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.channelFlow
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.runInterruptible
import kotlinx.coroutines.withContext
import java.io.InputStream
import java.io.InputStreamReader
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit

/**
 * Reusable coroutine-aware [ProcessBuilder] runner that streams bounded stdout/stderr lines
 * and guarantees clean process termination and stream closure on cancellation or completion.
 *
 * Strictly executes explicit argument arrays (`List<String>`) and never uses `sh -c`.
 */
class ProcessRunner(
    private val dispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val maxLineChars: Int = DEFAULT_MAX_LINE_CHARS,
    private val gracefulTimeoutMs: Long = DEFAULT_GRACEFUL_TIMEOUT_MS,
) {
    init {
        require(maxLineChars > 0) { "maxLineChars must be positive." }
        require(gracefulTimeoutMs >= 0L) { "gracefulTimeoutMs must be non-negative." }
    }

    private val activeProcesses: MutableSet<Process> = ConcurrentHashMap.newKeySet()

    /**
     * Launches [invocation] and streams [ExecutionEvent.Output] lines followed by
     * [ExecutionEvent.Exited].
     */
    fun run(
        invocation: ProcessInvocation,
        logStore: RingBufferLogStore? = null,
    ): Flow<ExecutionEvent> = channelFlow {
        require(invocation.command.isNotEmpty()) { "Command argument list must not be empty." }
        require(invocation.command.none { it.contains('\u0000') }) {
            "Command arguments must not contain null bytes."
        }

        val processBuilder = ProcessBuilder(invocation.command)
        val env = processBuilder.environment()
        if (invocation.clearEnvironment) {
            env.clear()
        } else {
            // Scrub LD_PRELOAD and stale PROOT_* keys unless explicitly provided by caller.
            if ("LD_PRELOAD" !in invocation.environment) {
                env.remove("LD_PRELOAD")
            }
            val staleProotKeys = env.keys.filter { it.startsWith("PROOT_") && it !in invocation.environment }
            for (key in staleProotKeys) {
                env.remove(key)
            }
        }
        if (invocation.environment.isNotEmpty()) {
            env.putAll(invocation.environment)
        }
        invocation.workingDirectory?.let { dir ->
            processBuilder.directory(dir)
        }

        val process = processBuilder.start()
        activeProcesses.add(process)

        val cancelHandle = coroutineContext[Job]?.invokeOnCompletion { cause ->
            if (cause != null) {
                runCatching { process.destroy() }
                closeStreamsQuietly(process)
            }
        }

        val stdoutJob = launch(dispatcher) {
            streamLines(
                input = process.inputStream,
                streamType = StreamType.STDOUT,
                logStore = logStore,
                onLine = { line -> send(ExecutionEvent.Output(line)) },
            )
        }

        val stderrJob = launch(dispatcher) {
            streamLines(
                input = process.errorStream,
                streamType = StreamType.STDERR,
                logStore = logStore,
                onLine = { line -> send(ExecutionEvent.Output(line)) },
            )
        }

        try {
            val exitCode = runInterruptible(dispatcher) {
                process.waitFor()
            }
            stdoutJob.join()
            stderrJob.join()
            send(ExecutionEvent.Exited(exitCode))
        } finally {
            cancelHandle?.dispose()
            withContext(NonCancellable + dispatcher) {
                terminateProcessSafely(process)
                stdoutJob.cancel()
                stderrJob.cancel()
                closeStreamsQuietly(process)
                activeProcesses.remove(process)
            }
        }
    }.flowOn(dispatcher)

    /**
     * Runs [invocation] to completion and returns its exit code along with bounded captured output.
     */
    suspend fun runAndCollect(
        invocation: ProcessInvocation,
        maxLines: Int = RingBufferLogStore.DEFAULT_MAX_LINES,
    ): Pair<Int, List<LogLine>> {
        val store = RingBufferLogStore(maxLines)
        var exitCode = -1
        run(invocation, logStore = store).collect { event ->
            if (event is ExecutionEvent.Exited) {
                exitCode = event.exitCode
            }
        }
        return exitCode to store.snapshot()
    }

    /**
     * Terminates all currently tracked processes cleanly.
     */
    fun cancelAll() {
        val snapshot = activeProcesses.toList()
        for (process in snapshot) {
            terminateProcessSafely(process)
            closeStreamsQuietly(process)
            activeProcesses.remove(process)
        }
    }

    internal fun activeProcessCount(): Int = activeProcesses.size

    private suspend fun streamLines(
        input: InputStream,
        streamType: StreamType,
        logStore: RingBufferLogStore?,
        onLine: suspend (LogLine) -> Unit,
    ) {
        val reader = InputStreamReader(input, Charsets.UTF_8)
        val buffer = CharArray(READ_CHUNK_SIZE)
        val lineBuilder = StringBuilder(256)
        var skipNextLf = false

        try {
            while (kotlin.coroutines.coroutineContext.isActive) {
                val read = reader.read(buffer)
                if (read == -1) break

                for (i in 0 until read) {
                    val ch = buffer[i]
                    if (skipNextLf) {
                        skipNextLf = false
                        if (ch == '\n') continue
                    }

                    when (ch) {
                        '\n' -> {
                            emitLine(lineBuilder, streamType, logStore, onLine)
                        }

                        '\r' -> {
                            emitLine(lineBuilder, streamType, logStore, onLine)
                            skipNextLf = true
                        }

                        else -> {
                            lineBuilder.append(ch)
                            if (lineBuilder.length >= maxLineChars) {
                                lineBuilder.append(TRUNCATED_SUFFIX)
                                emitLine(lineBuilder, streamType, logStore, onLine)
                            }
                        }
                    }
                }
            }

            if (lineBuilder.isNotEmpty()) {
                emitLine(lineBuilder, streamType, logStore, onLine)
            }
        } catch (_: java.io.IOException) {
            // Stream closed due to process termination or cancellation.
            if (lineBuilder.isNotEmpty() && kotlin.coroutines.coroutineContext.isActive) {
                runCatching { emitLine(lineBuilder, streamType, logStore, onLine) }
            }
        }
    }

    private suspend fun emitLine(
        builder: StringBuilder,
        streamType: StreamType,
        logStore: RingBufferLogStore?,
        onLine: suspend (LogLine) -> Unit,
    ) {
        val rawText = builder.toString()
        builder.setLength(0)
        val text = AnsiSanitizer.sanitizeLine(rawText) ?: return
        val line = LogLine(
            timestampMs = System.currentTimeMillis(),
            stream = streamType,
            text = text,
        )
        logStore?.append(line)
        onLine(line)
    }

    private fun terminateProcessSafely(process: Process) {
        if (!process.isAlive) return
        runCatching { process.destroy() }
        val exitedGracefully = runCatching {
            process.waitFor(gracefulTimeoutMs, TimeUnit.MILLISECONDS)
        }.getOrDefault(false)
        if (!exitedGracefully && process.isAlive) {
            runCatching { process.destroyForcibly() }
            runCatching { process.waitFor(FORCE_KILL_WAIT_MS, TimeUnit.MILLISECONDS) }
        }
    }

    private fun closeStreamsQuietly(process: Process) {
        runCatching { process.inputStream.close() }
        runCatching { process.errorStream.close() }
        runCatching { process.outputStream.close() }
    }

    companion object {
        const val DEFAULT_MAX_LINE_CHARS: Int = 16_384
        const val DEFAULT_GRACEFUL_TIMEOUT_MS: Long = 1_500L
        private const val FORCE_KILL_WAIT_MS: Long = 500L
        private const val READ_CHUNK_SIZE: Int = 4096
        private const val TRUNCATED_SUFFIX: String = " [truncated]"
    }
}

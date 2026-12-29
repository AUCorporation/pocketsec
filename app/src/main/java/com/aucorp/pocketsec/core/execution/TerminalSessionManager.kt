package com.aucorp.pocketsec.core.execution

import com.aucorp.pocketsec.core.ExecutionConfig
import com.aucorp.pocketsec.core.ExecutionMode
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.runInterruptible
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.io.InputStreamReader
import java.io.OutputStream
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

/**
 * UI-observable snapshot of the interactive Alpine `/bin/sh` terminal session.
 */
data class TerminalUiState(
    val isRunning: Boolean = false,
    val sessionId: Long = 0L,
    val executionMode: ExecutionMode = ExecutionMode.PROOT,
    val lines: List<LogLine> = emptyList(),
    val totalDroppedLines: Long = 0L,
    val lastExitCode: Int? = null,
    val errorMessage: String? = null,
)

/**
 * Manages a single interactive `/bin/sh` shell session inside the active [ExecutionBackend]
 * with a bounded [RingBufferLogStore], throttled UI snapshots, bounded command history,
 * safe Ctrl-C restart without orphan leaks, and log archiving.
 */
class TerminalSessionManager(
    private val scope: CoroutineScope,
    private val backendProvider: () -> ExecutionBackend,
    private val rootfsDir: File,
    private val outputArchiver: OutputArchiver,
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val flushIntervalMs: Long = DEFAULT_FLUSH_INTERVAL_MS,
    private val maxLines: Int = RingBufferLogStore.DEFAULT_MAX_LINES,
    private val maxLineChars: Int = ProcessRunner.DEFAULT_MAX_LINE_CHARS,
    private val processStarter: (ProcessInvocation) -> Process = ::defaultStartProcess,
    private val onArchiveSaved: (() -> Unit)? = null,
) {
    init {
        require(flushIntervalMs > 0L) { "flushIntervalMs must be positive." }
        require(maxLineChars > 0) { "maxLineChars must be positive." }
    }

    private class ActiveSession(
        val process: Process,
        val stdin: OutputStream,
        val stdinLock: Any = Any(),
        val stopRequested: AtomicBoolean = AtomicBoolean(false),
    )

    private val logStore = RingBufferLogStore(maxLines = maxLines)
    private val sessionMutex = Mutex()
    private val historyLock = Any()
    private val flushLock = Any()
    private val dirty = AtomicBoolean(false)
    private val pendingLines = AtomicInteger(0)
    private val sessionCounter = AtomicLong(0L)

    private val commandHistory = ArrayDeque<String>(MAX_HISTORY_SIZE)
    private var historyCursor: Int = -1
    private var draftBeforeHistory: String = ""

    @Volatile
    private var activeSession: ActiveSession? = null

    private var sessionJob: Job? = null

    private val _state = MutableStateFlow(TerminalUiState())
    val state: StateFlow<TerminalUiState> = _state.asStateFlow()

    /**
     * Starts an interactive `/bin/sh` session if one is not already active.
     */
    fun startIfNeeded() {
        scope.launch(ioDispatcher) {
            sessionMutex.withLock {
                if (sessionJob?.isActive == true) return@withLock
                startLocked()
            }
        }
    }

    /**
     * Stops any existing shell session and starts a fresh `/bin/sh` session in `/work`.
     */
    fun restart() {
        preemptActiveProcess()
        scope.launch(ioDispatcher) {
            sessionMutex.withLock {
                stopLocked()
                startLocked()
            }
        }
    }

    /**
     * Sends [rawCommand] to the active shell's stdin, echoing it to the log buffer and recording
     * it in bounded command history.
     *
     * Never holds [sessionMutex] across blocking `stdin.write`/`flush` so a full pipe buffer
     * cannot deadlock [sendControlC], [restart], or [stop].
     */
    fun sendCommand(rawCommand: String) {
        if (rawCommand.contains('\u0000')) {
            appendSystemLine("Command rejected: null bytes are not allowed.")
            flushSnapshot()
            return
        }
        val cleaned = rawCommand.trimEnd('\r', '\n')
        if (cleaned.length > MAX_COMMAND_LENGTH) {
            appendSystemLine("Command rejected: exceeds maximum length of $MAX_COMMAND_LENGTH characters.")
            flushSnapshot()
            return
        }
        if (cleaned.contains('\n') || cleaned.contains('\r')) {
            appendSystemLine("Command rejected: multi-line input is not permitted in single-line prompt.")
            flushSnapshot()
            return
        }

        if (cleaned.isNotBlank()) {
            recordHistory(cleaned)
        }

        appendSystemLine("$ $cleaned")
        flushSnapshot()

        scope.launch(ioDispatcher) {
            val session = activeSession
            if (session == null || session.stopRequested.get() || !session.process.isAlive) {
                appendSystemLine("Terminal session is not running. Restart the shell to execute commands.")
                flushSnapshot()
                return@launch
            }
            try {
                synchronized(session.stdinLock) {
                    if (session.stopRequested.get() || !session.process.isAlive) return@synchronized
                    val payload = "$cleaned\n".toByteArray(Charsets.UTF_8)
                    session.stdin.write(payload)
                    session.stdin.flush()
                }
            } catch (e: IOException) {
                if (!session.stopRequested.get()) {
                    appendSystemLine("Failed to write command to terminal: ${e.message ?: "stream closed"}")
                    flushSnapshot()
                }
            }
        }
    }

    /**
     * Interrupts any running foreground command cleanly by preemptively terminating the non-PTY
     * shell process (unblocking any pending stdin write without deadlock) and restarting a fresh
     * `/bin/sh` prompt in `/work`.
     */
    fun sendControlC() {
        appendSystemLine("^C")
        flushSnapshot()
        preemptActiveProcess()

        scope.launch(ioDispatcher) {
            sessionMutex.withLock {
                stopLocked()
                startLocked()
            }
        }
    }

    /**
     * Sends EOF (`^D`) by closing the shell's stdin cleanly so `/bin/sh` exits gracefully.
     */
    fun sendEof() {
        appendSystemLine("^D")
        flushSnapshot()

        scope.launch(ioDispatcher) {
            val session = activeSession
            if (session != null && !session.stopRequested.get()) {
                runCatching { session.stdin.close() }
            }
        }
    }

    /**
     * Clears the bounded output buffer (`^L`) and flushes empty lines to the UI immediately.
     */
    fun clearOutput() {
        synchronized(flushLock) {
            logStore.clear()
            dirty.set(false)
            pendingLines.set(0)
            _state.update {
                it.copy(
                    lines = emptyList(),
                    totalDroppedLines = 0L,
                    errorMessage = null,
                )
            }
        }
    }

    /**
     * Archives the current bounded terminal output as a `.txt` log inside app-private storage.
     */
    suspend fun saveLog(): File = withContext(ioDispatcher) {
        val file = outputArchiver.exportTxt(
            toolId = "terminal",
            lines = logStore.snapshot(),
        )
        onArchiveSaved?.invoke()
        file
    }

    /**
     * Cleanly terminates the active terminal session and waits for process/stream teardown.
     */
    suspend fun stop() {
        preemptActiveProcess()
        withContext(ioDispatcher) {
            sessionMutex.withLock {
                stopLocked()
            }
        }
    }

    private fun preemptActiveProcess() {
        val session = activeSession ?: return
        session.stopRequested.set(true)
        // Always destroy the process FIRST without calling stdin.close() on the caller thread:
        // Process.outputStream is a synchronized BufferedOutputStream whose close() would block
        // on its monitor if another thread is blocked inside write(2) on a full 64 KB pipe.
        runCatching { session.process.destroy() }
    }

    /**
     * Navigates backward (older) through bounded command history.
     */
    fun navigateHistoryUp(currentInput: String): String = synchronized(historyLock) {
        if (commandHistory.isEmpty()) return currentInput
        if (historyCursor == -1) {
            draftBeforeHistory = currentInput
            historyCursor = commandHistory.size - 1
        } else if (historyCursor > 0) {
            historyCursor -= 1
        }
        commandHistory[historyCursor]
    }

    /**
     * Navigates forward (newer) through bounded command history, restoring the draft at the bottom.
     */
    fun navigateHistoryDown(): String = synchronized(historyLock) {
        if (historyCursor == -1) return draftBeforeHistory
        if (historyCursor < commandHistory.size - 1) {
            historyCursor += 1
            commandHistory[historyCursor]
        } else {
            historyCursor = -1
            draftBeforeHistory
        }
    }

    /**
     * Returns an immutable copy of the bounded command history (oldest to newest).
     */
    fun historySnapshot(): List<String> = synchronized(historyLock) {
        commandHistory.toList()
    }

    internal fun hasLiveProcess(): Boolean =
        activeSession?.let { !it.stopRequested.get() && it.process.isAlive } == true

    private fun recordHistory(command: String) {
        synchronized(historyLock) {
            if (commandHistory.lastOrNull() != command) {
                if (commandHistory.size == MAX_HISTORY_SIZE) {
                    commandHistory.removeFirst()
                }
                commandHistory.addLast(command)
            }
            historyCursor = -1
            draftBeforeHistory = ""
        }
    }

    private suspend fun startLocked() {
        val backend = backendProvider()
        val mode = backend.mode
        val config = ExecutionConfig(
            mode = mode,
            workingDirectory = DEFAULT_WORKING_DIRECTORY,
            rootfsPath = rootfsDir.canonicalPath,
        )

        _state.update {
            it.copy(
                executionMode = mode,
                errorMessage = null,
                lastExitCode = null,
            )
        }

        val newSessionId = sessionCounter.incrementAndGet()
        val readySignal = CompletableDeferred<Unit>()
        val job = scope.launch(ioDispatcher) {
            try {
                backend.withPreparedSession(listOf(SHELL_EXECUTABLE), config) { invocation ->
                    val process = processStarter(invocation)
                    val session = ActiveSession(process = process, stdin = process.outputStream)
                    activeSession = session

                    val cancelHandle = coroutineContext[Job]?.invokeOnCompletion { cause ->
                        if (cause != null) {
                            session.stopRequested.set(true)
                            runCatching { process.destroy() }
                        }
                    }

                    _state.update {
                        it.copy(
                            isRunning = true,
                            sessionId = newSessionId,
                            executionMode = mode,
                            errorMessage = null,
                            lastExitCode = null,
                        )
                    }
                    flushSnapshot()
                    readySignal.complete(Unit)

                    val stdoutJob = launch(ioDispatcher) {
                        streamLines(process.inputStream, StreamType.STDOUT)
                    }
                    val stderrJob = launch(ioDispatcher) {
                        streamLines(process.errorStream, StreamType.STDERR)
                    }
                    val flusherJob = launch(ioDispatcher) {
                        while (isActive) {
                            delay(flushIntervalMs)
                            if (dirty.compareAndSet(true, false)) {
                                flushSnapshot()
                            }
                        }
                    }

                    try {
                        val exitCode = runInterruptible(ioDispatcher) {
                            process.waitFor()
                        }
                        if (!session.stopRequested.get()) {
                            withTimeoutOrNull(STREAM_DRAIN_TIMEOUT_MS) {
                                stdoutJob.join()
                                stderrJob.join()
                            }
                        }
                        if (activeSession === session) {
                            _state.update {
                                it.copy(
                                    isRunning = false,
                                    lastExitCode = exitCode,
                                )
                            }
                            flushSnapshot()
                        }
                    } finally {
                        cancelHandle?.dispose()
                        withContext(NonCancellable + ioDispatcher) {
                            flusherJob.cancelAndJoin()
                            terminateProcessSafely(process)
                            stdoutJob.cancel()
                            stderrJob.cancel()
                            closeStreamsQuietly(process)
                            if (activeSession === session) {
                                activeSession = null
                                _state.update { it.copy(isRunning = false) }
                                flushSnapshot()
                            }
                        }
                    }
                }
            } catch (ce: CancellationException) {
                readySignal.complete(Unit)
                throw ce
            } catch (e: Exception) {
                val message = e.message ?: e::class.java.simpleName
                appendSystemLine("Terminal error: $message")
                _state.update {
                    it.copy(
                        isRunning = false,
                        errorMessage = message,
                    )
                }
                flushSnapshot()
                readySignal.complete(Unit)
            } finally {
                readySignal.complete(Unit)
            }
        }
        sessionJob = job
        readySignal.await()
    }

    private suspend fun stopLocked() {
        val job = sessionJob
        val session = activeSession
        val process = session?.process
        if (session != null) {
            session.stopRequested.set(true)
        }
        if (process != null) {
            terminateProcessSafely(process)
            closeStreamsQuietly(process)
        }
        if (job != null) {
            job.cancel()
            withTimeoutOrNull(STOP_JOIN_TIMEOUT_MS) {
                runCatching { job.join() }
            }
        }
        activeSession = null
        sessionJob = null
        _state.update { it.copy(isRunning = false) }
        flushSnapshot()
    }

    private suspend fun streamLines(
        input: InputStream,
        streamType: StreamType,
    ) {
        val reader = InputStreamReader(input, Charsets.UTF_8)
        val buffer = CharArray(READ_CHUNK_SIZE)
        val processor = TerminalLineProcessor(
            maxLineChars = maxLineChars,
            onCommitLine = { text ->
                logStore.append(
                    LogLine(
                        timestampMs = System.currentTimeMillis(),
                        stream = streamType,
                        text = text,
                    )
                )
                markLineDirtyAndMaybeFlush()
            },
            onUpsertProgress = { text ->
                logStore.upsertTransient(
                    LogLine(
                        timestampMs = System.currentTimeMillis(),
                        stream = streamType,
                        text = text,
                    )
                )
                markLineDirtyAndMaybeFlush()
            },
            onFinalizeProgress = {
                logStore.finalizeTransient(streamType)
            },
        )

        try {
            while (kotlin.coroutines.coroutineContext.isActive) {
                val read = reader.read(buffer)
                if (read == -1) break
                processor.processChunk(buffer, read)
                processor.onChunkEnd()
            }
            processor.finish()
        } catch (_: IOException) {
            if (kotlin.coroutines.coroutineContext.isActive) {
                processor.finish()
            }
        }
    }

    private fun appendSystemLine(text: String) {
        logStore.append(
            LogLine(
                timestampMs = System.currentTimeMillis(),
                stream = StreamType.SYSTEM,
                text = text,
            )
        )
        dirty.set(true)
    }

    private fun markLineDirtyAndMaybeFlush() {
        dirty.set(true)
        if (pendingLines.incrementAndGet() >= BURST_FLUSH_LINE_THRESHOLD) {
            flushSnapshot()
        }
    }

    private fun flushSnapshot() {
        synchronized(flushLock) {
            dirty.set(false)
            pendingLines.set(0)
            val snapshot = logStore.snapshot()
            val dropped = logStore.totalDropped()
            _state.update {
                it.copy(
                    lines = snapshot,
                    totalDroppedLines = dropped,
                )
            }
        }
    }

    private fun terminateProcessSafely(process: Process) {
        if (!process.isAlive) return
        runCatching { process.destroy() }
        val exitedGracefully = runCatching {
            process.waitFor(GRACEFUL_STOP_TIMEOUT_MS, TimeUnit.MILLISECONDS)
        }.getOrDefault(false)
        if (!exitedGracefully && process.isAlive) {
            runCatching { process.destroyForcibly() }
            runCatching { process.waitFor(FORCE_KILL_WAIT_MS, TimeUnit.MILLISECONDS) }
        }
    }

    private fun closeStreamsQuietly(process: Process) {
        runCatching { process.outputStream.close() }
        runCatching { process.inputStream.close() }
        runCatching { process.errorStream.close() }
    }

    companion object {
        const val SHELL_EXECUTABLE: String = "/bin/sh"
        const val DEFAULT_WORKING_DIRECTORY: String = "/work"
        const val DEFAULT_FLUSH_INTERVAL_MS: Long = 33L
        const val BURST_FLUSH_LINE_THRESHOLD: Int = 64
        const val MAX_HISTORY_SIZE: Int = 100
        const val MAX_COMMAND_LENGTH: Int = 4_096
        private const val READ_CHUNK_SIZE: Int = 4_096
        private const val GRACEFUL_STOP_TIMEOUT_MS: Long = 500L
        private const val FORCE_KILL_WAIT_MS: Long = 500L
        private const val STREAM_DRAIN_TIMEOUT_MS: Long = 300L
        private const val STOP_JOIN_TIMEOUT_MS: Long = 1_500L

        internal fun defaultStartProcess(invocation: ProcessInvocation): Process {
            require(invocation.command.isNotEmpty()) { "Command must not be empty." }
            require(invocation.command.none { it.contains('\u0000') }) {
                "Command arguments must not contain null bytes."
            }
            val pb = ProcessBuilder(invocation.command)
            val env = pb.environment()
            if (invocation.clearEnvironment) {
                env.clear()
            } else {
                if ("LD_PRELOAD" !in invocation.environment) {
                    env.remove("LD_PRELOAD")
                }
                val staleProot = env.keys.filter { it.startsWith("PROOT_") && it !in invocation.environment }
                for (key in staleProot) {
                    env.remove(key)
                }
            }
            if (invocation.environment.isNotEmpty()) {
                env.putAll(invocation.environment)
            }
            invocation.workingDirectory?.let { pb.directory(it) }
            return pb.start()
        }
    }
}

package com.aucorp.pocketsec.core.execution

import com.aucorp.pocketsec.core.ExecutionConfig
import com.aucorp.pocketsec.core.ExecutionMode
import com.aucorp.pocketsec.domain.model.ToolManifest
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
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
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.io.File
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.CharBuffer
import java.nio.charset.CodingErrorAction
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

/**
 * Strict allowlist of non-ASCII raw terminal control key sequences that may be sent to an
 * interactive POSIX PTY session (preventing arbitrary unvalidated byte injection).
 */
enum class InteractiveControlKey(val sequence: String) {
    F12("\u001B[24~"),
}

/**
 * UI-observable state for an interactive POSIX PTY tool session (such as OpenSSH).
 */
data class InteractiveSessionUiState(
    val sessionId: Long = 0L,
    val toolId: String = "",
    val toolName: String = "",
    val displayCommand: String = "",
    val executionMode: ExecutionMode = ExecutionMode.PROOT,
    val isRunning: Boolean = false,
    val exitCode: Int? = null,
    val errorMessage: String? = null,
    val lines: List<LogLine> = emptyList(),
    val totalDroppedLines: Long = 0L,
    val isEchoDisabled: Boolean = false,
    val isPasswordPromptActive: Boolean = false,
    val readiness: TerminalReadiness = TerminalReadiness.NOT_APPLICABLE,
) {
    /**
     * True whenever the session is currently awaiting a secret/password input via either
     * canonical PTY `ECHO=0 && ICANON=1` (`isEchoDisabled`) or an active trailing password
     * prompt line (`isPasswordPromptActive`).
     */
    val isSecretInputActive: Boolean
        get() = isEchoDisabled || isPasswordPromptActive

    /**
     * True only while the interactive PTY session is alive and confirmed ready for terminal input.
     */
    val canOpenTerminal: Boolean
        get() = isRunning && readiness == TerminalReadiness.READY
}

/**
 * Manages a single interactive POSIX PTY tool session (such as `ssh`) using [PtyProcessBridge],
 * [RingBufferLogStore], [TerminalLineProcessor], and throttled UI state snapshots.
 *
 * Secret safety: when terminal `ECHO` is disabled on the PTY or `masked = true` is requested,
 * submitted input is never stored in command history and never written to the log buffer.
 */
class InteractiveToolSessionManager(
    private val scope: CoroutineScope,
    private val backendProvider: () -> ExecutionBackend,
    private val rootfsDir: File,
    private val outputArchiver: OutputArchiver,
    private val ptyBridge: PtyProcessBridge = NativePtyBridge,
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val flushIntervalMs: Long = DEFAULT_FLUSH_INTERVAL_MS,
    private val maxLines: Int = RingBufferLogStore.DEFAULT_MAX_LINES,
    private val maxLineChars: Int = ProcessRunner.DEFAULT_MAX_LINE_CHARS,
    private val terminateGraceMs: Long = DEFAULT_TERMINATE_GRACE_MS,
    private val netcatQuietReadyDelayMs: Long = DEFAULT_NETCAT_QUIET_READY_DELAY_MS,
    private val installedChecker: (String) -> Boolean = { true },
    private val onArchiveSaved: (() -> Unit)? = null,
) {
    init {
        require(flushIntervalMs > 0L) { "flushIntervalMs must be positive." }
        require(maxLineChars > 0) { "maxLineChars must be positive." }
        require(terminateGraceMs >= 0L) { "terminateGraceMs must be non-negative." }
        require(netcatQuietReadyDelayMs >= 0L) { "netcatQuietReadyDelayMs must be non-negative." }
    }

    private class ActiveSession(
        val sessionId: Long,
        val handle: PtyProcessHandle,
        val toolId: String,
        val writeLock: Any = Any(),
        val readinessLock: Any = Any(),
        var readinessAssessment: ReadinessAssessment = TerminalReadinessEvaluator.initialForStart(),
        val streamEnded: AtomicBoolean = AtomicBoolean(false),
        val stopRequested: AtomicBoolean = AtomicBoolean(false),
        val terminationStarted: AtomicBoolean = AtomicBoolean(false),
        val reaped: AtomicBoolean = AtomicBoolean(false),
        val exitLogged: AtomicBoolean = AtomicBoolean(false),
    )

    private val logStore = RingBufferLogStore(maxLines = maxLines)
    private val sessionMutex = Mutex()
    private val historyLock = Any()
    private val flushLock = Any()
    private val dirty = AtomicBoolean(false)
    private val pendingLines = AtomicInteger(0)
    private val sessionCounter = AtomicLong(0L)

    @OptIn(ExperimentalCoroutinesApi::class)
    private val writeDispatcher: CoroutineDispatcher = ioDispatcher.limitedParallelism(1)

    private val commandHistory = ArrayDeque<String>(MAX_HISTORY_SIZE)
    private var historyCursor: Int = -1
    private var draftBeforeHistory: String = ""

    @Volatile
    private var currentToolId: String = ""

    @Volatile
    private var currentRows: Int = PtyProcessBridge.DEFAULT_ROWS

    @Volatile
    private var currentCols: Int = PtyProcessBridge.DEFAULT_COLS

    @Volatile
    private var activeSession: ActiveSession? = null

    private var sessionJob: Job? = null

    private val _state = MutableStateFlow(InteractiveSessionUiState())
    val state: StateFlow<InteractiveSessionUiState> = _state.asStateFlow()

    /**
     * Terminates any previously running interactive session, resets output/history, and starts a
     * new PTY session for [manifest] with explicit argument array [argv].
     */
    fun start(
        manifest: ToolManifest,
        argv: List<String>,
        displayCommand: String,
        workingDirectory: String = ExecutionConfig.DEFAULT_WORKING_DIRECTORY,
        onSessionCleanup: (suspend () -> Unit)? = null,
        extraEnvironment: Map<String, String> = emptyMap(),
    ) {
        val cleanupInvoked = AtomicBoolean(false)
        val runCleanupOnce: suspend () -> Unit = {
            if (onSessionCleanup != null && cleanupInvoked.compareAndSet(false, true)) {
                runCatching { onSessionCleanup() }
            }
        }

        val validatedExtraEnv = try {
            require(argv.isNotEmpty()) { "argv must not be empty." }
            ToolExecutionGuard.requireInstalled(manifest, installedChecker)
            ExecutionConfig.validateExtraEnvironment(extraEnvironment)
        } catch (t: Throwable) {
            if (onSessionCleanup != null) {
                if (scope.isActive) {
                    scope.launch(NonCancellable + ioDispatcher) { runCleanupOnce() }
                } else {
                    kotlinx.coroutines.runBlocking(ioDispatcher) { runCleanupOnce() }
                }
            }
            throw t
        }

        if (!scope.isActive) {
            if (onSessionCleanup != null) {
                kotlinx.coroutines.runBlocking(ioDispatcher) { runCleanupOnce() }
            }
            return
        }

        scope.launch(ioDispatcher) {
            var handedOffToSession = false
            try {
                preemptActiveSession()
                sessionMutex.withLock {
                    stopLocked()
                    startLocked(
                        manifest = manifest,
                        argv = argv,
                        displayCommand = displayCommand,
                        workingDirectory = workingDirectory,
                        onSessionCleanup = runCleanupOnce,
                        extraEnvironment = validatedExtraEnv,
                    )
                    handedOffToSession = true
                }
            } finally {
                if (!handedOffToSession) {
                    withContext(NonCancellable + ioDispatcher) {
                        runCleanupOnce()
                    }
                }
            }
        }
    }

    /**
     * Sends a single input line terminated by `\r` to the active PTY.
     *
     * When [masked] is true or the PTY currently has `ECHO` disabled, [text] is strictly excluded
     * from command history and never appended to the log store.
     */
    fun sendInputLine(text: String, masked: Boolean = false) {
        if (text.contains('\u0000')) {
            appendSystemLine("Input rejected: null bytes are not allowed.")
            flushSnapshot()
            return
        }
        val cleaned = text.trimEnd('\r', '\n')
        if (cleaned.length > MAX_INPUT_LENGTH) {
            appendSystemLine("Input rejected: exceeds maximum length of $MAX_INPUT_LENGTH characters.")
            flushSnapshot()
            return
        }
        if (cleaned.contains('\n') || cleaned.contains('\r')) {
            appendSystemLine("Input rejected: multi-line input is not permitted in single-line input.")
            flushSnapshot()
            return
        }

        val currentSession = activeSession
        val handleEchoDisabled = runCatching {
            currentSession?.handle?.isEchoDisabled() == true
        }.getOrDefault(false)
        val effectiveMasked = masked ||
            _state.value.isEchoDisabled ||
            _state.value.isPasswordPromptActive ||
            handleEchoDisabled

        if (!effectiveMasked && cleaned.isNotBlank()) {
            recordHistory(cleaned)
        }
        if (_state.value.isPasswordPromptActive) {
            _state.update { it.copy(isPasswordPromptActive = false) }
        }

        val payload = "$cleaned\r".toByteArray(Charsets.UTF_8)
        scope.launch(writeDispatcher) {
            val session = activeSession
            if (session == null || session.stopRequested.get()) {
                appendSystemLine("Interactive session is not running.")
                flushSnapshot()
                return@launch
            }
            try {
                writeAllLocked(session, payload)
                refreshEchoState(session)
            } catch (e: IOException) {
                if (!session.stopRequested.get()) {
                    appendSystemLine("Failed to write to interactive session: ${e.message ?: "PTY closed"}")
                    flushSnapshot()
                }
            }
        }
    }

    /** Sends `ETX` (`Ctrl+C`, `0x03`) to the active PTY. */
    fun sendControlC() {
        sendRawBytes(byteArrayOf(0x03))
    }

    /** Sends `EOT` (`Ctrl+D`, `0x04`) to the active PTY. */
    fun sendControlD() {
        sendRawBytes(byteArrayOf(0x04))
    }

    /** Sends `HT` (`Tab`, `0x09`) to the active PTY. */
    fun sendTab() {
        sendRawBytes(byteArrayOf(0x09))
    }

    /** Sends `ESC` (`0x1B`) to the active PTY. */
    fun sendEscape() {
        sendRawBytes(byteArrayOf(0x1B))
    }

    /**
     * Sends an allowlisted [InteractiveControlKey] escape sequence (such as [InteractiveControlKey.F12])
     * directly to the active PTY without recording it in command history or appending raw escape
     * bytes to the log buffer.
     *
     * Refuses (`false`) when no session is running or while secret/password input masking (`ECHO` off)
     * is active.
     */
    fun sendControlKey(key: InteractiveControlKey, masked: Boolean = false): Boolean {
        val currentSession = activeSession
        if (!_state.value.isRunning || currentSession == null || currentSession.stopRequested.get()) {
            return false
        }
        val handleEchoDisabled = runCatching {
            currentSession.handle.isEchoDisabled()
        }.getOrDefault(false)
        if (masked || _state.value.isEchoDisabled || _state.value.isPasswordPromptActive || handleEchoDisabled) {
            return false
        }
        sendRawBytes(key.sequence.toByteArray(Charsets.UTF_8))
        return true
    }

    /**
     * Writes raw [bytes] to the active PTY under the session write lock.
     */
    fun sendRawBytes(bytes: ByteArray) {
        if (bytes.isEmpty()) return
        val copy = bytes.copyOf()
        scope.launch(writeDispatcher) {
            val session = activeSession
            if (session == null || session.stopRequested.get()) {
                return@launch
            }
            try {
                writeAllLocked(session, copy)
                refreshEchoState(session)
            } catch (e: IOException) {
                if (!session.stopRequested.get()) {
                    appendSystemLine("Failed to send control bytes: ${e.message ?: "PTY closed"}")
                    flushSnapshot()
                }
            }
        }
    }

    /**
     * Clears the bounded output ring buffer and flushes immediately to the UI.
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
                    isPasswordPromptActive = false,
                    readiness = if (it.isRunning) it.readiness else TerminalReadiness.NOT_APPLICABLE,
                )
            }
        }
    }

    /**
     * Navigates backward (older) through bounded non-masked command history.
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
     * Navigates forward (newer) through bounded non-masked command history, restoring the draft.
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
     * Returns an immutable snapshot of non-masked command history (oldest to newest).
     */
    fun historySnapshot(): List<String> = synchronized(historyLock) {
        commandHistory.toList()
    }

    /**
     * Updates the preferred PTY window size and applies `TIOCSWINSZ` to any active session.
     */
    fun setWindowSize(rows: Int, cols: Int) {
        val clampedRows = rows.coerceIn(MIN_ROWS, MAX_ROWS)
        val clampedCols = cols.coerceIn(MIN_COLS, MAX_COLS)
        currentRows = clampedRows
        currentCols = clampedCols

        val session = activeSession ?: return
        if (session.stopRequested.get()) return
        scope.launch(ioDispatcher) {
            runCatching { session.handle.setWindowSize(clampedRows, clampedCols) }
        }
    }

    /**
     * Returns true when this manager currently holds an active or completed session for [toolId].
     */
    fun hasSessionForTool(toolId: String): Boolean {
        val current = _state.value
        return current.toolId == toolId &&
            (current.isRunning || current.lines.isNotEmpty() || current.exitCode != null || current.errorMessage != null)
    }

    /**
     * Archives the bounded session output as a `.txt` log inside app-private storage.
     */
    suspend fun saveLog(): File = withContext(ioDispatcher) {
        val file = outputArchiver.exportTxt(
            toolId = currentToolId.ifBlank { "interactive" },
            lines = logStore.snapshot(),
        )
        onArchiveSaved?.invoke()
        file
    }

    /**
     * Idempotently shuts down any active interactive PTY session without deadlocking:
     * signals `SIGTERM` to the process group, closes the PTY master fd to unblock the reader,
     * polls briefly for graceful exit, escalates to `SIGKILL` if needed, and reaps cleanly.
     *
     * Launches cleanup on [scope] with [NonCancellable] + [ioDispatcher] when active so caller
     * coroutine cancellation or timeout unblocks `join()` immediately while teardown still runs
     * to completion without leaving stale session state.
     */
    suspend fun terminate() {
        val cleanup: suspend CoroutineScope.() -> Unit = {
            preemptActiveSession()
            sessionMutex.withLock {
                stopLocked()
            }
        }
        if (scope.isActive) {
            scope.launch(NonCancellable + ioDispatcher, block = cleanup).join()
        } else {
            withContext(NonCancellable + ioDispatcher, block = cleanup)
        }
    }

    /**
     * Terminates the active interactive PTY session only if it belongs to [toolId].
     * Sessions belonging to unrelated tools are left untouched.
     */
    suspend fun terminateIfMatching(toolId: String) {
        val snapshot = activeSession
        val matchesSnapshot = (snapshot != null && snapshot.toolId == toolId) ||
            (_state.value.isRunning && _state.value.toolId == toolId)
        if (!matchesSnapshot) return
        val cleanup: suspend CoroutineScope.() -> Unit = {
            val currentSnapshot = activeSession
            if (currentSnapshot != null && currentSnapshot.toolId == toolId) {
                preemptSession(currentSnapshot)
            }
            sessionMutex.withLock {
                val lockedSession = activeSession
                val matchesLocked = (lockedSession != null && lockedSession.toolId == toolId) ||
                    (_state.value.isRunning && _state.value.toolId == toolId)
                if (matchesLocked) {
                    if (lockedSession != null) {
                        preemptSession(lockedSession)
                    }
                    stopLocked()
                }
            }
        }
        if (scope.isActive) {
            scope.launch(NonCancellable + ioDispatcher, block = cleanup).join()
        } else {
            withContext(NonCancellable + ioDispatcher, block = cleanup)
        }
    }

    private fun preemptActiveSession() {
        val session = activeSession ?: return
        preemptSession(session)
    }

    private fun preemptSession(session: ActiveSession) {
        session.stopRequested.set(true)
        runCatching { session.handle.signalProcessGroup(PtyProcessBridge.SIGTERM) }
        runCatching { session.handle.closeMaster() }
    }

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

    private fun clearHistory() {
        synchronized(historyLock) {
            commandHistory.clear()
            historyCursor = -1
            draftBeforeHistory = ""
        }
    }

    private suspend fun startLocked(
        manifest: ToolManifest,
        argv: List<String>,
        displayCommand: String,
        workingDirectory: String,
        onSessionCleanup: (suspend () -> Unit)? = null,
        extraEnvironment: Map<String, String> = emptyMap(),
    ) {
        logStore.clear()
        clearHistory()
        dirty.set(false)
        pendingLines.set(0)
        currentToolId = manifest.id

        val backend = backendProvider()
        val mode = backend.mode
        val config = ExecutionConfig(
            mode = mode,
            workingDirectory = workingDirectory,
            rootfsPath = rootfsDir.canonicalPath,
            interactivePty = true,
            extraEnvironment = extraEnvironment,
        )

        val newSessionId = sessionCounter.incrementAndGet()
        _state.value = InteractiveSessionUiState(
            sessionId = newSessionId,
            toolId = manifest.id,
            toolName = manifest.name,
            displayCommand = displayCommand,
            executionMode = mode,
            isRunning = false,
            exitCode = null,
            errorMessage = null,
            lines = emptyList(),
            totalDroppedLines = 0L,
            isEchoDisabled = false,
            isPasswordPromptActive = false,
            readiness = TerminalReadiness.CONNECTING,
        )

        val readySignal = CompletableDeferred<Unit>()
        val job = scope.launch(ioDispatcher) {
            try {
                backend.withPreparedSession(argv, config) { invocation ->
                    val effectiveEnv = buildEffectiveEnvironment(invocation)
                    val handle = ptyBridge.spawn(
                        executablePath = invocation.command.first(),
                        argv = invocation.command,
                        environment = effectiveEnv,
                        workingDirectory = invocation.workingDirectory,
                        rows = currentRows,
                        cols = currentCols,
                    )
                    val session = ActiveSession(
                        sessionId = newSessionId,
                        handle = handle,
                        toolId = manifest.id,
                    )
                    activeSession = session

                    val cancelHandle = coroutineContext[Job]?.invokeOnCompletion { cause ->
                        if (cause != null) {
                            session.stopRequested.set(true)
                            runCatching { handle.signalProcessGroup(PtyProcessBridge.SIGTERM) }
                            runCatching { handle.closeMaster() }
                        }
                    }

                    val initialEchoDisabled = runCatching { handle.isEchoDisabled() }.getOrDefault(false)
                    val initialReadiness = synchronized(session.readinessLock) {
                        session.readinessAssessment = TerminalReadinessEvaluator.onEchoStateChanged(
                            toolId = session.toolId,
                            current = session.readinessAssessment,
                            isRunning = true,
                            isEchoDisabled = initialEchoDisabled,
                        )
                        session.readinessAssessment.readiness
                    }
                    _state.update {
                        it.copy(
                            isRunning = true,
                            sessionId = newSessionId,
                            executionMode = mode,
                            errorMessage = null,
                            exitCode = null,
                            isEchoDisabled = initialEchoDisabled,
                            isPasswordPromptActive = false,
                            readiness = initialReadiness,
                        )
                    }
                    flushSnapshot()
                    readySignal.complete(Unit)

                    val flusherJob = launch(ioDispatcher) {
                        while (isActive) {
                            delay(flushIntervalMs)
                            if (dirty.compareAndSet(true, false)) {
                                flushSnapshot()
                            }
                        }
                    }

                    val quietReadyJob = if (session.toolId == "netcat" || session.toolId == "socat") {
                        launch(ioDispatcher) {
                            delay(netcatQuietReadyDelayMs)
                            if (isActive && !session.stopRequested.get() && activeSession === session) {
                                evaluateQuietStability(session)
                            }
                        }
                    } else {
                        null
                    }

                    try {
                        readPtyStream(session)
                        session.streamEnded.set(true)
                        quietReadyJob?.cancel()

                        if (!session.stopRequested.get()) {
                            runCatching { handle.closeMaster() }
                            val code = awaitNaturalExit(session)
                            if (code != null) {
                                session.reaped.set(true)
                                val normalizedCode = code.takeIf { c -> c >= 0 }
                                if (activeSession === session) {
                                    if (normalizedCode != null) {
                                        _state.update { it.copy(exitCode = it.exitCode ?: normalizedCode) }
                                    }
                                    if (!session.stopRequested.get()) {
                                        markSessionEnded(session)
                                        appendExitDiagnosticOnce(session, normalizedCode)
                                        flushSnapshotAndUpdate {
                                            it.copy(
                                                isRunning = false,
                                                exitCode = normalizedCode,
                                                isEchoDisabled = false,
                                                isPasswordPromptActive = false,
                                                readiness = TerminalReadiness.ENDED,
                                            )
                                        }
                                    }
                                }
                            }
                        }
                    } finally {
                        cancelHandle?.dispose()
                        withContext(NonCancellable + ioDispatcher) {
                            quietReadyJob?.cancel()
                            flusherJob.cancelAndJoin()
                            var finalCode: Int? = null
                            if (!session.reaped.get()) {
                                finalCode = terminateHandleSafely(session)
                                if (activeSession === session && finalCode != null && _state.value.exitCode == null) {
                                    _state.update { it.copy(exitCode = finalCode) }
                                }
                            } else {
                                runCatching { handle.closeMaster() }
                            }
                            if (activeSession === session) {
                                markSessionEnded(session)
                                val resolvedCode = _state.value.exitCode ?: finalCode
                                if (resolvedCode != null || session.reaped.get()) {
                                    appendExitDiagnosticOnce(session, resolvedCode)
                                }
                                activeSession = null
                                flushSnapshotAndUpdate {
                                    it.copy(
                                        isRunning = false,
                                        isEchoDisabled = false,
                                        isPasswordPromptActive = false,
                                        readiness = TerminalReadiness.ENDED,
                                    )
                                }
                            }
                        }
                    }
                }
            } catch (ce: CancellationException) {
                readySignal.complete(Unit)
                throw ce
            } catch (e: Exception) {
                val message = e.message ?: e::class.java.simpleName
                appendSystemLine("Interactive session error: $message")
                flushSnapshotAndUpdate {
                    it.copy(
                        isRunning = false,
                        errorMessage = message,
                        isEchoDisabled = false,
                        isPasswordPromptActive = false,
                        readiness = TerminalReadiness.ENDED,
                    )
                }
                readySignal.complete(Unit)
            } finally {
                readySignal.complete(Unit)
                if (onSessionCleanup != null) {
                    withContext(NonCancellable + ioDispatcher) {
                        runCatching { onSessionCleanup() }
                    }
                }
            }
        }
        sessionJob = job
        readySignal.await()
    }

    private suspend fun stopLocked() {
        val job = sessionJob
        val session = activeSession
        var exitCode: Int? = null
        if (session != null) {
            session.stopRequested.set(true)
            exitCode = terminateHandleSafely(session)
            if (exitCode != null) {
                _state.update { state -> state.copy(exitCode = state.exitCode ?: exitCode) }
            }
        }
        if (job != null) {
            job.cancel()
            val joinTimeoutMs = maxOf(DEFAULT_STOP_JOIN_TIMEOUT_MS, terminateGraceMs + 2_000L)
            withTimeoutOrNull(joinTimeoutMs) {
                runCatching { job.join() }
            }
        }
        val resolvedExitCode = _state.value.exitCode ?: exitCode
        if (session != null) {
            markSessionEnded(session)
            appendExitDiagnosticOnce(session, resolvedExitCode)
        }
        activeSession = null
        sessionJob = null
        flushSnapshotAndUpdate { state ->
            state.copy(
                isRunning = false,
                isEchoDisabled = false,
                isPasswordPromptActive = false,
                exitCode = resolvedExitCode,
                readiness = if (session != null || state.readiness != TerminalReadiness.NOT_APPLICABLE) {
                    TerminalReadiness.ENDED
                } else {
                    TerminalReadiness.NOT_APPLICABLE
                },
            )
        }
    }

    private suspend fun awaitNaturalExit(session: ActiveSession): Int? {
        while (kotlin.coroutines.coroutineContext.isActive && !session.stopRequested.get()) {
            val code = runCatching { session.handle.waitFor(noHang = true) }.getOrDefault(-2)
            if (code != -1) {
                return code
            }
            delay(WAIT_POLL_INTERVAL_MS)
        }
        return null
    }

    private suspend fun terminateHandleSafely(session: ActiveSession): Int? {
        if (session.reaped.get()) {
            runCatching { session.handle.closeMaster() }
            return null
        }
        if (!session.terminationStarted.compareAndSet(false, true)) {
            val code = runCatching { session.handle.waitFor(noHang = true) }.getOrDefault(-2)
            return code.takeIf { it >= 0 }
        }

        runCatching { session.handle.signalProcessGroup(PtyProcessBridge.SIGTERM) }
        runCatching { session.handle.closeMaster() }

        val deadlineMs = System.currentTimeMillis() + terminateGraceMs
        var code = runCatching { session.handle.waitFor(noHang = true) }.getOrDefault(-2)
        while (code == -1 && System.currentTimeMillis() < deadlineMs) {
            delay(WAIT_POLL_INTERVAL_MS)
            code = runCatching { session.handle.waitFor(noHang = true) }.getOrDefault(-2)
        }
        if (code == -1) {
            runCatching { session.handle.signalProcessGroup(PtyProcessBridge.SIGKILL) }
            code = runCatching { session.handle.waitFor(noHang = false) }.getOrDefault(-2)
        }
        session.reaped.set(true)
        return code.takeIf { it >= 0 }
    }

    private suspend fun readPtyStream(session: ActiveSession) {
        val processor = TerminalLineProcessor(
            maxLineChars = maxLineChars,
            emitIncompleteLinesOnChunkEnd = true,
            onCommitLine = { text ->
                logStore.append(
                    LogLine(
                        timestampMs = System.currentTimeMillis(),
                        stream = StreamType.STDOUT,
                        text = text,
                    )
                )
                updatePasswordPromptActive(session, false)
                evaluateOutputReadiness(session, text)
                markLineDirtyAndMaybeFlush()
            },
            onUpsertProgress = { text ->
                logStore.upsertTransient(
                    LogLine(
                        timestampMs = System.currentTimeMillis(),
                        stream = StreamType.STDOUT,
                        text = text,
                    )
                )
                updatePasswordPromptActive(
                    session = session,
                    active = InteractivePasswordPromptDetector.isPasswordPromptLine(text),
                )
                evaluateOutputReadiness(session, text)
                markLineDirtyAndMaybeFlush()
            },
            onFinalizeProgress = {
                logStore.finalizeTransient(StreamType.STDOUT)
                updatePasswordPromptActive(session, false)
            },
        )

        val decoder = Charsets.UTF_8.newDecoder()
            .onMalformedInput(CodingErrorAction.REPLACE)
            .onUnmappableCharacter(CodingErrorAction.REPLACE)
        val rawBuf = ByteArray(READ_BUFFER_SIZE)
        val decodeByteBuf = ByteBuffer.allocate(READ_BUFFER_SIZE + 8)
        val charBuf = CharBuffer.allocate(READ_BUFFER_SIZE + 8)

        try {
            while (kotlin.coroutines.coroutineContext.isActive && !session.stopRequested.get()) {
                val readCount = session.handle.read(rawBuf, 0, rawBuf.size)
                if (readCount < 0) break
                if (readCount == 0) continue

                decodeByteBuf.put(rawBuf, 0, readCount)
                decodeByteBuf.flip()
                while (true) {
                    val result = decoder.decode(decodeByteBuf, charBuf, false)
                    charBuf.flip()
                    if (charBuf.hasRemaining()) {
                        processor.processChunk(charBuf.array(), charBuf.limit())
                    }
                    charBuf.clear()
                    if (result.isUnderflow) break
                }
                decodeByteBuf.compact()

                processor.onChunkEnd()
                refreshEchoState(session)
            }

            // Flush any trailing bytes from the UTF-8 decoder and finalize lines.
            decodeByteBuf.flip()
            while (true) {
                val result = decoder.decode(decodeByteBuf, charBuf, true)
                charBuf.flip()
                if (charBuf.hasRemaining()) {
                    processor.processChunk(charBuf.array(), charBuf.limit())
                }
                charBuf.clear()
                if (result.isUnderflow) break
            }
            decoder.flush(charBuf)
            charBuf.flip()
            if (charBuf.hasRemaining()) {
                processor.processChunk(charBuf.array(), charBuf.limit())
            }
            charBuf.clear()
            processor.finish()
        } catch (_: IOException) {
            if (!session.stopRequested.get()) {
                processor.finish()
            }
        }
    }

    private fun writeAllLocked(session: ActiveSession, payload: ByteArray) {
        synchronized(session.writeLock) {
            if (session.stopRequested.get()) return
            var offset = 0
            while (offset < payload.size) {
                val written = session.handle.write(payload, offset, payload.size - offset)
                if (written <= 0) {
                    throw IOException("PTY write failed (returned $written).")
                }
                offset += written
            }
        }
    }

    private fun refreshEchoState(session: ActiveSession) {
        if (session.stopRequested.get() || session.streamEnded.get() || activeSession !== session) return
        val echoDisabled = runCatching { session.handle.isEchoDisabled() }.getOrDefault(false)
        val updatedReadiness = synchronized(session.readinessLock) {
            if (session.stopRequested.get() || session.streamEnded.get() || session.reaped.get() || activeSession !== session) {
                return
            }
            session.readinessAssessment = TerminalReadinessEvaluator.onEchoStateChanged(
                toolId = session.toolId,
                current = session.readinessAssessment,
                isRunning = true,
                isEchoDisabled = echoDisabled,
            )
            session.readinessAssessment.readiness
        }
        if (_state.value.isEchoDisabled != echoDisabled || _state.value.readiness != updatedReadiness) {
            _state.update { current ->
                if (!current.isRunning ||
                    current.sessionId != session.sessionId ||
                    session.stopRequested.get() ||
                    session.streamEnded.get() ||
                    activeSession !== session
                ) {
                    current
                } else {
                    current.copy(
                        isEchoDisabled = echoDisabled,
                        readiness = updatedReadiness,
                    )
                }
            }
        }
    }

    private fun updatePasswordPromptActive(session: ActiveSession, active: Boolean) {
        if (session.stopRequested.get() || session.streamEnded.get() || activeSession !== session) return
        if (_state.value.isPasswordPromptActive == active) return
        _state.update { current ->
            if (!current.isRunning ||
                current.sessionId != session.sessionId ||
                session.stopRequested.get() ||
                session.streamEnded.get() ||
                activeSession !== session
            ) {
                current
            } else {
                current.copy(isPasswordPromptActive = active)
            }
        }
    }

    private fun evaluateOutputReadiness(session: ActiveSession, line: String) {
        if (session.stopRequested.get() || session.streamEnded.get() || activeSession !== session) return
        val echoDisabled = runCatching { session.handle.isEchoDisabled() }.getOrDefault(false)
        val updatedReadiness = synchronized(session.readinessLock) {
            if (session.stopRequested.get() || session.streamEnded.get() || session.reaped.get() || activeSession !== session) {
                return
            }
            session.readinessAssessment = TerminalReadinessEvaluator.onOutputLine(
                toolId = session.toolId,
                current = session.readinessAssessment,
                line = line,
                isRunning = true,
                isEchoDisabled = echoDisabled,
            )
            session.readinessAssessment.readiness
        }
        if (_state.value.readiness != updatedReadiness) {
            _state.update { current ->
                if (!current.isRunning ||
                    current.sessionId != session.sessionId ||
                    session.stopRequested.get() ||
                    session.streamEnded.get() ||
                    activeSession !== session
                ) {
                    current
                } else {
                    current.copy(readiness = updatedReadiness)
                }
            }
        }
    }

    private fun evaluateQuietStability(session: ActiveSession) {
        if (session.stopRequested.get() || session.streamEnded.get() || activeSession !== session) return
        val updatedReadiness = synchronized(session.readinessLock) {
            if (session.stopRequested.get() || session.streamEnded.get() || session.reaped.get() || activeSession !== session) {
                return
            }
            if (!_state.value.isRunning || _state.value.sessionId != session.sessionId) {
                return
            }
            session.readinessAssessment = TerminalReadinessEvaluator.onQuietStabilityElapsed(
                toolId = session.toolId,
                current = session.readinessAssessment,
                isRunning = true,
            )
            session.readinessAssessment.readiness
        }
        if (_state.value.readiness != updatedReadiness) {
            _state.update { current ->
                if (!current.isRunning ||
                    current.sessionId != session.sessionId ||
                    session.stopRequested.get() ||
                    session.streamEnded.get() ||
                    activeSession !== session
                ) {
                    current
                } else {
                    current.copy(readiness = updatedReadiness)
                }
            }
        }
    }

    private fun markSessionEnded(session: ActiveSession) {
        synchronized(session.readinessLock) {
            session.readinessAssessment = TerminalReadinessEvaluator.onSessionEnded(session.readinessAssessment)
        }
    }

    internal fun buildEffectiveEnvironment(
        invocation: ProcessInvocation,
        hostEnv: Map<String, String> = System.getenv(),
    ): Map<String, String> {
        val env = LinkedHashMap<String, String>()
        if (!invocation.clearEnvironment) {
            for ((key, value) in hostEnv) {
                if (key == "LD_PRELOAD" && key !in invocation.environment) continue
                if (key.startsWith("PROOT_") && key !in invocation.environment) continue
                env[key] = value
            }
        }
        env.putAll(invocation.environment)
        return env
    }

    private fun appendExitDiagnosticOnce(session: ActiveSession, code: Int?) {
        if (!session.exitLogged.compareAndSet(false, true)) return
        if (session.stopRequested.get()) {
            val suffix = if (code != null) " (exit code $code)" else ""
            appendSystemLine("[PocketSec] Session terminated$suffix.")
            return
        }
        if (code == null) return
        when {
            code in 129..192 -> {
                val sig = code - 128
                val sigName = signalName(sig)
                logStore.append(
                    LogLine(
                        timestampMs = System.currentTimeMillis(),
                        stream = StreamType.STDERR,
                        text = "[PocketSec] Process terminated by signal $sig ($sigName, exit code $code).",
                    )
                )
                dirty.set(true)
            }

            code == 0 -> {
                appendSystemLine("[PocketSec] Process exited with code 0.")
            }

            else -> {
                val message = if (logStore.isEmpty()) {
                    "[PocketSec] Process exited with code $code (no output captured)."
                } else {
                    "[PocketSec] Process exited with code $code."
                }
                appendSystemLine(message)
            }
        }
    }

    private fun signalName(sig: Int): String = when (sig) {
        1 -> "SIGHUP"
        2 -> "SIGINT"
        3 -> "SIGQUIT"
        4 -> "SIGILL"
        6 -> "SIGABRT"
        7 -> "SIGBUS"
        8 -> "SIGFPE"
        9 -> "SIGKILL"
        11 -> "SIGSEGV"
        13 -> "SIGPIPE"
        15 -> "SIGTERM"
        31 -> "SIGSYS"
        else -> "SIG$sig"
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
        flushSnapshotAndUpdate { it }
    }

    private fun flushSnapshotAndUpdate(
        transform: (InteractiveSessionUiState) -> InteractiveSessionUiState,
    ) {
        synchronized(flushLock) {
            dirty.set(false)
            pendingLines.set(0)
            val snapshot = logStore.snapshot()
            val dropped = logStore.totalDropped()
            _state.update { current ->
                transform(
                    current.copy(
                        lines = snapshot,
                        totalDroppedLines = dropped,
                    )
                )
            }
        }
    }

    companion object {
        const val DEFAULT_FLUSH_INTERVAL_MS: Long = 33L
        const val BURST_FLUSH_LINE_THRESHOLD: Int = 64
        const val DEFAULT_TERMINATE_GRACE_MS: Long = 500L
        const val DEFAULT_NETCAT_QUIET_READY_DELAY_MS: Long = 500L
        const val MAX_INPUT_LENGTH: Int = 8_192
        const val MAX_HISTORY_SIZE: Int = 200
        private const val READ_BUFFER_SIZE: Int = 4_096
        private const val WAIT_POLL_INTERVAL_MS: Long = 25L
        private const val DEFAULT_STOP_JOIN_TIMEOUT_MS: Long = 3_000L
        private const val MIN_ROWS: Int = 10
        private const val MAX_ROWS: Int = 500
        private const val MIN_COLS: Int = 20
        private const val MAX_COLS: Int = 500
    }
}

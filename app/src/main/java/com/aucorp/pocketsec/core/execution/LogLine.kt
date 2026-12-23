package com.aucorp.pocketsec.core.execution

import java.io.File

/**
 * Output stream source for a single execution log line.
 */
enum class StreamType {
    STDOUT,
    STDERR,
    SYSTEM,
}

/**
 * Immutable line of output captured from a running process or system lifecycle event.
 */
data class LogLine(
    val timestampMs: Long,
    val stream: StreamType,
    val text: String,
    val sequenceId: Long = 0L,
)

/**
 * Events emitted by [ExecutionBackend.execute] and [ProcessRunner.run].
 */
sealed class ExecutionEvent {
    data class Output(val line: LogLine) : ExecutionEvent()
    data class Exited(val exitCode: Int) : ExecutionEvent()
}

/**
 * Pure description of a process invocation using an explicit argument array (never `sh -c`).
 */
data class ProcessInvocation(
    val command: List<String>,
    val environment: Map<String, String> = emptyMap(),
    val workingDirectory: File? = null,
    val clearEnvironment: Boolean = false,
)

package com.aucorp.pocketsec.core.execution

/**
 * Thread-safe bounded ring buffer for terminal output lines.
 *
 * Evicts the oldest entries in FIFO order once [maxLines] is reached, preventing OOM
 * on low-RAM Android devices during verbose scans.
 */
class RingBufferLogStore(
    val maxLines: Int = DEFAULT_MAX_LINES,
) {
    init {
        require(maxLines > 0) { "maxLines must be positive." }
    }

    private val lock = Any()
    private val buffer = ArrayDeque<LogLine>(minOf(maxLines, INITIAL_CAPACITY))
    private var droppedCount: Long = 0L
    private var nextSequenceId: Long = 1L

    fun append(line: LogLine) {
        synchronized(lock) {
            appendLocked(line)
        }
    }

    fun appendAll(lines: Iterable<LogLine>) {
        synchronized(lock) {
            for (line in lines) {
                appendLocked(line)
            }
        }
    }

    fun snapshot(): List<LogLine> = synchronized(lock) {
        buffer.toList()
    }

    fun size(): Int = synchronized(lock) {
        buffer.size
    }

    fun totalDropped(): Long = synchronized(lock) {
        droppedCount
    }

    fun clear() {
        synchronized(lock) {
            buffer.clear()
            droppedCount = 0L
        }
    }

    private fun appendLocked(line: LogLine) {
        if (buffer.size == maxLines) {
            buffer.removeFirst()
            droppedCount += 1L
        }
        buffer.addLast(line.copy(sequenceId = nextSequenceId++))
    }

    companion object {
        const val DEFAULT_MAX_LINES: Int = 2_000
        private const val INITIAL_CAPACITY: Int = 256
    }
}

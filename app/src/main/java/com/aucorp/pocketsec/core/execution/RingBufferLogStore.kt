package com.aucorp.pocketsec.core.execution

import java.util.Collections
import java.util.EnumMap

/**
 * Thread-safe bounded ring buffer for terminal output lines.
 *
 * Evicts the oldest entries in FIFO order once [maxLines] is reached, preventing OOM
 * on low-RAM Android devices during verbose scans. Supports per-stream in-place transient
 * progress updates so progress bars do not bloat the buffer or evict real tool findings.
 */
class RingBufferLogStore(
    val maxLines: Int = DEFAULT_MAX_LINES,
) {
    init {
        require(maxLines > 0) { "maxLines must be positive." }
    }

    private val lock = Any()
    private val buffer = ArrayDeque<LogLine>(minOf(maxLines, INITIAL_CAPACITY))
    private val activeTransientSequenceByStream = EnumMap<StreamType, Long>(StreamType::class.java)
    private var droppedCount: Long = 0L
    private var nextSequenceId: Long = 1L
    private var currentRevision: Long = 0L
    private var cachedSnapshot: List<LogLine>? = null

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

    /**
     * Updates the active transient progress slot for [line.stream] in place, preserving its
     * original [LogLine.sequenceId] without growing the buffer or affecting other streams.
     * If no active slot exists (or it was evicted), appends a new entry and tracks it.
     */
    fun upsertTransient(line: LogLine): LogLine = synchronized(lock) {
        val existingSeq = activeTransientSequenceByStream[line.stream]
        if (existingSeq != null) {
            for (idx in buffer.lastIndex downTo 0) {
                val entry = buffer[idx]
                if (entry.sequenceId == existingSeq && entry.stream == line.stream) {
                    val updated = line.copy(sequenceId = existingSeq)
                    buffer[idx] = updated
                    currentRevision += 1L
                    cachedSnapshot = null
                    return@synchronized updated
                }
            }
        }
        val inserted = appendNewEntryLocked(line)
        activeTransientSequenceByStream[line.stream] = inserted.sequenceId
        inserted
    }

    /**
     * Closes the active transient progress slot for [stream] so subsequent progress opens a new line.
     */
    fun finalizeTransient(stream: StreamType) {
        synchronized(lock) {
            activeTransientSequenceByStream.remove(stream)
        }
    }

    fun snapshot(): List<LogLine> = synchronized(lock) {
        cachedSnapshot ?: Collections.unmodifiableList(buffer.toList()).also { cachedSnapshot = it }
    }

    fun isEmpty(): Boolean = synchronized(lock) {
        buffer.isEmpty()
    }

    fun revision(): Long = synchronized(lock) {
        currentRevision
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
            activeTransientSequenceByStream.clear()
            droppedCount = 0L
            currentRevision += 1L
            cachedSnapshot = null
        }
    }

    private fun appendLocked(line: LogLine) {
        activeTransientSequenceByStream.remove(line.stream)
        appendNewEntryLocked(line)
    }

    private fun appendNewEntryLocked(line: LogLine): LogLine {
        if (buffer.size == maxLines) {
            buffer.removeFirst()
            droppedCount += 1L
        }
        val assigned = line.copy(sequenceId = nextSequenceId++)
        buffer.addLast(assigned)
        currentRevision += 1L
        cachedSnapshot = null
        return assigned
    }

    companion object {
        const val DEFAULT_MAX_LINES: Int = 2_000
        private const val INITIAL_CAPACITY: Int = 256
    }
}

package com.aucorp.pocketsec.core.execution

import java.io.File
import java.io.IOException

/**
 * Abstraction over a running child process attached to a POSIX pseudo-terminal (PTY).
 */
interface PtyProcessHandle {
    val pid: Int

    /**
     * Reads up to [length] bytes from the PTY master into [buffer] starting at [offset].
     * Returns the number of bytes read, or `-1` on EOF / slave close.
     */
    @Throws(IOException::class)
    fun read(buffer: ByteArray, offset: Int = 0, length: Int = buffer.size - offset): Int

    /**
     * Writes [length] bytes from [buffer] starting at [offset] to the PTY master.
     * Returns the total number of bytes written.
     */
    @Throws(IOException::class)
    fun write(buffer: ByteArray, offset: Int = 0, length: Int = buffer.size - offset): Int

    /**
     * Returns true when the PTY slave currently has terminal `ECHO` disabled (e.g. password prompts).
     */
    fun isEchoDisabled(): Boolean

    /**
     * Updates the PTY window dimensions via `TIOCSWINSZ`.
     */
    fun setWindowSize(rows: Int, cols: Int): Boolean

    /**
     * Sends [signal] to the child's process group (`kill(-pid, signal)`).
     */
    fun signalProcessGroup(signal: Int): Boolean

    /**
     * Waits for the child process.
     *
     * Returns `-1` when [noHang] is true and the child is still running, `>= 0` for exit/signal
     * status (`128 + sig` when terminated by a signal), or `-2` on error.
     */
    fun waitFor(noHang: Boolean): Int

    /**
     * Closes the PTY master file descriptor idempotently.
     */
    fun closeMaster()
}

/**
 * Factory abstraction for spawning processes attached to a POSIX PTY, enabling pure-JVM unit tests
 * without loading Android native libraries.
 */
interface PtyProcessBridge {
    @Throws(IOException::class)
    fun spawn(
        executablePath: String,
        argv: List<String>,
        environment: Map<String, String>,
        workingDirectory: File? = null,
        rows: Int = DEFAULT_ROWS,
        cols: Int = DEFAULT_COLS,
    ): PtyProcessHandle

    companion object {
        const val DEFAULT_ROWS: Int = 24
        const val DEFAULT_COLS: Int = 80
        const val SIGTERM: Int = 15
        const val SIGKILL: Int = 9
    }
}

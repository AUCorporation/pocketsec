package com.aucorp.pocketsec.core.execution

import com.aucorp.pocketsec.core.ExecutionConfig
import com.aucorp.pocketsec.core.ExecutionMode
import kotlinx.coroutines.flow.Flow

/**
 * Execution engine contract implemented by [ProotExecutionBackend] (default, non-root)
 * and [RootChrootExecutionBackend] (optional, rooted devices).
 */
interface ExecutionBackend {
    val mode: ExecutionMode

    /**
     * Returns true when this backend's required binaries and configuration gates are ready.
     */
    fun isAvailable(): Boolean

    /**
     * Builds the concrete [ProcessInvocation] argument array and environment without spawning a process.
     */
    fun buildInvocation(
        command: List<String>,
        config: ExecutionConfig,
    ): ProcessInvocation

    /**
     * Executes [command] under [config], streaming output and exit events.
     */
    fun execute(
        command: List<String>,
        config: ExecutionConfig,
        logStore: RingBufferLogStore? = null,
    ): Flow<ExecutionEvent>

    /**
     * Prepares backend runtime state (such as rootfs bind mounts) around [block] and guarantees
     * cleanup in `finally` even when cancelled.
     */
    suspend fun <T> withPreparedSession(
        command: List<String>,
        config: ExecutionConfig,
        block: suspend (ProcessInvocation) -> T,
    ): T = block(buildInvocation(command, config))

    /**
     * Terminates all active processes spawned by this backend.
     */
    fun cancelAll()
}

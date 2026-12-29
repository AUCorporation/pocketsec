package com.aucorp.pocketsec.data.packages

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * Pure-Kotlin coordinator managing snapshot freshness, invalidation, and single-flight
 * coalescing for expensive disk-backed snapshots (e.g., saved logs and Alpine rootfs storage
 * breakdown).
 *
 * Invariants:
 * - Zero disk I/O when [refreshIfNeeded] is called with `force = false` and the snapshot is
 *   already loaded and clean.
 * - Mutations signaled via [markDirty] while a load is in flight trigger exactly one sequential
 *   follow-up pass rather than overlapping filesystem traversals.
 * - Monotonic [generation] tracking ensures external full-snapshot updates
 *   ([markFreshFromExternalLoad]) never clobber a concurrent [markDirty] invalidation.
 * - [CancellationException] always resets [isRefreshing] to `false` and preserves dirty state.
 */
class SnapshotRefreshCoordinator {

    private val stateLock = Any()

    private var generation: Long = 0L
    private var hasLoaded: Boolean = false
    private var dirty: Boolean = true
    private var inFlight: Boolean = false
    private var dirtyWhileInFlight: Boolean = false
    private var forcedWhileInFlight: Boolean = false
    private var inFlightCompletion: CompletableDeferred<Boolean>? = null

    private val _isRefreshing = MutableStateFlow(false)
    val isRefreshing: StateFlow<Boolean> = _isRefreshing.asStateFlow()

    /**
     * Returns the current monotonic invalidation generation counter.
     * Callers performing an external authoritative refresh capture this value before reading disk
     * and pass it to [markFreshFromExternalLoad] after publishing the updated snapshot.
     */
    fun currentGeneration(): Long = synchronized(stateLock) { generation }

    /**
     * Marks the cached snapshot stale and advances the invalidation generation.
     * If a refresh is currently in flight, schedules a single follow-up pass upon completion.
     */
    fun markDirty(): Long = synchronized(stateLock) {
        generation += 1L
        dirty = true
        if (inFlight) {
            dirtyWhileInFlight = true
        }
        generation
    }

    /**
     * Marks the cached snapshot fresh after an external authoritative load (such as a serialized
     * runtime operation) finishes. Only clears `dirty` if [generation] has not advanced since
     * [startGeneration] was captured.
     */
    fun markFreshFromExternalLoad(startGeneration: Long = currentGeneration()) {
        synchronized(stateLock) {
            hasLoaded = true
            if (generation == startGeneration) {
                dirty = false
            }
        }
    }

    /**
     * Runs [loader] only when [force] is `true`, no snapshot has been loaded yet, or the snapshot
     * has been invalidated via [markDirty].
     *
     * Concurrent callers coalesce onto the active single-flight refresh rather than executing
     * overlapping [loader] passes. Returns `true` if this call executed at least one [loader]
     * pass, or `false` if skipped (fresh cache) or coalesced onto an active in-flight refresh.
     */
    suspend fun refreshIfNeeded(
        force: Boolean = false,
        loader: suspend () -> Unit,
    ): Boolean {
        var didExecute = false
        while (true) {
            var waiter: CompletableDeferred<Boolean>? = null
            var shouldRun = false

            synchronized(stateLock) {
                if (inFlight) {
                    if (force) {
                        forcedWhileInFlight = true
                    }
                    waiter = inFlightCompletion
                } else if (!force && hasLoaded && !dirty) {
                    return didExecute
                } else {
                    inFlight = true
                    dirtyWhileInFlight = false
                    forcedWhileInFlight = false
                    inFlightCompletion = CompletableDeferred()
                    _isRefreshing.value = true
                    shouldRun = true
                }
            }

            if (!shouldRun) {
                val activeCompletedNormally = waiter?.await() ?: true
                if (activeCompletedNormally) {
                    return didExecute
                }
                // Prior driver was cancelled before completing; loop to re-evaluate cleanly.
                continue
            }

            val completion = synchronized(stateLock) { inFlightCompletion!! }
            var completedNormally = false
            try {
                while (true) {
                    val passStartGen = synchronized(stateLock) {
                        dirtyWhileInFlight = false
                        forcedWhileInFlight = false
                        generation
                    }
                    loader()
                    didExecute = true

                    val needsFollowUp = synchronized(stateLock) {
                        hasLoaded = true
                        val mutatedDuringPass = (generation != passStartGen) || dirtyWhileInFlight
                        if (mutatedDuringPass || forcedWhileInFlight) {
                            dirty = true
                            true
                        } else {
                            dirty = false
                            false
                        }
                    }
                    if (!needsFollowUp) {
                        break
                    }
                }
                completedNormally = true
                return didExecute
            } catch (ce: CancellationException) {
                synchronized(stateLock) {
                    dirty = true
                }
                throw ce
            } catch (t: Throwable) {
                synchronized(stateLock) {
                    dirty = true
                }
                completedNormally = true
                throw t
            } finally {
                synchronized(stateLock) {
                    inFlight = false
                    dirtyWhileInFlight = false
                    forcedWhileInFlight = false
                    if (inFlightCompletion === completion) {
                        inFlightCompletion = null
                    }
                    _isRefreshing.value = false
                }
                completion.complete(completedNormally)
            }
        }
    }
}

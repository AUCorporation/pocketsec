package com.aucorp.pocketsec.data.packages

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.atomic.AtomicInteger

class SnapshotRefreshCoordinatorTest {

    @Test
    fun firstRefreshRunsLoaderOnceAndResetsIsRefreshing(): Unit = runTest {
        val coordinator = SnapshotRefreshCoordinator()
        assertFalse(coordinator.isRefreshing.value)

        var sawRefreshingDuringLoad = false
        val invocations = AtomicInteger(0)

        val ran = coordinator.refreshIfNeeded(force = false) {
            sawRefreshingDuringLoad = coordinator.isRefreshing.value
            invocations.incrementAndGet()
        }

        assertTrue(ran)
        assertTrue(sawRefreshingDuringLoad)
        assertFalse(coordinator.isRefreshing.value)
        assertEquals(1, invocations.get())
    }

    @Test
    fun subsequentTabSwitchesSkipLoaderWhenClean(): Unit = runTest {
        val coordinator = SnapshotRefreshCoordinator()
        val invocations = AtomicInteger(0)

        assertTrue(coordinator.refreshIfNeeded(force = false) { invocations.incrementAndGet() })
        assertEquals(1, invocations.get())

        repeat(5) {
            val ran = coordinator.refreshIfNeeded(force = false) { invocations.incrementAndGet() }
            assertFalse("Clean snapshot must skip redundant refresh", ran)
        }
        assertEquals(1, invocations.get())
        assertFalse(coordinator.isRefreshing.value)
    }

    @Test
    fun markDirtyInvalidatesCleanCacheForNextRefreshOnly(): Unit = runTest {
        val coordinator = SnapshotRefreshCoordinator()
        val invocations = AtomicInteger(0)

        assertTrue(coordinator.refreshIfNeeded(force = false) { invocations.incrementAndGet() })
        assertFalse(coordinator.refreshIfNeeded(force = false) { invocations.incrementAndGet() })
        assertEquals(1, invocations.get())

        coordinator.markDirty()

        assertTrue(coordinator.refreshIfNeeded(force = false) { invocations.incrementAndGet() })
        assertEquals(2, invocations.get())

        assertFalse(coordinator.refreshIfNeeded(force = false) { invocations.incrementAndGet() })
        assertEquals(2, invocations.get())
    }

    @Test
    fun markDirtyWhileInFlightSchedulesSingleFollowUpPass(): Unit = runTest {
        val coordinator = SnapshotRefreshCoordinator()
        val pass1Entered = CompletableDeferred<Unit>()
        val releasePass1 = CompletableDeferred<Unit>()
        val invocations = AtomicInteger(0)
        val activeConcurrent = AtomicInteger(0)
        val maxConcurrent = AtomicInteger(0)

        val refreshJob = launch {
            coordinator.refreshIfNeeded(force = false) {
                val nowActive = activeConcurrent.incrementAndGet()
                maxConcurrent.accumulateAndGet(nowActive) { a, b -> maxOf(a, b) }
                try {
                    val pass = invocations.incrementAndGet()
                    if (pass == 1) {
                        pass1Entered.complete(Unit)
                        releasePass1.await()
                    }
                } finally {
                    activeConcurrent.decrementAndGet()
                }
            }
        }

        pass1Entered.await()
        assertTrue(coordinator.isRefreshing.value)

        // Multiple mutations arriving mid-flight coalesce into one follow-up pass.
        coordinator.markDirty()
        coordinator.markDirty()
        releasePass1.complete(Unit)
        refreshJob.join()

        assertEquals(2, invocations.get())
        assertEquals(1, maxConcurrent.get())
        assertFalse(coordinator.isRefreshing.value)

        // Cache is now clean after the follow-up pass finished.
        assertFalse(coordinator.refreshIfNeeded(force = false) { invocations.incrementAndGet() })
        assertEquals(2, invocations.get())
    }

    @Test
    fun forceTrueRunsLoaderEvenWhenCacheIsClean(): Unit = runTest {
        val coordinator = SnapshotRefreshCoordinator()
        val invocations = AtomicInteger(0)

        assertTrue(coordinator.refreshIfNeeded(force = false) { invocations.incrementAndGet() })
        assertFalse(coordinator.refreshIfNeeded(force = false) { invocations.incrementAndGet() })
        assertEquals(1, invocations.get())

        assertTrue(coordinator.refreshIfNeeded(force = true) { invocations.incrementAndGet() })
        assertEquals(2, invocations.get())

        assertFalse(coordinator.refreshIfNeeded(force = false) { invocations.incrementAndGet() })
        assertEquals(2, invocations.get())
    }

    @Test
    fun markFreshFromExternalLoadRespectsGenerationCounter(): Unit = runTest {
        val coordinator = SnapshotRefreshCoordinator()
        val invocations = AtomicInteger(0)

        // Matching generation marks snapshot clean -> skips loader.
        val startGenClean = coordinator.currentGeneration()
        coordinator.markFreshFromExternalLoad(startGenClean)
        assertFalse(coordinator.refreshIfNeeded(force = false) { invocations.incrementAndGet() })
        assertEquals(0, invocations.get())

        // Concurrent markDirty() advancing generation before markFreshFromExternalLoad keeps cache dirty.
        val startGenStale = coordinator.currentGeneration()
        coordinator.markDirty()
        coordinator.markFreshFromExternalLoad(startGenStale)

        assertTrue(coordinator.refreshIfNeeded(force = false) { invocations.incrementAndGet() })
        assertEquals(1, invocations.get())
        assertFalse(coordinator.refreshIfNeeded(force = false) { invocations.incrementAndGet() })
        assertEquals(1, invocations.get())
    }

    @Test
    fun concurrentRefreshCallsCoalesceWithoutOverlappingLoaderRuns(): Unit = runTest {
        val coordinator = SnapshotRefreshCoordinator()
        val firstEntered = CompletableDeferred<Unit>()
        val releaseFirst = CompletableDeferred<Unit>()
        val invocations = AtomicInteger(0)
        val activeConcurrent = AtomicInteger(0)
        val maxConcurrent = AtomicInteger(0)

        val d1 = async {
            coordinator.refreshIfNeeded(force = false) {
                val nowActive = activeConcurrent.incrementAndGet()
                maxConcurrent.accumulateAndGet(nowActive) { a, b -> maxOf(a, b) }
                try {
                    invocations.incrementAndGet()
                    firstEntered.complete(Unit)
                    releaseFirst.await()
                } finally {
                    activeConcurrent.decrementAndGet()
                }
            }
        }

        firstEntered.await()

        val d2 = async { coordinator.refreshIfNeeded(force = false) { invocations.incrementAndGet() } }
        val d3 = async { coordinator.refreshIfNeeded(force = false) { invocations.incrementAndGet() } }
        testScheduler.runCurrent()

        releaseFirst.complete(Unit)
        val results = awaitAll(d1, d2, d3)

        assertEquals(listOf(true, false, false), results)
        assertEquals(1, invocations.get())
        assertEquals(1, maxConcurrent.get())
        assertFalse(coordinator.isRefreshing.value)
    }

    @Test
    fun cancellationResetsIsRefreshingAndPreservesDirtyStateForFutureRefresh(): Unit = runTest {
        val coordinator = SnapshotRefreshCoordinator()
        val entered = CompletableDeferred<Unit>()
        val neverCompletes = CompletableDeferred<Unit>()
        val invocations = AtomicInteger(0)

        val cancelledJob = launch {
            coordinator.refreshIfNeeded(force = false) {
                invocations.incrementAndGet()
                entered.complete(Unit)
                neverCompletes.await()
            }
        }

        entered.await()
        assertTrue(coordinator.isRefreshing.value)

        cancelledJob.cancel(CancellationException("Simulated cancellation"))
        cancelledJob.join()

        assertFalse("isRefreshing must reset to false on CancellationException", coordinator.isRefreshing.value)
        assertEquals(1, invocations.get())

        // Dirty state must remain preserved so the next refresh succeeds cleanly.
        val recovered = coordinator.refreshIfNeeded(force = false) {
            invocations.incrementAndGet()
        }
        assertTrue(recovered)
        assertEquals(2, invocations.get())
        assertFalse(coordinator.isRefreshing.value)
    }
}

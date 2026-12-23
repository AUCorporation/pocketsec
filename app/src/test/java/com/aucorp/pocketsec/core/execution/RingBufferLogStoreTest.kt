package com.aucorp.pocketsec.core.execution

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

class RingBufferLogStoreTest {

    @Test
    fun rejectsNonPositiveMaxLines() {
        assertThrows(IllegalArgumentException::class.java) { RingBufferLogStore(0) }
        assertThrows(IllegalArgumentException::class.java) { RingBufferLogStore(-5) }
    }

    @Test
    fun enforces2000LineCapWithFifoEvictionAndDropCounter() {
        val store = RingBufferLogStore(maxLines = 2_000)
        for (i in 1..5_000) {
            store.append(LogLine(timestampMs = i.toLong(), stream = StreamType.STDOUT, text = "line-$i"))
        }

        assertEquals(2_000, store.size())
        assertEquals(3_000L, store.totalDropped())

        val snapshot = store.snapshot()
        assertEquals(2_000, snapshot.size)
        assertEquals("line-3001", snapshot.first().text)
        assertEquals("line-5000", snapshot.last().text)

        store.clear()
        assertEquals(0, store.size())
        assertEquals(0L, store.totalDropped())
        assertTrue(store.snapshot().isEmpty())
    }

    @Test
    fun appendAllAndConcurrentAppendsRemainThreadSafeAndBounded() {
        val store = RingBufferLogStore(maxLines = 500)
        val threads = 8
        val linesPerThread = 500
        val executor = Executors.newFixedThreadPool(threads)
        val latch = CountDownLatch(threads)

        try {
            for (t in 0 until threads) {
                executor.submit {
                    try {
                        val batch = (1..linesPerThread).map { i ->
                            LogLine(i.toLong(), StreamType.STDOUT, "t$t-$i")
                        }
                        store.appendAll(batch)
                    } finally {
                        latch.countDown()
                    }
                }
            }
            assertTrue(latch.await(10, TimeUnit.SECONDS))
        } finally {
            executor.shutdownNow()
        }

        assertEquals(500, store.size())
        assertEquals((threads * linesPerThread - 500).toLong(), store.totalDropped())
        assertEquals(500, store.snapshot().size)
    }
}

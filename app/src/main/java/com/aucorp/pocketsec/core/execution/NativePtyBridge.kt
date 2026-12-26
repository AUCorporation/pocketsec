package com.aucorp.pocketsec.core.execution

import java.io.File
import java.io.IOException
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.locks.ReentrantReadWriteLock

/**
 * Android JNI-backed [PtyProcessBridge] backed by first-party `libpocketsec_pty.so`.
 */
object NativePtyBridge : PtyProcessBridge {

    private const val LIBRARY_NAME: String = "pocketsec_pty"
    private const val WAIT_POLL_INTERVAL_MS: Long = 20L

    private val loadLock = Any()

    @Volatile
    private var loaded: Boolean = false

    @Volatile
    private var loadFailure: Throwable? = null

    private fun ensureLibraryLoaded() {
        if (loaded) return
        synchronized(loadLock) {
            if (loaded) return
            loadFailure?.let { failure ->
                throw IOException(
                    "Native PTY library 'lib$LIBRARY_NAME.so' is unavailable: ${failure.message ?: failure::class.java.simpleName}",
                    failure,
                )
            }
            try {
                System.loadLibrary(LIBRARY_NAME)
                loaded = true
            } catch (t: Throwable) {
                loadFailure = t
                throw IOException(
                    "Failed to load native PTY library 'lib$LIBRARY_NAME.so': ${t.message ?: t::class.java.simpleName}",
                    t,
                )
            }
        }
    }

    @Throws(IOException::class)
    override fun spawn(
        executablePath: String,
        argv: List<String>,
        environment: Map<String, String>,
        workingDirectory: File?,
        rows: Int,
        cols: Int,
    ): PtyProcessHandle {
        ensureLibraryLoaded()

        require(executablePath.isNotBlank() && !executablePath.contains('\u0000')) {
            "executablePath must be non-blank and free of null bytes."
        }
        require(argv.isNotEmpty() && argv.none { it.contains('\u0000') }) {
            "argv must be non-empty and free of null bytes."
        }

        val envp = Array(environment.size) { "" }
        var idx = 0
        for ((key, value) in environment) {
            require(
                key.isNotBlank() &&
                    !key.contains('=') &&
                    !key.contains('\u0000') &&
                    !value.contains('\u0000')
            ) {
                "Invalid environment entry for key '$key'."
            }
            envp[idx++] = "$key=$value"
        }

        val cwdPath = workingDirectory?.absolutePath
        require(cwdPath == null || !cwdPath.contains('\u0000')) {
            "workingDirectory path must not contain null bytes."
        }

        val spawned = nativeSpawnPty(
            executablePath = executablePath,
            argv = argv.toTypedArray(),
            envp = envp,
            workingDir = cwdPath,
            rows = rows,
            cols = cols,
        )
        if (spawned.size != 3 || spawned[0] < 0 || spawned[1] <= 1 || spawned[2] < 0) {
            if (spawned.isNotEmpty() && spawned[0] >= 0) nativeCloseFd(spawned[0])
            if (spawned.size >= 3 && spawned[2] >= 0) nativeCloseFd(spawned[2])
            throw IOException("Native PTY spawn returned invalid descriptor/pid tuple.")
        }

        return NativePtyProcessHandle(
            masterFd = spawned[0],
            pid = spawned[1],
            wakeupFd = spawned[2],
        )
    }

    private class NativePtyProcessHandle(
        private val masterFd: Int,
        override val pid: Int,
        private val wakeupFd: Int,
    ) : PtyProcessHandle {

        private val closed = AtomicBoolean(false)
        private val fdLock = ReentrantReadWriteLock()
        private val waitLock = Any()

        @Volatile
        private var cachedExitCode: Int? = null

        @Throws(IOException::class)
        override fun read(buffer: ByteArray, offset: Int, length: Int): Int {
            fdLock.readLock().lock()
            try {
                if (closed.get()) return -1
                return nativeRead(masterFd, wakeupFd, buffer, offset, length)
            } finally {
                fdLock.readLock().unlock()
            }
        }

        @Throws(IOException::class)
        override fun write(buffer: ByteArray, offset: Int, length: Int): Int {
            fdLock.readLock().lock()
            try {
                if (closed.get()) {
                    throw IOException("PTY master descriptor is closed.")
                }
                return nativeWrite(masterFd, wakeupFd, buffer, offset, length)
            } finally {
                fdLock.readLock().unlock()
            }
        }

        override fun isEchoDisabled(): Boolean {
            fdLock.readLock().lock()
            try {
                if (closed.get()) return false
                return nativeIsEchoDisabled(masterFd)
            } finally {
                fdLock.readLock().unlock()
            }
        }

        override fun setWindowSize(rows: Int, cols: Int): Boolean {
            fdLock.readLock().lock()
            try {
                if (closed.get()) return false
                return nativeSetWindowSize(masterFd, rows, cols)
            } finally {
                fdLock.readLock().unlock()
            }
        }

        override fun signalProcessGroup(signal: Int): Boolean {
            synchronized(waitLock) {
                if (cachedExitCode != null) return false
                return nativeSignalProcessGroup(pid, signal) == 0
            }
        }

        private fun pollWaitLocked(): Int {
            synchronized(waitLock) {
                cachedExitCode?.let { return it }
                val code = nativeWaitFor(pid, noHang = true)
                if (code >= 0) {
                    cachedExitCode = code
                }
                return code
            }
        }

        override fun waitFor(noHang: Boolean): Int {
            cachedExitCode?.let { return it }
            if (noHang) {
                return pollWaitLocked()
            }
            while (true) {
                val code = pollWaitLocked()
                if (code != -1) {
                    return code
                }
                try {
                    Thread.sleep(WAIT_POLL_INTERVAL_MS)
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                    return pollWaitLocked()
                }
            }
        }

        override fun closeMaster() {
            if (!closed.compareAndSet(false, true)) return
            // Wake any reader or writer blocked in poll() before acquiring writeLock while wakeupFd is still open.
            nativeWakeup(wakeupFd)
            fdLock.writeLock().lock()
            try {
                nativeCloseFd(masterFd)
                nativeCloseFd(wakeupFd)
            } finally {
                fdLock.writeLock().unlock()
            }
        }
    }

    @JvmStatic
    private external fun nativeSpawnPty(
        executablePath: String,
        argv: Array<String>,
        envp: Array<String>,
        workingDir: String?,
        rows: Int,
        cols: Int,
    ): IntArray

    @JvmStatic
    private external fun nativeRead(
        fd: Int,
        wakeupFd: Int,
        buffer: ByteArray,
        offset: Int,
        length: Int,
    ): Int

    @JvmStatic
    private external fun nativeWakeup(wakeupFd: Int)

    @JvmStatic
    private external fun nativeWrite(
        fd: Int,
        wakeupFd: Int,
        buffer: ByteArray,
        offset: Int,
        length: Int,
    ): Int

    @JvmStatic
    private external fun nativeIsEchoDisabled(fd: Int): Boolean

    @JvmStatic
    private external fun nativeSetWindowSize(fd: Int, rows: Int, cols: Int): Boolean

    @JvmStatic
    private external fun nativeSignalProcessGroup(pid: Int, signal: Int): Int

    @JvmStatic
    private external fun nativeWaitFor(pid: Int, noHang: Boolean): Int

    @JvmStatic
    private external fun nativeCloseFd(fd: Int)
}

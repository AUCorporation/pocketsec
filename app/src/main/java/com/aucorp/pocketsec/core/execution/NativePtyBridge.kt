package com.aucorp.pocketsec.core.execution

import java.io.File
import java.io.IOException
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Android JNI-backed [PtyProcessBridge] backed by first-party `libpocketsec_pty.so`.
 */
object NativePtyBridge : PtyProcessBridge {

    private const val LIBRARY_NAME: String = "pocketsec_pty"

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
        if (spawned.size != 2 || spawned[0] < 0 || spawned[1] <= 1) {
            throw IOException("Native PTY spawn returned invalid descriptor/pid pair.")
        }

        return NativePtyProcessHandle(
            masterFd = spawned[0],
            pid = spawned[1],
        )
    }

    private class NativePtyProcessHandle(
        private val masterFd: Int,
        override val pid: Int,
    ) : PtyProcessHandle {

        private val closed = AtomicBoolean(false)
        private val waitLock = Any()

        @Volatile
        private var cachedExitCode: Int? = null

        @Throws(IOException::class)
        override fun read(buffer: ByteArray, offset: Int, length: Int): Int {
            if (closed.get()) return -1
            return nativeRead(masterFd, buffer, offset, length)
        }

        @Throws(IOException::class)
        override fun write(buffer: ByteArray, offset: Int, length: Int): Int {
            if (closed.get()) {
                throw IOException("PTY master descriptor is closed.")
            }
            return nativeWrite(masterFd, buffer, offset, length)
        }

        override fun isEchoDisabled(): Boolean {
            if (closed.get()) return false
            return nativeIsEchoDisabled(masterFd)
        }

        override fun setWindowSize(rows: Int, cols: Int): Boolean {
            if (closed.get()) return false
            return nativeSetWindowSize(masterFd, rows, cols)
        }

        override fun signalProcessGroup(signal: Int): Boolean {
            if (cachedExitCode != null) return false
            return nativeSignalProcessGroup(pid, signal) == 0
        }

        override fun waitFor(noHang: Boolean): Int {
            cachedExitCode?.let { return it }
            synchronized(waitLock) {
                cachedExitCode?.let { return it }
                val code = nativeWaitFor(pid, noHang)
                if (code >= 0) {
                    cachedExitCode = code
                }
                return code
            }
        }

        override fun closeMaster() {
            if (closed.compareAndSet(false, true)) {
                nativeCloseFd(masterFd)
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
        buffer: ByteArray,
        offset: Int,
        length: Int,
    ): Int

    @JvmStatic
    private external fun nativeWrite(
        fd: Int,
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

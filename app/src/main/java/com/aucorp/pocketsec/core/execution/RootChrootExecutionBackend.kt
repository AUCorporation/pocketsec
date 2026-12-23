package com.aucorp.pocketsec.core.execution

import com.aucorp.pocketsec.core.ExecutionConfig
import com.aucorp.pocketsec.core.ExecutionMode
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.channelFlow
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.withContext
import java.io.File
import java.io.IOException
import java.nio.file.Files

/**
 * Thrown when [RootChrootExecutionBackend] is invoked while Root Mode is disabled or not requested.
 */
class RootModeDisabledException(message: String) : SecurityException(message)

/**
 * Thrown when Root Mode is enabled but no executable `su` binary is available.
 */
class RootBinaryMissingException(message: String) : IllegalStateException(message)

/**
 * Optional rooted execution backend using direct `su 0 ... chroot <rootfs> <argv...>` arrays
 * without `sh -c` shell interpolation, managing `/dev` and `/proc` bind mounts safely with
 * reference-counted cleanup.
 */
class RootChrootExecutionBackend(
    private val isRootModeEnabled: () -> Boolean,
    private val suBinaryPath: () -> String?,
    private val defaultRootfsDir: File? = null,
    private val processRunner: ProcessRunner = ProcessRunner(),
    private val dispatcher: CoroutineDispatcher = Dispatchers.IO,
) : ExecutionBackend {

    override val mode: ExecutionMode = ExecutionMode.ROOT

    private data class MountState(
        var activeExecutions: Int = 0,
        var mountedDev: Boolean = false,
        var mountedProc: Boolean = false,
    )

    private val mountLock = Any()
    private val mountStates = mutableMapOf<String, MountState>()

    override fun isAvailable(): Boolean {
        if (!isRootModeEnabled()) return false
        val su = suBinaryPath()?.takeIf { it.startsWith("/") } ?: return false
        val suFile = File(su)
        return suFile.isFile && suFile.canExecute()
    }

    override fun buildInvocation(
        command: List<String>,
        config: ExecutionConfig,
    ): ProcessInvocation {
        requireRootGate(config)
        require(command.isNotEmpty()) { "Command argument list must not be empty." }
        require(command.none { it.contains('\u0000') }) {
            "Command arguments must not contain null bytes."
        }

        val suPath = requireSuBinaryPath()
        val rootfsCanonical = resolveRootfsDir(config)

        val argv = buildList(11 + command.size) {
            add(suPath)
            add("0")
            add("env")
            add("-i")
            add("HOME=/root")
            add("TERM=xterm-256color")
            add("PATH=$DEFAULT_CONTAINER_PATH")
            add("LANG=C.UTF-8")
            add("PWD=${config.workingDirectory}")
            add("chroot")
            add(rootfsCanonical.absolutePath)
            addAll(command)
        }

        return ProcessInvocation(command = argv)
    }

    override fun execute(
        command: List<String>,
        config: ExecutionConfig,
        logStore: RingBufferLogStore?,
    ): Flow<ExecutionEvent> = channelFlow {
        val invocation = buildInvocation(command, config)
        val suPath = requireSuBinaryPath()
        val rootfsCanonical = resolveRootfsDir(config)

        val devMount = resolveConfinedMountDir(rootfsCanonical, "dev")
        val procMount = resolveConfinedMountDir(rootfsCanonical, "proc")

        acquireBindMounts(suPath, rootfsCanonical.absolutePath, devMount, procMount)
        try {
            processRunner.run(invocation, logStore).collect { event ->
                send(event)
            }
        } finally {
            withContext(NonCancellable + dispatcher) {
                releaseBindMounts(suPath, rootfsCanonical.absolutePath, devMount, procMount)
            }
        }
    }.flowOn(dispatcher)

    override fun cancelAll() {
        processRunner.cancelAll()
    }

    private fun requireRootGate(config: ExecutionConfig) {
        if (!isRootModeEnabled()) {
            throw RootModeDisabledException(
                "Root execution mode is disabled in settings. Enable Root Mode explicitly to use chroot."
            )
        }
        if (config.mode != ExecutionMode.ROOT) {
            throw RootModeDisabledException(
                "ExecutionConfig.mode must be ExecutionMode.ROOT to invoke RootChrootExecutionBackend."
            )
        }
    }

    private fun requireSuBinaryPath(): String {
        val suPath = suBinaryPath()?.takeIf {
            it.isNotBlank() &&
                it.startsWith("/") &&
                !it.contains('\u0000') &&
                it.none(Char::isISOControl) &&
                !it.split('/').contains("..")
        } ?: throw RootBinaryMissingException("No executable 'su' binary was detected on this device.")
        val suFile = File(suPath)
        if (!suFile.isFile || !suFile.canExecute()) {
            throw RootBinaryMissingException("Configured 'su' binary is not executable: $suPath")
        }
        return suFile.absolutePath
    }

    private fun resolveRootfsDir(config: ExecutionConfig): File {
        val candidate = config.rootfsPath?.let(::File)
            ?: defaultRootfsDir
            ?: throw IllegalArgumentException("Rootfs path must be configured before executing chroot.")
        if (!candidate.exists() || !candidate.isDirectory) {
            throw IllegalStateException(
                "Alpine rootfs directory does not exist at ${candidate.absolutePath}. Run bootstrap first."
            )
        }
        return candidate.canonicalFile
    }

    private fun resolveConfinedMountDir(rootfsCanonical: File, subDir: String): File {
        val mountDir = File(rootfsCanonical, subDir)
        if (Files.isSymbolicLink(mountDir.toPath())) {
            throw SecurityException("Refusing to bind-mount onto symbolic link: ${mountDir.path}")
        }
        if (!mountDir.exists() && !mountDir.mkdirs()) {
            throw IOException("Failed to create mount point directory: ${mountDir.path}")
        }
        val canonicalMount = mountDir.canonicalFile
        val expectedPrefix = rootfsCanonical.path + File.separator
        if (!canonicalMount.path.startsWith(expectedPrefix)) {
            throw SecurityException("Mount target '${canonicalMount.path}' escapes rootfs.")
        }
        return canonicalMount
    }

    private suspend fun acquireBindMounts(
        suPath: String,
        rootfsKey: String,
        devMount: File,
        procMount: File,
    ) {
        val shouldMount = synchronized(mountLock) {
            val state = mountStates.getOrPut(rootfsKey) { MountState() }
            state.activeExecutions += 1
            state.activeExecutions == 1
        }
        if (!shouldMount) return

        var mountedDev = false
        var mountedProc = false
        try {
            if (!isAlreadyMounted(suPath, devMount)) {
                runPrivilegedChecked(
                    listOf(suPath, "0", "mount", "--bind", "/dev", devMount.absolutePath),
                    "bind-mount /dev",
                )
                mountedDev = true
            }
            if (!isAlreadyMounted(suPath, procMount)) {
                runPrivilegedChecked(
                    listOf(suPath, "0", "mount", "--bind", "/proc", procMount.absolutePath),
                    "bind-mount /proc",
                )
                mountedProc = true
            }
            synchronized(mountLock) {
                mountStates[rootfsKey]?.let { state ->
                    state.mountedDev = mountedDev
                    state.mountedProc = mountedProc
                }
            }
        } catch (t: Throwable) {
            if (mountedProc) {
                runCatching { unmountLazy(suPath, procMount) }
            }
            if (mountedDev) {
                runCatching { unmountLazy(suPath, devMount) }
            }
            synchronized(mountLock) {
                val state = mountStates[rootfsKey]
                if (state != null) {
                    state.activeExecutions = (state.activeExecutions - 1).coerceAtLeast(0)
                    if (state.activeExecutions == 0) {
                        mountStates.remove(rootfsKey)
                    }
                }
            }
            throw t
        }
    }

    private suspend fun releaseBindMounts(
        suPath: String,
        rootfsKey: String,
        devMount: File,
        procMount: File,
    ) {
        val (unmountProc, unmountDev) = synchronized(mountLock) {
            val state = mountStates[rootfsKey] ?: return
            state.activeExecutions = (state.activeExecutions - 1).coerceAtLeast(0)
            if (state.activeExecutions > 0) {
                return
            }
            mountStates.remove(rootfsKey)
            state.mountedProc to state.mountedDev
        }

        if (unmountProc) {
            runCatching { unmountLazy(suPath, procMount) }
        }
        if (unmountDev) {
            runCatching { unmountLazy(suPath, devMount) }
        }
    }

    private suspend fun isAlreadyMounted(suPath: String, mountPoint: File): Boolean {
        val (exitCode, _) = processRunner.runAndCollect(
            ProcessInvocation(listOf(suPath, "0", "mountpoint", "-q", mountPoint.absolutePath))
        )
        return exitCode == 0
    }

    private suspend fun unmountLazy(suPath: String, mountPoint: File) {
        processRunner.runAndCollect(
            ProcessInvocation(listOf(suPath, "0", "umount", "-l", mountPoint.absolutePath))
        )
    }

    private suspend fun runPrivilegedChecked(command: List<String>, description: String) {
        val (exitCode, output) = processRunner.runAndCollect(ProcessInvocation(command))
        if (exitCode != 0) {
            val detail = output.joinToString(" | ") { it.text }.take(512)
            throw IOException("Failed to $description (exit $exitCode): $detail")
        }
    }

    companion object {
        const val DEFAULT_CONTAINER_PATH: String =
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    }
}

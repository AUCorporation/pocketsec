package com.aucorp.pocketsec.core.execution

import com.aucorp.pocketsec.core.ExecutionConfig
import com.aucorp.pocketsec.core.ExecutionMode
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.channelFlow
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.nio.file.LinkOption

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
 * [Mutex]-serialized reference-counted cleanup.
 */
class RootChrootExecutionBackend(
    private val isRootModeEnabled: () -> Boolean,
    private val suBinaryPath: () -> String?,
    private val defaultRootfsDir: File? = null,
    private val processRunner: ProcessRunner = ProcessRunner(),
    private val dispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val privilegedCommandRunner: suspend (List<String>) -> Pair<Int, List<LogLine>> = { cmd ->
        processRunner.runAndCollect(ProcessInvocation(cmd))
    },
    private val commandExecutor: (ProcessInvocation, RingBufferLogStore?) -> Flow<ExecutionEvent> = { inv, store ->
        processRunner.run(inv, store)
    },
) : ExecutionBackend {

    override val mode: ExecutionMode = ExecutionMode.ROOT

    private data class MountState(
        var activeExecutions: Int = 0,
        var mountedDev: Boolean = false,
        var mountedDevPts: Boolean = false,
        var mountedProc: Boolean = false,
    )

    private val mountMutex = Mutex()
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
        val executable = command.first()
        require(
            executable.isNotBlank() &&
                !executable.startsWith("-") &&
                !executable.contains('\u0000') &&
                executable.none(Char::isISOControl)
        ) {
            "Command executable '$executable' must be non-blank, must not start with '-', and must not contain control characters."
        }
        require(command.none { it.contains('\u0000') }) {
            "Command arguments must not contain null bytes."
        }

        val suPath = requireSuBinaryPath()
        val rootfsCanonical = resolveRootfsDir(config)
        ensureContainerRootHome(rootfsCanonical)
        val useChdirHelper = config.workingDirectory != "/" && hasChdirHelper(rootfsCanonical)
        val extraEnv = ExecutionConfig.validateExtraEnvironment(config.extraEnvironment)

        val argv = buildList(14 + extraEnv.size + command.size) {
            add(suPath)
            add("0")
            add("env")
            add("-i")
            add("HOME=/root")
            add(if (config.interactivePty) "TERM=xterm" else "TERM=dumb")
            if (!config.interactivePty) {
                add("NO_COLOR=1")
            }
            add("PATH=$DEFAULT_CONTAINER_PATH")
            add("LANG=C.UTF-8")
            add("PWD=${config.workingDirectory}")
            for ((key, value) in extraEnv) {
                add("$key=$value")
            }
            add("chroot")
            add(rootfsCanonical.absolutePath)
            if (useChdirHelper) {
                add(CHDIR_HELPER_CONTAINER_PATH)
                add(config.workingDirectory)
            }
            addAll(command)
        }

        return ProcessInvocation(command = argv)
    }

    override suspend fun <T> withPreparedSession(
        command: List<String>,
        config: ExecutionConfig,
        block: suspend (ProcessInvocation) -> T,
    ): T {
        val invocation = buildInvocation(command, config)
        val suPath = requireSuBinaryPath()
        val rootfsCanonical = resolveRootfsDir(config)

        val devMount = resolveConfinedMountDir(rootfsCanonical, "dev")
        val devPtsMount = if (File("/dev/pts").isDirectory) {
            resolveConfinedMountDir(rootfsCanonical, "dev/pts")
        } else {
            null
        }
        val procMount = resolveConfinedMountDir(rootfsCanonical, "proc")

        acquireBindMounts(suPath, rootfsCanonical.absolutePath, devMount, devPtsMount, procMount)
        return try {
            block(invocation)
        } finally {
            releaseBindMounts(suPath, rootfsCanonical.absolutePath, devMount, devPtsMount, procMount)
        }
    }

    override fun execute(
        command: List<String>,
        config: ExecutionConfig,
        logStore: RingBufferLogStore?,
    ): Flow<ExecutionEvent> = channelFlow {
        withPreparedSession(command, config) { invocation ->
            commandExecutor(invocation, logStore).collect { event ->
                send(event)
            }
        }
    }.flowOn(dispatcher)

    override fun cancelAll() {
        processRunner.cancelAll()
    }

    private fun hasChdirHelper(rootfsCanonical: File): Boolean {
        val helper = File(rootfsCanonical, CHDIR_HELPER_RELATIVE_PATH)
        val helperPath = helper.toPath()
        return !Files.isSymbolicLink(helperPath) &&
            Files.isRegularFile(helperPath, LinkOption.NOFOLLOW_LINKS)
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

    private fun ensureContainerRootHome(rootfsCanonical: File) {
        val rootHome = File(rootfsCanonical, "root")
        val rootHomePath = rootHome.toPath()
        if (Files.isSymbolicLink(rootHomePath)) {
            throw SecurityException("Refusing to use symbolic link as container /root home: ${rootHome.path}")
        }
        if (!rootHome.isDirectory) {
            rootHome.mkdirs()
        }
        if (Files.isSymbolicLink(rootHomePath)) {
            throw SecurityException("Refusing to use symbolic link as container /root home: ${rootHome.path}")
        }
        if (!rootHome.isDirectory) {
            throw IOException("Failed to create container /root directory: ${rootHome.path}")
        }
        val canonicalHome = rootHome.canonicalFile
        val expectedPrefix = rootfsCanonical.path + File.separator
        if (!canonicalHome.path.startsWith(expectedPrefix)) {
            throw SecurityException("Container /root path '${canonicalHome.path}' escapes rootfs.")
        }
        rootHome.setReadable(false, false)
        rootHome.setReadable(true, true)
        rootHome.setWritable(false, false)
        rootHome.setWritable(true, true)
        rootHome.setExecutable(false, false)
        rootHome.setExecutable(true, true)
    }

    private fun resolveConfinedMountDir(rootfsCanonical: File, subDir: String): File {
        val mountDir = File(rootfsCanonical, subDir)
        val mountPath = mountDir.toPath()
        if (Files.isSymbolicLink(mountPath)) {
            throw SecurityException("Refusing to bind-mount onto symbolic link: ${mountDir.path}")
        }
        if (!mountDir.isDirectory) {
            mountDir.mkdirs()
        }
        if (Files.isSymbolicLink(mountPath)) {
            throw SecurityException("Refusing to bind-mount onto symbolic link: ${mountDir.path}")
        }
        if (!mountDir.isDirectory) {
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
        devPtsMount: File?,
        procMount: File,
    ) {
        mountMutex.withLock {
            val existing = mountStates[rootfsKey]
            if (existing != null && existing.activeExecutions > 0) {
                existing.activeExecutions += 1
                return
            }

            var mountedDev = false
            var mountedDevPts = false
            var mountedProc = false
            try {
                if (!isAlreadyMounted(suPath, devMount)) {
                    runPrivilegedChecked(
                        listOf(suPath, "0", "mount", "--bind", "/dev", devMount.absolutePath),
                        "bind-mount /dev",
                    )
                    mountedDev = true
                }
                if (devPtsMount != null && !isAlreadyMounted(suPath, devPtsMount)) {
                    runPrivilegedChecked(
                        listOf(suPath, "0", "mount", "--bind", "/dev/pts", devPtsMount.absolutePath),
                        "bind-mount /dev/pts",
                    )
                    mountedDevPts = true
                }
                if (!isAlreadyMounted(suPath, procMount)) {
                    runPrivilegedChecked(
                        listOf(suPath, "0", "mount", "--bind", "/proc", procMount.absolutePath),
                        "bind-mount /proc",
                    )
                    mountedProc = true
                }
                mountStates[rootfsKey] = MountState(
                    activeExecutions = 1,
                    mountedDev = mountedDev,
                    mountedDevPts = mountedDevPts,
                    mountedProc = mountedProc,
                )
            } catch (t: Throwable) {
                withContext(NonCancellable + dispatcher) {
                    if (mountedProc) {
                        runCatching { unmountLazy(suPath, procMount) }
                    }
                    if (mountedDevPts && devPtsMount != null) {
                        runCatching { unmountLazy(suPath, devPtsMount) }
                    }
                    if (mountedDev) {
                        runCatching { unmountLazy(suPath, devMount) }
                    }
                    mountStates.remove(rootfsKey)
                }
                throw t
            }
        }
    }

    private suspend fun releaseBindMounts(
        suPath: String,
        rootfsKey: String,
        devMount: File,
        devPtsMount: File?,
        procMount: File,
    ) {
        withContext(NonCancellable + dispatcher) {
            mountMutex.withLock {
                val state = mountStates[rootfsKey] ?: return@withLock
                state.activeExecutions = (state.activeExecutions - 1).coerceAtLeast(0)
                if (state.activeExecutions > 0) {
                    return@withLock
                }
                mountStates.remove(rootfsKey)
                if (state.mountedProc) {
                    runCatching { unmountLazy(suPath, procMount) }
                }
                if (state.mountedDevPts && devPtsMount != null) {
                    runCatching { unmountLazy(suPath, devPtsMount) }
                }
                if (state.mountedDev) {
                    runCatching { unmountLazy(suPath, devMount) }
                }
            }
        }
    }

    private suspend fun isAlreadyMounted(suPath: String, mountPoint: File): Boolean {
        val (exitCode, _) = privilegedCommandRunner(
            listOf(suPath, "0", "mountpoint", "-q", mountPoint.absolutePath)
        )
        return exitCode == 0
    }

    private suspend fun unmountLazy(suPath: String, mountPoint: File) {
        privilegedCommandRunner(
            listOf(suPath, "0", "umount", "-l", mountPoint.absolutePath)
        )
    }

    private suspend fun runPrivilegedChecked(command: List<String>, description: String) {
        val (exitCode, output) = privilegedCommandRunner(command)
        if (exitCode != 0) {
            val detail = output.joinToString(" | ") { it.text }.take(512)
            throw IOException("Failed to $description (exit $exitCode): $detail")
        }
    }

    companion object {
        const val DEFAULT_CONTAINER_PATH: String =
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
        const val CHDIR_HELPER_RELATIVE_PATH: String = "usr/local/bin/pocketsec-chdir"
        const val CHDIR_HELPER_CONTAINER_PATH: String = "/usr/local/bin/pocketsec-chdir"
    }
}

package com.aucorp.pocketsec.core.execution

import com.aucorp.pocketsec.core.ExecutionConfig
import com.aucorp.pocketsec.core.ExecutionMode
import kotlinx.coroutines.flow.Flow
import java.io.File
import java.io.IOException

/**
 * Thrown when embedded `libproot.so` is missing or not executable inside `nativeLibraryDir`.
 */
class ProotBinaryMissingException(message: String) : IllegalStateException(message)

/**
 * Default non-root Android 10+ `W^X`-compliant execution backend launching `libproot.so`
 * exclusively from `applicationInfo.nativeLibraryDir`.
 */
class ProotExecutionBackend(
    private val nativeLibraryDir: File,
    private val cacheDir: File,
    private val defaultRootfsDir: File? = null,
    private val processRunner: ProcessRunner = ProcessRunner(),
) : ExecutionBackend {

    override val mode: ExecutionMode = ExecutionMode.PROOT

    private val prootBinary: File
        get() = File(nativeLibraryDir, PROOT_BINARY_NAME)

    private val prootLoader: File
        get() = File(nativeLibraryDir, PROOT_LOADER_NAME)

    private val prootTmpDir: File
        get() = File(cacheDir, PROOT_TMP_DIR_NAME)

    override fun isAvailable(): Boolean = prootBinary.isFile && prootBinary.canExecute()

    override fun buildInvocation(
        command: List<String>,
        config: ExecutionConfig,
    ): ProcessInvocation {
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

        val proot = prootBinary
        if (!proot.isFile || !proot.canExecute()) {
            throw ProotBinaryMissingException(
                "Embedded proot binary is missing or not executable at ${proot.absolutePath}. " +
                    "Provision app/src/main/jniLibs/<abi>/libproot.so before running."
            )
        }

        val rootfsDir = resolveRootfsDir(config)
        val tmpDir = ensureProotTmpDir()

        val env = linkedMapOf(
            "PROOT_TMP_DIR" to tmpDir.absolutePath,
            "LD_LIBRARY_PATH" to nativeLibraryDir.absolutePath,
            "HOME" to "/root",
            "TERM" to "dumb",
            "NO_COLOR" to "1",
            "PATH" to DEFAULT_CONTAINER_PATH,
            "LANG" to "C.UTF-8",
        )
        val loader = prootLoader
        if (loader.isFile) {
            env["PROOT_LOADER"] = loader.absolutePath
        }

        val argv = buildList(11 + command.size) {
            add(proot.absolutePath)
            add("--link2symlink")
            add("-0")
            add("-r")
            add(rootfsDir.absolutePath)
            add("-b")
            add("/dev")
            add("-b")
            add("/proc")
            add("-w")
            add(config.workingDirectory)
            addAll(command)
        }

        return ProcessInvocation(
            command = argv,
            environment = env,
            workingDirectory = cacheDir.takeIf { it.isDirectory },
            clearEnvironment = true,
        )
    }

    override fun execute(
        command: List<String>,
        config: ExecutionConfig,
        logStore: RingBufferLogStore?,
    ): Flow<ExecutionEvent> {
        val invocation = buildInvocation(command, config)
        return processRunner.run(invocation, logStore)
    }

    override fun cancelAll() {
        processRunner.cancelAll()
    }

    private fun resolveRootfsDir(config: ExecutionConfig): File {
        val candidate = config.rootfsPath?.let(::File)
            ?: defaultRootfsDir
            ?: throw IllegalArgumentException("Rootfs path must be configured before executing proot.")
        if (!candidate.exists() || !candidate.isDirectory) {
            throw IllegalStateException(
                "Alpine rootfs directory does not exist at ${candidate.absolutePath}. Run bootstrap first."
            )
        }
        return candidate.canonicalFile
    }

    private fun ensureProotTmpDir(): File {
        val tmp = prootTmpDir
        if (!tmp.exists() && !tmp.mkdirs()) {
            throw IOException("Failed to create PROOT_TMP_DIR at ${tmp.absolutePath}.")
        }
        // Restrict PROOT_TMP_DIR to owner-only permissions.
        tmp.setReadable(false, false)
        tmp.setReadable(true, true)
        tmp.setWritable(false, false)
        tmp.setWritable(true, true)
        tmp.setExecutable(false, false)
        tmp.setExecutable(true, true)
        return tmp
    }

    companion object {
        const val PROOT_BINARY_NAME: String = "libproot.so"
        const val PROOT_LOADER_NAME: String = "libproot_loader.so"
        const val PROOT_TMP_DIR_NAME: String = "proot_tmp"
        const val DEFAULT_CONTAINER_PATH: String =
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    }
}
